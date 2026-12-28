# SPDX-License-Identifier: AGPL-3.0-or-later
"""Commandes moteur de la CLI Forge : `plan`, `run`, `campaign` (chargement d'actions/cibles,
armement, ledger, planner, workflows, ingest console). Extrait de l'ancien `forge/cli.py` (pur
déplacement, comportement inchangé).

LIVRABLE GARANTI (lot BUDGET/INTERRUPTION). Ce fichier est l'endroit exact où deux campagnes réelles
ont perdu leur rendu : `build_report` et `_save_durations` vivaient APRÈS la boucle, et le handler de
signal qui aurait permis de les atteindre n'était installé QUE sous `--console`. Un `timeout(1)`
externe tombait donc sur le handler par défaut de Python et tuait le process à l'instruction courante
— ledger complet sur le disque, zéro rapport, zéro sidecar de durées.

Trois causes d'arrêt, un seul chemin de sortie : le rendu (rapport + durées + checkpoint de ledger)
est désormais dans un `finally` et s'exécute pour **l'échéance du budget**, pour un **SIGTERM/SIGINT
externe** et pour une **exception non rattrapée** (qui continue de remonter APRÈS le rendu, pour que
le code de sortie reste honnête)."""
import contextlib
import json
import os
import sys
from pathlib import Path

from .. import seeds
from ..roe import Scope, Roe, Action
from ..ledger import Ledger
from ..engine import Engine
from ..report import build_report
from ..schema import Target
from ..brain import HeuristicBrain, AutoPentestBrain
from ..planner import Planner
from ..memory import make_memory
from ..durations import DurationStore
from ..interrupt import (Budget, GracefulStop, Terminate, CAUSE_ERROR,
                         interruption_record, resolve_run_timeout)
from .. import purple
from .. import console_client
from .. import workflows
from .. import runner
from .. import evidence
from .. import report_engagement
from .. import retest
from .. import techniques
from .. import preflight as _preflight

#: Arrêt gracieux — nom HISTORIQUE conservé pour les appelants existants (tests de durabilité,
#: `_checkpoint` du watchdog console). La classe vit maintenant dans `forge.interrupt` : le moteur
#: doit pouvoir la lever lui-même (frontière d'action), et il ne peut pas importer la CLI.
_Terminate = Terminate


def _parse_cli_params(param_args):
    """Parse `--param KIND.KEY=VALUE` (répétable) en dict imbriqué {kind: {key: value}}. FAIL-CLOSED :
    un `--param` malformé (sans '=' séparant la valeur, ou sans '.' séparant kind.key) -> SystemExit
    avec un message clair (jamais un drop silencieux). Les valeurs restent des CHAÎNES (le tool/schéma
    coerce les types comme aujourd'hui). N'INJECTE QUE de la donnée dans module_params : l'allowlist de
    drapeaux, le no-shell et le scope-guard restent appliqués en aval (même chemin que les params UI)."""
    out = {}
    for raw in (param_args or []):
        if "=" not in raw:
            raise SystemExit(f"forge campaign : --param invalide '{raw}' — format attendu KIND.KEY=VALUE "
                             f"(ex : recon.nmap.ports=1-65535)")
        left, value = raw.split("=", 1)
        if "." not in left:
            raise SystemExit(f"forge campaign : --param invalide '{raw}' — 'KIND.KEY' doit contenir un '.' "
                             f"séparant le kind du paramètre (ex : recon.nmap.ports=1-65535)")
        kind, key = left.rsplit(".", 1)
        if not kind or not key:
            raise SystemExit(f"forge campaign : --param invalide '{raw}' — kind et clé requis "
                             f"(ex : recon.nmap.ports=1-65535)")
        out.setdefault(kind, {})[key] = value
    return out


def _report_view(args):
    """Vue de rendu du rapport demandée en ligne de commande (`--view pentest|bounty`), ou None.

    `getattr` TOLÉRANT à dessein : tant que le parseur (`forge/cli/__init__.py`, hors de ce module)
    n'expose pas `--view`, on renvoie None et `report.build_report` retombe sur `$FORGE_REPORT_VIEW`
    puis `scope.triage.view` / `scope.triage.auto_hide` puis le défaut `pentest`. Aucune vue n'est
    donc imposée en silence, et l'ajout du drapeau au parseur suffira à l'activer."""
    return getattr(args, "view", None)


def _load_actions(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for i, a in enumerate(data):
        try:
            # `cls` et `exploit` DÉRIVÉS de la table unique, comme pour une action du cerveau : sans
            # `cls`, une action `access_control.idor` chargée d'un fichier n'était pas reconnue comme
            # classe de contrôle d'accès par une règle qui la lit. `id` optionnel : deux actions du
            # même oracle sur la même URL (deux paramètres) doivent coexister.
            out.append(Action(kind=a["kind"], target=a["target"],
                              exploit=bool(a.get("exploit", False)) or techniques.action_exploit(a["kind"]),
                              destructive=a.get("destructive", False),
                              desc=a.get("desc", ""), params=a.get("params", {}),
                              cls=a.get("cls") or techniques.action_class(a["kind"]),
                              id=str(a.get("id") or "")))
        except KeyError as e:                          # champ requis manquant -> message clair (pas un KeyError brut)
            raise SystemExit(f"actions[{i}] : champ requis manquant {e} dans {path} "
                             f"(chaque action exige 'kind' et 'target')")
    return out


def _preflight_gate(args, scope, ledger, say):
    """Pré-vol des sessions (forge/preflight.py) : seulement en mode `auto` — le seul où le moteur
    tire sans approbation action par action — et seulement si `scope.auth` porte des comptes. Lève
    SystemExit si un compte est inerte. `--no-preflight` le désactive explicitement."""
    if getattr(args, "no_preflight", False) or getattr(args, "mode", "propose") != "auto":
        return None
    auth = getattr(scope, "auth", None)
    if not isinstance(auth, dict) or not auth.get("accounts"):
        return None
    return _preflight.gate(scope, ledger=ledger, say=say)


def _demo_actions(scope):
    # une action par cible littérale du scope (les globs/CIDR sont ignorés ici)
    tgts = [t for t in scope.in_scope if "*" not in t and "/" not in t] or ["demo.local"]
    return [Action(kind="demo.fingerprint", target=t, desc="demo") for t in tgts]


def _register_toolspecs(args):
    """Enregistre les ToolSpecs déclaratifs de `--toolspec FILE` (répétable) AVANT le plan. FAIL-CLOSED :
    une spec invalide -> SystemExit avec un message NOMMANT le fichier (aucun enregistrement partiel).
    L'enregistrement passe par `register_spec` -> le kind est gouverné à l'identique d'un module natif."""
    from ..modules import loader as _loader
    for f in (getattr(args, "toolspec", None) or []):
        try:
            kind = _loader.load_toolspec_file(f)
            print(f"ToolSpec enregistré : {kind}  (<- {f})")
        except _loader.SpecError as e:
            raise SystemExit(f"forge : --toolspec invalide -> {e}")


#: PLANCHER du plafond de débit de run (req/s). En dessous, l'attente entre deux requêtes dépasse
#: 1/MIN_RUN_RATE secondes et le run cesse d'avancer : `--run-rate 1e-9` repoussait la 2e requête de
#: ~32 ans dans un sommeil non interruptible. Un frein qui immobilise n'est pas un frein.
MIN_RUN_RATE = 0.01


def _evidence_store(args, say=None):
    """`--evidence CHEMIN` : ouvre le magasin de preuves, ou rend None (DÉFAUT).

    POURQUOI CE MAGASIN. Un finding dont l'impact n'est pas DÉMONTRÉ ne convainc pas un triager, même
    quand la détection est juste. Un `Finding` ne portait jusqu'ici qu'`evidence`, une
    citation que l'oracle rédige lui-même, et `poc`, une commande à rejouer. Ce qu'un triager réclame
    est l'ÉCHANGE : la requête telle que forge l'a COMPOSÉE, la réponse telle qu'elle est revenue.
    ⚠️ « Composée », pas « partie » : `Host`, `User-Agent`, `Content-Length` et `Content-Type` sont
    ajoutés par urllib AU TRANSPORT, après le chokepoint, donc ils ne sont pas dans la preuve. La
    première version de cette ligne disait « telle qu'elle est partie » — surestimé.

    POURQUOI OPT-IN, et non actif par défaut. Trois raisons, dans cet ordre :
      1. un run par défaut reste BYTE-IDENTIQUE — rien capturé, et pas une clef de plus dans le ledger
         signé (`Finding.to_dict` omet `evidence_ref` quand il est vide) ;
      2. capturer écrit sur le disque des corps de réponse d'une cible tierce. Ce n'est pas anodin :
         c'est à l'opérateur de le décider pour un engagement donné, pas à un défaut de l'outil ;
      3. le coût est réel mais borné (cf. les plafonds de `forge.evidence`), et il ne se paie que
         quand la preuve servira.

    Le chemin est ouvert en APPEND : relancer une campagne sur le même fichier ACCUMULE les preuves
    au lieu de les écraser. Les lots étant adressés par leur contenu, un lot déjà présent n'est pas
    réécrit — la relance ne duplique donc pas la preuve d'un finding reproduit à l'identique.
    ⚠️ Vrai depuis que `Store.__init__` RELIT les références déjà présentes dans le fichier : tant
    que `_seen` n'existait que par instance, cette phrase était fausse d'un run à l'autre, et c'est
    la vérification adverse qui l'a mesuré (2 lignes pour un lot identique)."""
    path = getattr(args, "evidence", None)
    if not path:
        return None
    store = evidence.Store(path)
    if say:
        say(f"[preuve] échanges liés aux findings -> {path} "
            f"(secrets rédigés à la capture ; corps bornés à {evidence.MAX_BODY} o, "
            f"{evidence.MAX_EXCHANGES} échanges/action)")
    return store


def _apply_run_rate(args, scope, say=None):
    """`--run-rate N` : arme (ou DÉSARME) le PLAFOND DE DÉBIT DU RUN pour CE run, sans toucher au scope.

    POURQUOI UN DRAPEAU. Le mécanisme existait déjà et il est complet — deux étages chaînés
    (`forge/throttle.py` : seau d'ACTION + `RunCap` de RUN), back-off 429/503 borné honorant
    `Retry-After`, et un marqueur « rate-limited » remonté quand le blocage persiste. Ce qui manquait
    n'était pas le frein : c'était la PÉDALE. Le plafond ne s'armait que par `scope.run_rate` ou
    `rate_explicit`, donc en ÉDITANT un fichier de scope — à l'engagement près, pour une valeur qui
    dépend de la cible du jour et non du périmètre. Un frein qu'il faut éditer pour serrer est un frein
    qu'on ne serre pas : deux cibles ont cessé de répondre pendant une session pendant qu'il dormait
    à `0`, sa valeur par défaut.

    PORTÉE. Les oracles natifs partagent UN seau : leur total tient sous le plafond. Les outils HTTP qui
    visent la cible (nuclei, feroxbuster, katana, sqlmap…) reçoivent chacun le plafond par leur propre
    drapeau, mais leurs débits s'additionnent s'ils tournent ensemble. Restent dehors les scanners de
    ports (`rate: 5` imposé à naabu le fait passer de 1,1 min à 3,6 h : `scope.rate_explicit` les bride)
    et les outils sans réglage de débit (nikto, whatweb, testssl…) : le run les NOMME quand ils tirent.

    `--run-rate 0` DÉSARME explicitement un plafond que le scope avait armé (même sémantique que
    `run_rate: 0` dans le scope, qui prime sur `rate_explicit`). Sans le drapeau, RIEN ne change :
    le scope décide, exactement comme avant."""
    raw = getattr(args, "run_rate", None)
    if raw is None:
        return scope                       # aucun override : le scope décide (comportement inchangé)
    try:
        val = float(raw)
    except (TypeError, ValueError):
        raise SystemExit(f"forge : --run-rate invalide '{raw}' — attendu un nombre de req/s (0 = désarmer)")
    # VALEURS LIMITES, fail-closed (défauts trouvés en vérification adverse). Chacune mentait d'une
    # façon différente, et toujours en annonçant l'inverse de ce qui se passait :
    #   · `nan`  -> `scope.run_rate = nan`, `RunCap` non armé, et le message disait « DÉSARMÉ » : un
    #              plafond posé par le scope était donc levé EN SILENCE par une faute de frappe ;
    #   · `inf`  -> annoncé « armé à inf req/s » alors que `min_interval` valait 0.0 : aucune limite ;
    #   · `1e-9` -> 2e requête repoussée de ~32 ans, dans un sommeil non interruptible.
    # Un frein doit refuser ce qu'il ne peut pas tenir plutôt que mentir sur son état.
    if val != val or val in (float("inf"), float("-inf")):
        raise SystemExit(f"forge : --run-rate invalide '{raw}' — nan/inf ne sont pas un débit "
                         f"(0 = désarmer le plafond)")
    if val < 0:
        raise SystemExit(f"forge : --run-rate invalide '{raw}' — un débit négatif n'a pas de sens "
                         f"(0 = désarmer le plafond)")
    if 0 < val < MIN_RUN_RATE:
        raise SystemExit(f"forge : --run-rate '{raw}' trop bas — en dessous de {MIN_RUN_RATE:g} req/s "
                         f"l'attente entre deux requêtes dépasse {1 / MIN_RUN_RATE:.0f} s et le run "
                         f"n'avance plus (0 = désarmer le plafond)")
    scope.run_rate = val
    scope.run_rate_source = "--run-rate" if val > 0 else ""
    (say or (lambda line: print(line, flush=True)))(
        f"[DÉBIT RUN] plafond armé à {val:g} req/s par --run-rate (oracles natifs : débit total ; outils "
        f"HTTP : chacun ; un outil hors plafond est nommé)." if val > 0 else
        "[DÉBIT RUN] plafond DÉSARMÉ par --run-rate.")
    return scope


def cmd_plan(args):
    scope = Scope.load(args.scope)
    roe = Roe(scope)                       # pas armé : tout sera VETO ou DRY_RUN
    actions = _load_actions(args.actions) if args.actions else _demo_actions(scope)
    print(f"# Plan ({len(actions)} actions) — non armé, aucune action ne sera tirée\n")
    for a in actions:
        d = roe.decide(a)
        print(f"  [{d.verdict:7}] {a.kind} → {a.target}   ({' ; '.join(d.reasons)})")
    return 0


def _make_memory(args):
    """Store mémoire du run, ou None si `--memory` absent (comportement inchangé). Le BACKEND de dedup
    vient de `--memory-mode` (défaut `exact` == comportement historique) ; `--memory-allow-download`
    est l'opt-in d'egress du backend `embeddings`. `make_memory` dégrade seul vers le repli stdlib si
    le backend demandé est indisponible — la CLI n'a donc aucun cas d'erreur à traiter ici."""
    if not getattr(args, "memory", None):
        return None
    return make_memory(args.memory,
                       mode=getattr(args, "memory_mode", "exact") or "exact",
                       allow_download=bool(getattr(args, "memory_allow_download", False)))


def _make_durations(args):
    """Magasin de DURÉES OBSERVÉES par kind, sidecar `<ledger>.durations` — donc PAR ENGAGEMENT (la
    console donne à chaque engagement son ledger dédié), donc supprimé avec lui. Rend None sans
    `--ledger` : aucun fichier créé, préchauffage sur `action.cost` comme avant. `FORGE_DURATIONS=0`
    l'éteint. Alimente UNIQUEMENT l'ordre de SOUMISSION du préchauffage — jamais une décision de tir."""
    return DurationStore.for_ledger(getattr(args, "ledger", None))


def _save_durations(store):
    """Persiste les durées mesurées par ce run (best-effort, jamais une cause d'échec)."""
    if store is not None:
        store.save()


def _make_budget(args):
    """BUDGET DE TEMPS de ce run (`interrupt.Budget`), ou None si l'opérateur n'en a pas posé.

    SURFACE, ET POURQUOI CELLE-LÀ. On ne crée PAS un nouveau levier : `run_timeout_secs` existe déjà
    dans `resource_profile` (valeurs par profil 1800/3600/7200), avec son override d'env DÉJÀ
    tabulé (`FORGE_RUN_TIMEOUT`) et DÉJÀ validé côté console (`runs_validate.rs` : clé `run_timeout`,
    bornes 1..604800) — c'est même la variable que la console pose au spawn du moteur et que son
    watchdog Rust lit. Le levier n'avait qu'un défaut : il n'était appliqué que DE L'EXTÉRIEUR, à
    coups de SIGKILL. On lui donne son exécution IN-PROCESS, sur la même variable et les mêmes
    bornes, plus le drapeau `--run-timeout` qui manquait à l'échelon « override explicite » de la
    précédence documentée. Aucun réglage nouveau à tenir en cohérence avec l'existant.

    ABSENT PAR DÉFAUT : sans drapeau ni variable, aucun budget (cf. `interrupt.resolve_run_timeout`)."""
    secs = resolve_run_timeout(getattr(args, "run_timeout", None))
    if not secs:
        return None
    return Budget(secs)


def _make_stop(args, emit):
    """Prédicat d'arrêt gracieux du run : budget + signaux externes (SIGTERM/SIGINT).

    Le handler ne meurt PAS sur place : il pose un drapeau ET coupe les groupes d'outils EN VOL
    (`runner.terminate_live_tool_groups`) — les outils tournent dans des sessions séparées
    (start_new_session, E3), donc un SIGTERM whole-run ne les atteint pas et le moteur resterait
    bloqué dans `communicate()` au lieu d'atteindre sa prochaine frontière d'action."""
    def _cut_tools():
        try:
            runner.terminate_live_tool_groups(force=True)
        except Exception:  # noqa: BLE001 — un handler de signal ne doit JAMAIS lever
            pass
    stop = GracefulStop(budget=_make_budget(args), on_signal=_cut_tools, emit=emit)
    if stop.budget is not None:
        emit(f"# Budget de temps : {stop.budget.seconds}s — à l'échéance le run S'ARRÊTE proprement "
             f"(frontière d'action) et rend un rapport annoncé PARTIEL.")
        # CE QUE LE BUDGET GARANTIT, ET CE QU'IL NE GARANTIT PAS — dit AU LANCEMENT, pas découvert au
        # rapport. Un run réel a rendu 7576 s pour 6000 s demandées (+26 %) parce qu'UN lot nuclei de
        # 17 URLs, démarré avec 946 s de budget restant, portait une borne de 2520 s. La gate de
        # budget (`Engine._budget_gate`) supprime ce cas ; le résiduel qu'elle NE couvre pas — les
        # modules qui ne déclarent pas de borne — vaut leur durée propre, et l'opérateur a le droit
        # de le savoir avant de lancer plutôt que de le déduire d'un écart de 26 %.
        emit("#   Aucune action dont la borne d'exécution DÉCLARÉE dépasse le budget restant ne sera "
             "DÉMARRÉE (SKIP nommé, jamais tronquée) ; un lot nuclei se RÉDUIT au lieu d'être écarté.")
        emit("#   Dépassement résiduel possible : la durée des modules SANS borne déclarée (oracles, "
             "recon natif) — au pire 66s sur le run de référence. L'écoulé RÉEL est toujours rapporté.")
    return stop


def _remaining_hook(stop):
    """Hook « secondes restant avant l'échéance » passé au moteur, ou None sans budget.

    C'est la SECONDE moitié du couple d'arrêt : `stop.reason` dit « l'échéance est passée, arrête-toi
    à la prochaine frontière », `remaining` dit « il reste tant AVANT elle, n'entame rien de plus
    long ». Sans budget -> None -> la gate du moteur est un no-op strict (byte-identique)."""
    b = getattr(stop, "budget", None)
    return None if b is None else b.remaining


def _render(args, engine, interruption, durations, ledger, sink_flush=None,
            ledger_note="forge run end"):
    """RENDU FINAL — l'unique chemin de sortie, appelé depuis un `finally` : fin normale, échéance de
    budget, signal externe, ou exception non rattrapée. C'est CE bloc que les deux campagnes tuées
    n'ont jamais atteint.

    ORDRE VOULU : (1) durées observées (le sidecar `.durations`, perdu pour la même raison que le
    rapport — un run coupé a MESURÉ des durées qui doivent profiter au suivant) ; (2) checkpoint du
    ledger ; (3) flush console ; (4) rapport. Chaque étape est isolée : l'échec de l'une n'empêche
    pas les suivantes, et AUCUNE ne peut masquer l'exception qui nous a menés ici."""
    def _step(label, fn):
        try:
            fn()
        except Exception as e:  # noqa: BLE001 — un rendu best-effort ne masque JAMAIS la cause d'arrêt
            print(f"[!] rendu : échec {label} ({e!r})", flush=True)

    _step("sidecar de durées", lambda: _save_durations(durations))
    if ledger is not None:
        _step("checkpoint ledger", lambda: ledger.checkpoint(note=ledger_note))
    if sink_flush is not None:
        _step("flush console", sink_flush)
    if interruption:
        print(f"[STOP] run INTERROMPU ({interruption.get('label')}) — "
              f"{interruption.get('ran')} action(s) exécutée(s)"
              + (f" sur {interruption['planned']} planifiée(s)" if interruption.get("planned") else "")
              + " ; le rapport est marqué PARTIEL.", flush=True)

    def _report():
        rep = build_report(engine, view=_report_view(args), interruption=interruption)
        if args.report:
            Path(args.report).write_text(rep, encoding="utf-8")
            print(f"Rapport{' PARTIEL' if interruption else ''} -> {args.report}", flush=True)
        else:
            print("\n" + rep)
    _step("écriture du rapport", _report)


#: Code de sortie « une vulnérabilité a été PROUVÉE pendant ce run » (cf. `_exit_code`).
EXIT_VULN = 1


def _exit_code(engine, interruption=None):
    """Code de sortie de `run`/`campaign` : `1` si au moins un finding a été PROUVÉ `vulnerable`,
    `0` sinon — la promesse que `docs/CLI.md` porte depuis toujours et que le moteur ne tenait pas.

    LE DÉFAUT (D12 du banc de détection, mesuré). `cmd_run` et `cmd_campaign` faisaient `return 0`
    INCONDITIONNELLEMENT : tous les runs du banc ayant produit des findings `HIGH`/`vulnerable`
    sortaient en `rc=0`. **Une CI qui gate sur le code de sortie ne pouvait pas voir une
    vulnérabilité** — et c'est le seul signal qu'une CI lit.

    LE SEUL CRITÈRE EST LA PREUVE, PAS LA SÉVÉRITÉ. `status == 'vulnerable'` est déjà le contrat de
    preuve du dépôt : `Oracle.proof(proven=False)` rend `tested`, `skip()`/`degraded()` rendent
    `skipped`, et `Finding.__post_init__` REFUSE un `vulnerable` construit sans jeton de preuve.
    Gater sur la sévérité rouvrirait ce jugement une seconde fois, ailleurs, avec le droit de diverger.

    L'INTERRUPTION NE CHANGE PAS LE CODE — décision DÉLIBÉRÉE, préservée telle quelle. Un run coupé
    par le budget ou par un SIGTERM sort en `0` : l'honnêteté d'un run partiel est portée par le
    RAPPORT (« RAPPORT PARTIEL — RUN INTERROMPU » + la section « Couverture NON vérifiée »), pas par
    un code d'échec qui ferait échouer une CI pour une raison d'ordonnancement. `interruption` est
    donc lu, et il ne peut QU'AJOUTER de l'information : une vuln trouvée AVANT la coupure reste
    visible (`1`), parce que c'est « vuln trouvée » qui doit se voir, pas « run interrompu ».
    Une exception non rattrapée, elle, continue de remonter et produit son propre code non nul."""
    proven = [f for f in getattr(engine, "findings", ()) if getattr(f, "status", "") == "vulnerable"]
    if not proven:
        return 0
    print(f"[VULN] {len(proven)} finding(s) PROUVÉ(S) vulnerable"
          + (" (run INTERROMPU : ce total ne couvre que la partie exécutée)" if interruption else "")
          + f" -> exit {EXIT_VULN}.", flush=True)
    return EXIT_VULN


def cmd_run(args):
    _register_toolspecs(args)              # --toolspec : outils déclaratifs gouvernés, AVANT le plan
    scope = Scope.load(args.scope)
    _apply_run_rate(args, scope)
    ledger = Ledger(args.ledger) if args.ledger else None
    memory = _make_memory(args)
    durations = _make_durations(args)
    stop = _make_stop(args, lambda line: print(line, flush=True))
    _preflight_gate(args, scope, ledger, lambda m: print(m, flush=True))
    engine = Engine(scope, ledger=ledger, mode=args.mode, memory=memory, durations=durations,
                    stop=stop.reason, remaining=_remaining_hook(stop),
                    evidence=_evidence_store(args, say=lambda m: print(m, flush=True)))
    if args.arm:
        engine.arm(f"forge run --arm ({args.reason or 'cli'})")
    for ap in (args.approve or []):
        engine.approve(ap)
    actions = _load_actions(args.actions) if args.actions else _demo_actions(scope)
    # `run()` n'a PAS de campagne : le dénominateur « planifiées » est la liste d'actions elle-même.
    actions = list(actions)
    engine.planned_total = len(actions)
    interruption = None
    with stop:
        try:
            engine.run(actions)
        except Terminate as t:
            interruption = interruption_record(t, budget=stop.budget, engine=engine)
        except BaseException as exc:       # noqa: BLE001 — on RÉÉMET après avoir rendu (voir finally)
            interruption = interruption_record(Terminate(CAUSE_ERROR, f"{type(exc).__name__}: {exc}"),
                                               budget=stop.budget, engine=engine)
            raise
        finally:
            if interruption is not None:   # actions ordonnées jamais atteintes (aucun verdict émis)
                done = {r["action"] for r in engine.results}
                engine.not_attempted = [a for a in actions if a.id not in done]
                interruption["not_attempted"] = len(engine.not_attempted)
            cov = engine.coverage()
            print(f"Tirées={len(cov['fired'])}  Simulées={len(cov['dry_run'])}  "
                  f"Refusées={len(cov['vetoed'])}  Erreurs={len(cov['errors'])}  "
                  f"Findings={len(engine.findings)}")
            _render(args, engine, interruption, durations, ledger)
    return _exit_code(engine, interruption)


def _load_targets(path):
    """Charge les cibles, en NORMALISANT chaque graine avant qu'elle devienne une cible.

    Une graine qui ne produit pas de cible RÉSEAU — un nom, un pseudonyme, un numéro — est
    refusée ICI, avec sa raison. Le refus doit tomber à l'entrée : trois couches plus bas,
    l'absence d'IP à épingler ressemblerait à « rien trouvé » au lieu d'« impossible à
    gouverner ». Cf. `forge/seeds.py` pour l'ancre de sûreté que cela protège."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for i, t in enumerate(data):
        try:
            brut = t["host"]
        except KeyError as e:                          # 'host' manquant -> message clair (pas un KeyError brut)
            raise SystemExit(f"targets[{i}] : champ requis manquant {e} dans {path} "
                             f"(chaque cible exige 'host')")
        graine = seeds.normalize(brut)
        if not graine.acceptee:
            raise SystemExit(f"targets[{i}] dans {path} : {graine.motif}")
        attrs = dict(t.get("attrs", {}))
        if graine.cible != brut:                       # PIVOT (e-mail -> domaine) : on trace l'origine
            attrs.setdefault("seed", brut)
            attrs.setdefault("seed_kind", graine.genre)
        out.append(Target(host=graine.cible, kind=t.get("kind", "host"), attrs=attrs))
    return out


def _workflows_path(args):
    """Chemin du fichier de workflows UTILISATEUR : `--workflows PATH` sinon env `FORGE_WORKFLOWS_FILE`
    sinon "" (builtins seuls — WorkflowStore.load tolère un chemin absent). Les workflows INTÉGRÉS sont
    toujours disponibles sans fichier (dérivés du registre)."""
    return getattr(args, "workflows", None) or os.environ.get("FORGE_WORKFLOWS_FILE", "")


def cmd_campaign(args):
    _register_toolspecs(args)              # --toolspec : outils déclaratifs gouvernés, AVANT le plan
    scope = Scope.load(args.scope)
    _apply_run_rate(args, scope)
    ledger = Ledger(args.ledger) if args.ledger else None
    memory = _make_memory(args)
    durations = _make_durations(args)
    # ÉMISSION PROGRESSIVE : la console pompe le stdout du moteur ligne à ligne vers le flux SSE du run.
    # On branche un callback qui imprime CHAQUE ligne d'avancement immédiatement (flush) pour que les
    # verdicts/SKIP par action et les bannières de vague STREAMENT en direct (au lieu du seul récap final).
    # `flush=True` complète PYTHONUNBUFFERED posé par la console au spawn (sortie non bufferisée).
    def _progress(line):
        print(line, flush=True)
    # ARRÊT GRACIEUX — INSTALLÉ INCONDITIONNELLEMENT (le correctif central de ce lot). Il l'était
    # UNIQUEMENT sous `--console` : les deux campagnes réelles, lancées en CLI directe, n'avaient donc
    # AUCUN handler et mouraient sur le SIGTERM par défaut de Python, sans rendre ni rapport ni durées.
    stop = _make_stop(args, _progress)
    _preflight_gate(args, scope, ledger, _progress)
    engine = Engine(scope, ledger=ledger, mode=args.mode, memory=memory, progress=_progress,
                    durations=durations, stop=stop.reason, remaining=_remaining_hook(stop),
                    evidence=_evidence_store(args, say=_progress))
    if args.arm:
        engine.arm(f"forge campaign --arm ({args.reason or 'cli'})")
    for ap in (args.approve or []):
        engine.approve(ap)
    targets = _load_targets(args.targets)
    planner = Planner(budget=args.budget, exhaustive=args.exhaustive)
    # --modules kind1,kind2 : RESTREINT le plan aux kinds demandés (sélection UI/console).
    # Absent/vide -> plan complet du cerveau (comportement inchangé).
    modules = [m.strip() for m in (args.modules or "").split(",") if m.strip()] or None
    # params par-module globaux : exposés par Scope (plus de double-lecture du scope.json) ;
    # les params par-cible vivent dans targets.json[].attrs.module_params (chargés via _load_targets).
    module_params = dict(scope.module_params or {})
    auto_pentest = getattr(args, "auto_pentest", False)
    # --workflow NAME : lance EXACTEMENT les étapes d'un workflow SAUVEGARDÉ (pipeline composé sans code).
    # Un workflow est une PROPOSITION : ses kinds RESTREIGNENT le plan (--modules) et ses params par-étape
    # enrichissent module_params, MAIS le scope-guard + la sélection par-scope restent seuls JUGES —
    # `resolve()` FILTRE les étapes par l'ensemble EFFECTIF activé du scope (une étape hors-scope/
    # désactivée est LARGUÉE, fail-closed), et l'engine ré-enforce `enabled_kinds` + ROE au tir (défense
    # en profondeur). On force le balayage auto-pentest pour que CHAQUE étape activée soit bien proposée.
    if getattr(args, "workflow", None):
        store = workflows.WorkflowStore.load(_workflows_path(args))
        wf = store.get(args.workflow)
        if wf is None:
            raise SystemExit(f"forge campaign : workflow inconnu '{args.workflow}' "
                             f"(disponibles : {', '.join(sorted(store.list()))})")
        enabled = scope.effective_technique_kinds()
        kept, dropped = workflows.resolve(wf, enabled)
        modules = workflows.step_kinds(wf) or None     # la PROPOSITION (l'engine larguera les désactivées)
        for kind, p in workflows.workflow_module_params(wf).items():
            merged = dict(module_params.get(kind, {})); merged.update(p or {}); module_params[kind] = merged
        auto_pentest = True
        print(f"# Workflow '{wf['name']}' — {len(kept)} étape(s) activée(s) pour ce scope, "
              f"{len(dropped)} larguée(s) (hors-scope/désactivée, fail-closed).")
        if kept:
            print("  Activées : " + ", ".join(s["kind"] for s in kept))
        if dropped:
            print("  Larguées : " + ", ".join(s["kind"] for s in dropped))
    # --param KIND.KEY=VALUE (répétable) : params par-module ergonomiques pour CE run, SANS éditer
    # scope.json. Intention EXPLICITE de l'opérateur -> PRIORITAIRE : fusionnés PAR-DESSUS scope.module_params
    # ET les params de workflow (le --param gagne). N'injecte QUE de la donnée dans module_params : le
    # scope-guard + l'allowlist de drapeaux + le no-shell restent seuls juges au tir (un extra_arg hors
    # allowlist passé via --param est refusé en aval, exactement comme un param posé via l'UI).
    for kind, p in _parse_cli_params(getattr(args, "param", None)).items():
        merged = dict(module_params.get(kind, {})); merged.update(p or {}); module_params[kind] = merged
    # --auto-pentest : MODE PENTEST AUTOMATISÉ — balaie TOUTES les techniques ACTIVÉES du scope à
    # travers la surface découverte (recon -> chaînage -> oracles), gouverné à l'identique (scope-guard,
    # plancher exploit, ledger). Sinon cerveau heuristique standard. L'ensemble balayé = l'effective set
    # du scope (profil + toggles) -> respecte la sélection par-scope sans câblage par-technique.
    brain = (AutoPentestBrain(scope.effective_technique_kinds())
             if auto_pentest else HeuristicBrain())
    # ── DURABILITÉ INCRÉMENTALE + ARRÊT GRACIEUX AU WATCHDOG ─────────────────────────────────────
    # Sous pilotage console (--console), on FLUSHE findings/run-records/décisions AU FIL DE L'EAU
    # (batch intra-vague via checkpoint_every + frontière de vague) au lieu d'un unique POST « tout ou
    # rien » en fin de run. Un run tué par le watchdog (kill group SIGTERM) ne perd plus le travail des
    # vagues/actions déjà accomplies. Le sink suit des offsets -> chaque item n'est posté qu'UNE fois.
    sink = None
    if args.console:
        sink = console_client.IncrementalIngest(
            args.campaign, args.run_id, url=args.console, token=args.console_token)
    def _flush(partial):
        """Flush best-effort du delta vers la console. Erreurs réseau AVALÉES (le run continue) ; les
        offsets du sink n'avancent que sur succès (le delta repart au flush suivant sinon)."""
        if sink is None:
            return
        try:
            r = sink.flush(engine, partial=partial, coverage=engine.coverage(),
                           coverage_gaps=engine.coverage_gaps,
                           skipped_budget=engine.skipped_budget, not_planned=engine.not_planned)
            if r is not None:
                st, resp = r
                print(f"Console <- ingest {'partiel' if partial else 'final'} (HTTP {st}): {resp}",
                      flush=True)
        except Exception as e:  # noqa: BLE001 — l'ingest ne doit JAMAIS casser le run
            print(f"Console: échec ingest {'partiel' if partial else 'final'} ({e!r})", flush=True)

    def _checkpoint():
        """Appelé par le moteur (intra-vague + par vague) : flush PARTIEL, puis — si un SIGTERM de
        watchdog est arrivé — DÉCLENCHE l'arrêt gracieux via `_Terminate`. Le raise est posé À UNE
        FRONTIÈRE d'action (jamais pendant un flush ni un fire) -> pas de réentrance ni de double-envoi.

        Le déclenchement est aujourd'hui DOUBLÉ (défense en profondeur) : le moteur consulte le même
        `stop` à CHAQUE action, donc sans attendre le prochain checkpoint (25 actions par défaut).
        On garde le raise ici parce que la cadence du flush console et celle de l'arrêt restent des
        décisions distinctes, et parce que ce chemin est celui que couvrent les tests de durabilité."""
        _flush(partial=True)
        term = stop.reason()
        if term is not None:
            raise term

    # intervalle de checkpoint intra-vague (actions). Réglable via FORGE_INGEST_EVERY (défaut 25).
    every = 0
    if args.console:
        try:
            every = max(0, int(os.environ.get("FORGE_INGEST_EVERY", "25")))
        except ValueError:
            every = 25

    interruption = None
    # `with stop` : handlers SIGTERM/SIGINT posés pour TOUT le run (plus seulement sous --console) et
    # restaurés à la sortie, y compris sur exception.
    with stop:
        try:
            if args.console:
                engine.campaign(targets, brain, planner,
                                modules=modules, module_params=module_params,
                                checkpoint=_checkpoint, checkpoint_every=every)
            else:
                # chemin SANS console : appel HISTORIQUE (aucun kwarg de durabilité) -> byte-identique.
                engine.campaign(targets, brain, planner,
                                modules=modules, module_params=module_params)
        except Terminate as t:
            interruption = interruption_record(t, budget=stop.budget, engine=engine)
        except BaseException as exc:       # noqa: BLE001 — RÉÉMISE après le rendu (voir `finally`)
            # 3e cause : exception non rattrapée. Le rendu doit AVOIR LIEU (le travail est fait et le
            # ledger est intact) ; l'exception continue ensuite sa route pour que le code de sortie
            # reste honnête — un plantage ne doit pas se déguiser en run réussi.
            interruption = interruption_record(Terminate(CAUSE_ERROR, f"{type(exc).__name__}: {exc}"),
                                               budget=stop.budget, engine=engine)
            raise
        finally:
            cov = engine.coverage()
            print(f"Tirées={len(cov['fired'])}  Simulées={len(cov['dry_run'])}  "
                  f"Refusées={len(cov['vetoed'])}  Erreurs={len(cov['errors'])}  "
                  f"Déférées(budget)={len(engine.skipped_budget)}  Findings={len(engine.findings)}  "
                  f"Dups={engine.dups}  Run-records={len(engine.run_records)}")
            if engine.coverage_gaps:
                print("Lacunes de couverture (classes jamais tentées) :")
                for tgt, miss in engine.coverage_gaps.items():
                    print(f"  {tgt}: {', '.join(miss)}")
            if engine.not_planned:
                # bucket anti-lacune : modules sélectionnés/disponibles jamais ordonnancés par le plan.
                print(f"Modules disponibles non planifiés ({len(engine.not_planned)}) :")
                for kind, reason in engine.not_planned.items():
                    print(f"  {kind}: {reason}")
            if engine.not_attempted:
                print(f"Actions planifiées JAMAIS TENTÉES ({len(engine.not_attempted)} sur "
                      f"{engine.planned_total} ordonnée(s)) — aucun verdict émis pour elles.")
            if args.purple and engine.run_records:
                try:
                    n = purple.emit(args.purple, engine.run_records)
                    print(f"Run-records ATT&CK -> {args.purple} ({n})")
                except Exception as e:  # noqa: BLE001 — jamais au prix du rapport
                    print(f"[!] rendu : échec run-records ATT&CK ({e!r})", flush=True)
            # FLUSH FINAL : delta RESTANT + gaps/skipped/not_planned complets. `partial` : sur une fin
            # NORMALE (False) le run_job est marqué 'done' ; sur un arrêt anticipé (True) le statut
            # reste 'running' pour que le superviseur console le marque honnêtement 'timeout'.
            _render(args, engine, interruption, durations, ledger,
                    sink_flush=lambda: _flush(partial=bool(interruption)),
                    ledger_note="forge campaign end")
    return _exit_code(engine, interruption)


# ─────────────────────────────────────────────────────────────────────────────────────────────────
# RETEST — « ce finding tient-il encore ? », la question que forge ne savait pas poser.
#
# Il ne rejoue pas une campagne : il rejoue EXACTEMENT les couples (cible, module) qui avaient produit
# les findings retenus (cf. `forge/retest.py` pour l'association et les quatre verdicts). Tout passe
# par l'`Engine` normal — scope-guard, ROE, deux étages de débit, ledger : un retest n'ouvre aucune
# voie dérobée, il réutilise la seule qui existe.
# ─────────────────────────────────────────────────────────────────────────────────────────────────
def _retest_actions(pairs, module_params):
    """Construit les actions de re-tir. Les drapeaux `exploit`/`destructive` sont LUS SUR LE MODULE
    (registre), jamais devinés : un oracle d'exploitation doit exiger `allow_exploit` au retest
    exactement comme au premier tir, sinon un retest serait un contournement du plancher ROE.

    Un kind ABSENT du registre (module retiré, ToolSpec non rechargé) n'est pas inventé : l'action
    n'est pas créée et le finding correspondant sortira `UNVERIFIED` — son module ne peut pas tirer."""
    from ..modules import registry
    out, unknown = [], []
    for target, kind in pairs:
        mod = registry.get(kind)
        if mod is None:
            unknown.append((target, kind))
            continue
        out.append(Action(kind=kind, target=target,
                          exploit=bool(getattr(mod, "exploit", False)),
                          destructive=bool(getattr(mod, "destructive", False)),
                          desc=f"retest {kind} @ {target}",
                          params=dict(module_params.get(kind, {}))))
    return out, unknown


def _retest_print(rows, new_rows, counts, interruption):
    """Restitution texte. L'ordre des sections suit l'ordre de DÉCISION de l'opérateur : ce qui tient
    (le rapport peut partir), ce qui s'est affaibli, ce qu'on NE SAIT PAS (à relancer), ce qui a
    disparu. `UNVERIFIED` est imprimé AVANT `GONE` et jamais fondu avec lui : un trou de mesure
    appelle une action, une disparition prouvée n'en appelle aucune."""
    print(f"\n{'─' * 78}\nRETEST — {sum(counts.values())} finding(s) retesté(s)"
          + (" (run INTERROMPU : la couverture est partielle)" if interruption else ""))
    print(f"  {retest.HOLDS}={counts[retest.HOLDS]}  {retest.WEAKENED}={counts[retest.WEAKENED]}  "
          f"{retest.UNVERIFIED}={counts[retest.UNVERIFIED]}  {retest.GONE}={counts[retest.GONE]}")
    for v in retest.VERDICT_ORDER:
        bloc = [r for r in rows if r["verdict"] == v]
        if not bloc:
            continue
        print(f"\n[{v}] {len(bloc)}")
        for r in bloc:
            print(f"  · {r['severity']:<8} {r['target']} — {r['title']}")
            print(f"    module={r['module'] or '?'}  cible de tir={r['origin']}  "
                  f"cwe={r['cwe'] or '—'}  était={r['was']}" + (f" / est={r['now']}" if r['now'] else ""))
            print(f"    {r['why']}")
    if new_rows:
        print(f"\n[NOUVEAU] {len(new_rows)} finding(s) absent(s) du ledger d'origine")
        for r in new_rows:
            print(f"  · {r['severity']:<8} [{r['status']}] {r['target']} — {r['title']}")
    if counts[retest.UNVERIFIED]:
        print(f"\n⚠️  {counts[retest.UNVERIFIED]} finding(s) NON VÉRIFIÉ(S) — leur module n'a pas tiré. "
              f"Ce n'est PAS « corrigé » :\n    vérifier l'armement (--arm), le scope, la disponibilité "
              f"de l'outil, et les params que le ledger ne porte pas (--param KIND.KEY=VALUE).")


EXIT_UNVERIFIED = 3   # retest : rien ne tient, mais tout n'a pas été MESURÉ -> ni succès, ni échec


def _retest_exit(rows, appeared_rows):
    """Code de sortie d'un retest. TROIS issues, parce qu'il y a trois états du monde — et le défaut de
    la 1re version était d'en rendre deux, `UNVERIFIED` sortant en 0 comme `GONE` : une veille
    automatisée lisait donc « tout va bien » sur un run qui n'avait rien pu mesurer.

      `EXIT_VULN` (1)        au moins un `HOLDS`, ou une preuve RÉAPPARUE sous un autre libellé
                             (`appeared` au statut `vulnerable`) : il y a une vulnérabilité vivante ;
      `EXIT_UNVERIFIED` (3)  rien ne tient MAIS au moins un finding n'a pas été mesuré : l'absence de
                             `HOLDS` n'est pas une bonne nouvelle, c'est une mesure manquante ;
      `0`                    tout a été mesuré et rien ne tient. Le SEUL cas où 0 veut dire 0."""
    counts = retest.summary(rows)
    if counts[retest.HOLDS]:
        return EXIT_VULN
    if any(r.get("status") == retest.PROVEN for r in (appeared_rows or ())):
        return EXIT_VULN
    return EXIT_UNVERIFIED if counts[retest.UNVERIFIED] else 0


def _retest_emit(args, rows, new_rows, counts, interruption, n_entries, n_selected):
    """Rend les verdicts : JSON sur stdout (`--json`), texte sinon, et `--out` par-dessus.

    L'ÉCRITURE DE `--out` EST PROTÉGÉE, et c'est une correction : elle vivait dans le `finally` AVANT
    `_render`, donc un chemin non inscriptible levait `FileNotFoundError` et emportait le rapport, le
    checkpoint de ledger ET le sidecar de durées — exactement le défaut que l'en-tête de ce fichier
    documente comme ayant déjà coûté deux campagnes. Un rendu best-effort ne masque jamais le reste."""
    payload = {"prior": str(getattr(args, "prior", "")), "entries": n_entries,
               "retested": n_selected, "summary": counts, "verdicts": rows,
               "appeared": new_rows, "interrupted": bool(interruption)}
    if getattr(args, "json", False):
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        _retest_print(rows, new_rows, counts, interruption)
    out = getattr(args, "out", None)
    if out:
        try:
            Path(out).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"Verdicts -> {out}", file=(sys.stderr if getattr(args, "json", False) else sys.stdout))
        except OSError as e:
            print(f"[!] rendu : échec écriture de --out {out} ({e!r})", file=sys.stderr, flush=True)


def cmd_retest(args):
    """`forge retest --scope S --prior LEDGER` — re-prouve les findings d'un ledger déjà écrit.

    CODE DE SORTIE : cf. `_retest_exit` — trois issues, parce qu'il y a trois états du monde
    (`EXIT_VULN` si ça tient, `EXIT_UNVERIFIED` s'il reste une mesure manquante, `0` seulement quand
    tout a été mesuré et que rien ne tient).

    TOUTE LA PROGRESSION PASSE PAR `_chan`, défini AVANT la première impression : sous `--json`, stdout
    ne doit porter QUE du JSON analysable. La 1re version définissait ce canal au milieu de la
    fonction, après trois `print` déjà partis sur stdout — `json.loads(stdout)` échouait."""
    _register_toolspecs(args)
    _json = bool(getattr(args, "json", False))
    _chan = sys.stderr if _json else sys.stdout

    def _say(line):
        print(line, file=_chan, flush=True)

    scope = Scope.load(args.scope)
    _apply_run_rate(args, scope, say=_say)
    entries = retest.read_entries(args.prior)
    all_priors = retest.prior_findings(entries)
    selected = retest.select(all_priors, only_proven=not getattr(args, "all", False))
    pairs = retest.plan(selected)
    _say(f"Ledger lu : {args.prior} — {len(entries)} entrée(s), {len(all_priors)} finding(s), "
         f"{len(selected)} retenu(s) pour retest"
         + ("" if getattr(args, "all", False) else f" (statut '{retest.PROVEN}' seul ; --all pour tous)"))
    if not selected:
        _say("Rien à retester.")
        return 0

    module_params = dict(scope.module_params or {})
    for kind, p in _parse_cli_params(getattr(args, "param", None)).items():
        merged = dict(module_params.get(kind, {})); merged.update(p or {}); module_params[kind] = merged
    actions, unknown = _retest_actions(pairs, module_params)
    for target, kind in unknown:
        _say(f"[!] module inconnu du registre : '{kind}' (cible {target}) — "
             f"ses findings sortiront {retest.UNVERIFIED}.")
    _say(f"Plan de re-tir : {len(actions)} action(s) — "
         + ", ".join(f"{a.kind}@{a.target}" for a in actions[:8])
         + (" …" if len(actions) > 8 else ""))
    if getattr(args, "plan_only", False):
        return 0
    if not actions:
        rows = retest.verdicts(selected, [], set())
        _retest_emit(args, rows, [], retest.summary(rows), None, len(entries), len(selected))
        return _retest_exit(rows, [])

    ledger = Ledger(args.ledger) if args.ledger else None
    # MÉMOIRE FORCÉE À None — correction d'un défaut BLOQUANT (vérification adverse). `--memory` vient
    # du parseur d'engagement partagé ; avec le store du run d'origine, `memory.store(f)` rend False et
    # le finding REPRODUIT n'entre jamais dans `engine.findings` (`engine.py` : dedup). Mesuré : un
    # finding re-prouvé à l'identique sortait `GONE` au lieu de `HOLDS`, et le code de sortie perdait
    # son EXIT_VULN. Un retest doit voir ce qu'il vient de mesurer ; dédupliquer contre le passé est
    # exactement ce qu'il ne faut pas faire ici.
    if getattr(args, "memory", None):
        _say("[!] --memory est IGNORÉ par `retest` : dédupliquer contre le run d'origine ferait "
             "disparaître les findings REPRODUITS et les rendrait GONE à tort.")
    memory = None
    durations = _make_durations(args)
    _progress = _say
    stop = _make_stop(args, _progress)
    engine = Engine(scope, ledger=ledger, mode=args.mode, memory=memory, progress=_progress,
                    durations=durations, stop=stop.reason, remaining=_remaining_hook(stop),
                    evidence=_evidence_store(args, say=_progress))
    if args.arm:
        engine.arm(f"forge retest --arm ({args.reason or 'cli'})")
    for ap in (args.approve or []):
        engine.approve(ap)
    engine.planned_total = len(actions)
    interruption = None
    with stop:
        try:
            engine.run(actions)
        except Terminate as t:
            interruption = interruption_record(t, budget=stop.budget, engine=engine)
        except BaseException as exc:       # noqa: BLE001 — on RÉÉMET après avoir rendu (voir finally)
            interruption = interruption_record(Terminate(CAUSE_ERROR, f"{type(exc).__name__}: {exc}"),
                                               budget=stop.budget, engine=engine)
            raise
        finally:
            if interruption is not None:
                done = {r["action"] for r in engine.results}
                engine.not_attempted = [a for a in actions if a.id not in done]
                interruption["not_attempted"] = len(engine.not_attempted)
            cov = engine.coverage()
            measured = retest.measured_pairs(cov)
            unmeasured = retest.unmeasured_reasons(cov)
            _say(f"Tirées={len(cov['fired'])} (dont MESURÉES={len(measured)})  "
                 f"Simulées={len(cov['dry_run'])}  Refusées={len(cov['vetoed'])}  "
                 f"Erreurs={len(cov['errors'])}  Findings={len(engine.findings)}")
            rows = retest.verdicts(selected, engine.findings, measured, unmeasured)
            new_rows = retest.appeared(all_priors, engine.findings)
            _retest_emit(args, rows, new_rows, retest.summary(rows), interruption,
                         len(entries), len(selected))
            # `_render` imprime sur stdout (rapport, « Rapport -> … »). Sous `--json` on le dévie
            # vers stderr : son rendu reste COMPLET, mais stdout demeure du JSON analysable.
            with contextlib.redirect_stdout(_chan):
                _render(args, engine, interruption, durations, ledger, ledger_note="forge retest end")
    return _retest_exit(rows, new_rows)


# ======================================================================================
#  forge evidence — LIRE les preuves capturées (et les VÉRIFIER)
# ======================================================================================
def cmd_evidence(args):
    """Rend les échanges de preuve sous forme d'échange HTTP brut — la forme qu'on COLLE dans un
    rapport — et vérifie leur intégrité.

    DEUX VÉRIFICATIONS DISTINCTES, et c'est une correction assumée : la première version annonçait
    que `--verify` disait « ce fichier est bien celui auquel le ledger signé s'est engagé ». C'était
    FAUX — elle ne lisait aucun ledger. Vérification adverse : **5 altérations sur 5** passaient en
    sortie 0, dont un lot SUPPRIMÉ, un lot AJOUTÉ et un contenu falsifié avec hachage recalculé.

      `--verify`             : chaque lot est-il cohérent AVEC LUI-MÊME ? (hachage de contenu)
      `--verify --ledger L`  : + le magasin et le ledger se recouvrent-ils ? (lots référencés et
                               absents, lots présents et non référencés) — c'est CELLE-LÀ qui
                               attrape une suppression ou un ajout.

    Codes de sortie : 0 = tout concorde ; 1 = au moins une incohérence ; 2 = magasin illisible ou
    référence absente. Un magasin INEXISTANT est une erreur (2), pas un succès : la première version
    rendait 0 et un test l'épinglait comme voulu — « rien à vérifier » n'est pas « tout va bien »."""
    if not os.path.exists(args.store):
        print(f"[!] magasin de preuves introuvable : {args.store}", file=sys.stderr)
        return 2
    store = evidence.load(args.store)
    bad = evidence.verify(args.store)
    cross = (evidence.cross_check(args.store, args.ledger) if getattr(args, "ledger", None)
             else None)

    if args.verify:
        rep = {"store": args.store, "bundles": len(store), "mismatched": bad}
        if cross is not None:
            rep["ledger"] = args.ledger
            rep["missing"] = cross["missing"]
            rep["unreferenced"] = cross["unreferenced"]
        if args.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            if bad:
                print(f"[!] {len(bad)} lot(s) dont le hachage NE correspond PAS au contenu :")
                for ref in bad:
                    print(f"    {ref}")
            else:
                print(f"[+] {len(store)} lot(s) : chaque hachage concorde avec son contenu.")
            if cross is None:
                print("[*] ledger NON croisé (--ledger absent) : une suppression ou un ajout de lot "
                      "ne serait PAS détectée par ce seul contrôle.")
            else:
                if cross["missing"]:
                    print(f"[!] {len(cross['missing'])} lot(s) RÉFÉRENCÉ(S) par le ledger et ABSENT(S) "
                          f"du magasin (suppression, ou preuve jamais écrite) :")
                    for ref in cross["missing"]:
                        print(f"    {ref}")
                if cross["unreferenced"]:
                    print(f"[*] {len(cross['unreferenced'])} lot(s) présent(s) mais référencé(s) par "
                          f"AUCUN finding du ledger (ajout, ou résidu d'un autre run) :")
                    for ref in cross["unreferenced"]:
                        print(f"    {ref}")
                if not (bad or cross["missing"] or cross["unreferenced"]):
                    print("[+] magasin et ledger se recouvrent exactement.")
        incoherent = bool(bad) or bool(cross and (cross["missing"] or cross["unreferenced"]))
        return 1 if incoherent else 0

    refs = [args.ref] if args.ref else sorted(store)
    missing = [r for r in refs if r not in store]
    if missing:
        print(f"[!] référence absente du magasin : {', '.join(missing)}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({r: store[r] for r in refs}, ensure_ascii=False, indent=2))
        return 1 if bad else 0

    for ref in refs:
        flag = "  [!] HACHAGE NON CONCORDANT" if ref in bad else ""
        print(f"\n=== preuve {ref} — {len(store[ref])} échange(s){flag} ===")
        for i, ex in enumerate(store[ref], 1):
            print(f"\n--- échange {i}/{len(store[ref])} ---")
            print(report_engagement.http_block(ex))
    return 1 if bad else 0
