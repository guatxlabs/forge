# SPDX-License-Identifier: AGPL-3.0-or-later
"""Retest — un finding déjà consigné TIENT-IL ENCORE ? Et la distinction qui fait tout le module :
« je n'ai rien retrouvé » n'est PAS « c'est corrigé ».

POURQUOI CE MODULE EXISTE. Entre la découverte d'un finding et sa soumission il s'écoule des jours
(instruction, rédaction, file d'attente). Pendant ce temps la cible bouge : un correctif est déployé,
un WAF est resserré, une route disparaît. Soumettre un finding périmé coûte au chasseur plus qu'un
crédit — c'est un rapport qui part avec une preuve que le triager ne reproduira pas. Forge savait
PROUVER (34 oracles à preuve) ; il ne savait pas RE-PROUVER. Rien dans l'arbre ne portait le mot
(`grep -rn "retest" forge/` : aucune occurrence avant ce module).

LE PIVOT EST LE LEDGER, ET C'EST DÉLIBÉRÉ. On ne redemande pas à l'opérateur ce qu'il a déjà
enregistré : un ledger d'engagement porte DÉJÀ les deux moitiés du problème.

  · `kind="finding"`           -> CE QU'on avait trouvé (le dict complet d'un `schema.Finding`)
  · `kind="purple.runrecord"`  -> QUI l'avait trouvé : `{target, kind, fired, ...}`, un par action TIRÉE

Conséquence pratique majeure : le retest fonctionne sur les ledgers **déjà écrits**, sans avoir rien
instrumenté à l'avance. Les campagnes passées sont rejouables telles quelles.

L'ASSOCIATION finding -> module, ET SA PREUVE DE SOLIDITÉ. Un finding ne porte pas le `kind` du
module qui l'a émis (`detail.tool` est une chaîne CHOISIE PAR LE MODULE — « ffuf », « urllib » —, pas
un kind du registre : s'y fier donnerait un plan de retest intirable). On l'associe donc par la
SÉQUENCE : `engine._apply` écrit les findings d'une action PUIS, immédiatement, le `purple.runrecord`
de cette même action. Un `finding` appartient donc au PREMIER `purple.runrecord` de séquence
supérieure. Cette règle n'est pas une supposition sur l'ordonnancement : la phase qui écrit est
SÉRIELLE sur le thread principal — « PHASE 2 (SÉRIELLE, thread principal, ordre d'action) »,
`engine.py` — y compris sous le chemin parallèle, où seuls les TIRS (`_decide_blocking`, sans effet de
bord) sont distribués aux workers. Les entrées d'autres `kind` (console, checkpoints, décisions ROE)
sont simplement TRAVERSÉES, ce qui rend l'association insensible à l'entrelacement multi-processus
console Rust / moteur Python sur un même fichier.

ON RE-TIRE LA CIBLE DE L'ACTION, PAS CELLE DU FINDING. Un module de découverte émet des findings sur
des cibles DÉRIVÉES (`engine` : `if dst and dst != action.target`) — un sous-domaine, une origine, un
endpoint. Re-tirer le module sur la cible dérivée ne reproduirait pas le chemin qui l'avait fait
apparaître. On retire donc toujours sur `origin` (la cible du run-record), en gardant `target` (celle
du finding) comme clé de comparaison. Confondre les deux donnerait un retest qui ne retrouve rien et
conclurait « corrigé » sur toute la ligne.

LES QUATRE VERDICTS, ET POURQUOI IL Y EN A QUATRE. Un retest naïf en rend deux (retrouvé / pas
retrouvé) et c'est précisément l'erreur de mesure que ce dépôt documente partout ailleurs : lire un
blocage comme un résultat. Si le module n'a pas pu TIRER — hors scope désormais, cible injoignable,
outil absent, veto ROE, module non armé — alors on ne sait RIEN, et le dire est la seule sortie
honnête.

    HOLDS       le finding est retrouvé À L'IDENTIQUE et toujours au statut `vulnerable`
    WEAKENED    retrouvé sans sa preuve, OU sa classe est encore là sous un autre libellé
    GONE        le module a RÉELLEMENT MESURÉ sur la cible d'origine et ni le finding ni sa classe
                ne sont revenus
    UNVERIFIED  le module n'a pas tiré, OU a tiré sans rien mesurer -> aucune conclusion possible.
                JAMAIS compté comme corrigé

`GONE` n'est donc accessible QUE derrière une preuve de MESURE (`measured_pairs`). C'est le Gate
Impact appliqué à la mesure inverse : on n'affirme pas plus une disparition qu'une vulnérabilité sans
la preuve correspondante.

⚠️ LA PREMIÈRE VERSION DE CE MODULE A ÉCHOUÉ ICI, ET LA LEÇON VAUT PLUS QUE LA CORRECTION. Elle lisait
`coverage()['fired']` comme « le module a mesuré », alors qu'un verdict ROE `FIRE` dit seulement qu'il
a été APPELÉ. Vérification adverse : les **43 oracles du registre** lancés contre un port fermé
rendaient **43 `GONE`** — précisément le « corrigé » que ce module prétendait interdire, et
systématiquement sur les classes les mieux payées (un retest XSS, traversal ou SQLi sans `--param`
tombait dedans). Le dépôt portait DÉJÀ le vocabulaire qui tranche : « `skipped` = pas vérifié,
`tested` = vérifié, rien trouvé » (`modules/oracle.py`). L'invariant tenait dans la bibliothèque pure
et se perdait au niveau du CLI, là où il compte — un invariant ne vaut que mesuré de bout en bout.

CE QUE CE MODULE NE FAIT PAS, ET IL FAUT LE SAVOIR AVANT DE LIRE SES VERDICTS :
  · les PARAMÈTRES de module ne sont pas dans le ledger (`action.params` n'est pas journalisé). Un
    oracle qui exigeait une configuration — collecteur OAST (`callback_base`), wordlist, identifiants
    des deux comptes — doit la recevoir À NOUVEAU (`--param`). Sans elle il rendra « config manquante »
    et son finding sortira `UNVERIFIED`, pas `GONE` : le défaut de configuration est bien un défaut de
    mesure, et il est classé comme tel ;
  · il ne RE-SOUMET rien, ne modifie aucun rapport, n'écrit dans aucune base. Il rend un verdict ;
  · il n'invente aucun chemin d'exécution : le re-tir passe par l'`Engine` normal, donc par le
    scope-guard, le ROE, les deux étages de débit et le ledger. Un retest n'est pas une voie dérobée.

Zéro dépendance (stdlib). Aucun réseau : ce module LIT et COMPARE ; c'est l'`Engine` qui émet.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Les deux `kind` d'entrées de ledger dont ce module a besoin. Toute autre entrée est TRAVERSÉE
# (cf. §association) : c'est ce qui rend la lecture insensible aux entrées de la console Rust.
K_FINDING = "finding"
K_RUNRECORD = "purple.runrecord"
#: BARRIÈRES DE BLOC D'ACTION. `engine._apply` écrit, pour UNE action : `roe.decision` -> `finding`(s)
#: -> `purple.runrecord`. La `roe.decision` est donc le DÉBUT d'un bloc, et `engine.error` sa fin
#: PRÉMATURÉE. Les traiter comme barrières ferme le défaut suivant, trouvé en vérification adverse :
#: si `_apply` échoue APRÈS l'écriture d'un finding et AVANT celle de son run-record (finding non
#: sérialisable, SIGKILL, erreur de signature), le finding ORPHELIN héritait du run-record de l'action
#: SUIVANTE — donc d'un module qui ne l'a jamais produit. Le plan re-tirait le mauvais module et le
#: verdict pouvait sortir `GONE` sans que le vrai module ait jamais été rejoué.
#: La prémisse « phase 2 sérielle » reste vraie ; elle ne garantissait simplement pas l'ATOMICITÉ du
#: couple finding+run-record, et c'est l'atomicité que ces barrières remplacent.
K_BARRIERS = ("roe.decision", "engine.error")

# Statut proof-implying du schéma. Un seul, et il est garanti par deux gates (`Module.finding` +
# `Finding.__post_init__`) : un retest n'a donc pas à re-juger la preuve, seulement à la relire.
PROVEN = "vulnerable"

HOLDS = "HOLDS"
WEAKENED = "WEAKENED"
GONE = "GONE"
UNVERIFIED = "UNVERIFIED"

# Ordre de GRAVITÉ pour la restitution : ce qui demande une décision d'abord. `HOLDS` en tête parce
# qu'il est la bonne nouvelle actionnable (le rapport peut partir) ; `UNVERIFIED` avant `GONE` parce
# qu'un trou de mesure appelle une action de l'opérateur, là où une disparition prouvée n'en appelle
# aucune.
VERDICT_ORDER = (HOLDS, WEAKENED, UNVERIFIED, GONE)


@dataclass(frozen=True)
class PriorFinding:
    """Un finding LU dans un ledger, augmenté de ce qu'il faut pour le re-tirer.

    `target` est la cible du FINDING (clé de comparaison) ; `origin` celle de l'ACTION qui l'a émis
    (cible à re-tirer). Les deux diffèrent dès qu'un module de découverte a dérivé une cible — cf. le
    §« on re-tire la cible de l'action » de l'en-tête. `kind` vide = association impossible (aucun
    run-record après ce finding : ledger tronqué, ou campagne interrompue entre les deux écritures)
    -> le finding est inévitablement `UNVERIFIED`, et c'est le bon verdict."""

    target: str
    origin: str
    kind: str
    title: str
    cwe: str
    severity: str
    status: str
    seq: int

    @property
    def key(self) -> tuple[str, str, str]:
        """Identité d'un finding ENTRE DEUX RUNS. (cible, CWE, titre NORMALISÉ) : la cible et la CWE
        situent la classe, le titre discrimine deux instances d'une même classe sur une même cible
        (deux paramètres réfléchis distincts, par exemple). On n'inclut ni `evidence` ni `poc` — ils
        portent des valeurs mesurées (longueurs, horodatages, jetons) qui changent d'un run à l'autre :
        les comparer ferait sortir `GONE` sur un finding parfaitement intact.

        LE TITRE EST NORMALISÉ, et c'est une correction (vérification adverse) : plusieurs oracles
        EMBARQUENT une valeur mesurée DANS leur titre — un nombre de succès de race, un identifiant de
        session. Une preuve reformée avec un compte différent portait donc un titre différent et sortait
        `GONE`, pendant que la même preuve réapparaissait en `[NOUVEAU]`. Cf. `_norm_title`."""
        return (self.target, self.cwe, _norm_title(self.title))

    @property
    def class_key(self) -> tuple[str, str]:
        """Identité de CLASSE (cible, CWE), sans le titre. Sert de filet : si le titre exact a changé
        mais que la classe est toujours présente sur la cible, le verdict est `WEAKENED`, jamais
        `GONE`. Les oracles emploient en effet des titres DIFFÉRENTS selon qu'ils prouvent ou non
        (« X confirmé » vs « X non confirmé ») : sans ce filet, `WEAKENED` était inatteignable pour
        eux et chaque preuve affaiblie se lisait « corrigée »."""
        return (self.target, self.cwe)

    @property
    def proven(self) -> bool:
        return self.status == PROVEN


def read_entries(path: str | Path) -> list[dict[str, Any]]:
    """Lit un ledger JSONL et rend ses entrées, DANS L'ORDRE DU FICHIER.

    TOLÉRANT PAR CONCEPTION : une ligne vide ou illisible est SAUTÉE au lieu de faire échouer la
    lecture. Un ledger peut porter une dernière ligne tronquée (crash sans `\\n` final — `ledger.py`
    le prévoit explicitement et sait la contourner à l'append) ; refuser de lire les 2 456 entrées
    saines à cause de la 2 457ᵉ serait un comportement absurde pour un outil de relecture.

    ⚠️ Ce module ne VÉRIFIE PAS la chaîne de hachage : ce n'est pas son travail et le prétendre
    serait trompeur. L'intégrité se vérifie avec `forge ledger verify` (chaîne + signatures + HWM
    anti-troncature). Un retest lit un ledger comme une source d'INTENTION — quoi re-tirer — pas
    comme une pièce à conviction. L'opérateur qui veut les deux lance les deux."""
    out: list[dict[str, Any]] = []
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except (ValueError, TypeError):
            continue                       # ligne corrompue/tronquée : sautée, jamais fatale
        if isinstance(rec, dict):
            out.append(rec)
    return out


def _seq_of(rec: dict[str, Any], fallback: int) -> int:
    """`seq` de l'entrée, ou son rang dans le fichier à défaut. Un `seq` absent/non entier ne doit pas
    casser l'ordre : le rang de lecture est un substitut monotone parfaitement suffisant ici."""
    try:
        return int(rec["seq"])
    except (KeyError, TypeError, ValueError):
        return fallback


def prior_findings(entries: list[dict[str, Any]]) -> list[PriorFinding]:
    """Reconstruit les findings du ledger, chacun associé au module qui l'a émis.

    ALGORITHME, en un passage ARRIÈRE. On parcourt les entrées de la fin vers le début en retenant le
    DERNIER run-record vu ; comme les findings d'une action PRÉCÈDENT son run-record, ce « dernier vu »
    est, pour tout finding rencontré ensuite, exactement le PREMIER run-record qui le suit dans le
    fichier — l'association cherchée, obtenue sans recherche imbriquée.

    Un finding situé APRÈS le dernier run-record du fichier (campagne coupée entre les deux écritures)
    ne trouve aucun successeur : il sort avec `kind=""`/`origin=target`, donc `UNVERIFIED`. On ne
    devine pas un module pour pouvoir afficher un verdict."""
    out: list[PriorFinding] = []
    pending_kind, pending_origin = "", ""
    for rank in range(len(entries) - 1, -1, -1):
        rec = entries[rank]
        kind = rec.get("kind")
        detail = rec.get("detail")
        if not isinstance(detail, dict):
            continue
        if kind == K_RUNRECORD:
            # On ne retient QUE les tirs RÉELS : un run-record `fired=False` ne décrit pas une action
            # qui a émis des findings, il ne peut donc pas être le propriétaire de ceux qui précèdent.
            if detail.get("fired", True):
                pending_kind = str(detail.get("kind") or "")
                pending_origin = str(detail.get("target") or "")
            else:
                pending_kind, pending_origin = "", ""
            continue
        if kind in K_BARRIERS:
            # Début de bloc d'action (`roe.decision`) ou fin prématurée (`engine.error`) : tout
            # finding rencontré AU-DELÀ appartient à une AUTRE action -> on cesse de lui prêter ce
            # run-record. C'est ce qui empêche un finding orphelin d'hériter du module du voisin.
            pending_kind, pending_origin = "", ""
            continue
        if kind != K_FINDING:
            continue                       # entrée d'un autre type : traversée (console, checkpoint)
        target = str(detail.get("target") or "")
        out.append(PriorFinding(
            target=target,
            origin=pending_origin or target,
            kind=pending_kind,
            title=str(detail.get("title") or ""),
            cwe=str(detail.get("cwe") or detail.get("category") or ""),
            severity=str(detail.get("severity") or "INFO"),
            status=str(detail.get("status") or "tested"),
            seq=_seq_of(rec, rank),
        ))
    out.reverse()                          # restitue l'ordre du fichier (le parcours était arrière)
    return out


def select(priors: list[PriorFinding], only_proven: bool = True) -> list[PriorFinding]:
    """Les findings à retester. Par défaut les SEULS `vulnerable` : ce sont eux qui partent en rapport,
    donc eux dont la péremption coûte quelque chose. `only_proven=False` reteste tout (utile pour
    reprendre une piste `tested` parkée, bien plus bruyant). DÉDUPLIQUÉ sur la clé d'identité en
    gardant la PREMIÈRE occurrence : un même finding ré-émis par deux actions ne doit produire qu'une
    ligne de verdict."""
    seen: set[tuple[str, str, str]] = set()
    out: list[PriorFinding] = []
    for p in priors:
        if only_proven and not p.proven:
            continue
        if p.key in seen:
            continue
        seen.add(p.key)
        out.append(p)
    return out


def plan(priors: list[PriorFinding]) -> list[tuple[str, str]]:
    """Le plan de re-tir : les couples `(origin, kind)` DISTINCTS à ré-exécuter, dans l'ordre de
    première apparition (déterministe, donc rejouable et diffable).

    MINIMALITÉ VOULUE : on ne rejoue pas la campagne, on rejoue ce qui a produit les findings retenus.
    Dix findings issus d'un même module sur une même cible = UN couple = UN tir. C'est ce qui rend un
    retest compatible avec la clause « pas de gros trafic réseau » que porte la quasi-totalité des
    programmes — un retest doit pouvoir se lancer souvent, sinon il ne sera pas lancé.

    Les couples sans `kind` (association impossible) sont ÉCARTÉS du plan : rien à tirer. Leurs
    findings resteront `UNVERIFIED`, ce que `verdicts()` conclut sans avoir besoin du plan."""
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for p in priors:
        if not p.kind or not p.origin:
            continue
        pair = (p.origin, p.kind)
        if pair in seen:
            continue
        seen.add(pair)
        out.append(pair)
    return out


def _not_measured(res: dict[str, Any]) -> str:
    """Pourquoi ce tir N'A RIEN MESURÉ, ou "" s'il a mesuré. C'est LA fonction qui garde `GONE`.

    ⚠️ CORRECTION D'UN DÉFAUT BLOQUANT DE LA PREMIÈRE VERSION DE CE MODULE, trouvé en vérification
    adverse. Elle lisait `coverage()['fired']` comme « le module a mesuré ». C'est FAUX : un verdict
    ROE `FIRE` dit seulement que le module a été **appelé**. Un oracle appelé sans sa configuration,
    ou dont la cible ne répond pas, émet un finding `status='skipped'` et ne mesure RIEN. Mesure de
    l'écart : les **43 oracles du registre** lancés contre un port fermé rendaient **43 `GONE`** —
    exactement le verdict « corrigé » que ce module promet d'interdire, et sur les classes les mieux
    payées (un retest XSS, traversal ou SQLi sans `--param` tombait dedans systématiquement).

    Le dépôt portait DÉJÀ le vocabulaire qui tranche, et je ne l'avais pas lu : « `skipped` = pas
    vérifié, `tested` = vérifié, rien trouvé » (`modules/oracle.py`, `Oracle.degraded`). Le même
    défaut de classe — une affirmation plus large que ce qu'elle recouvre — y est documenté comme
    « le mode d'échec le plus cher du projet ». Ce module le reproduisait à l'envers.

    TROIS PREUVES DE NON-MESURE, toutes POSITIVES (on n'infère jamais la mesure d'une absence) :
      1. un finding `status='skipped'` émis par ce tir -> l'oracle DIT qu'il n'a pas vérifié ;
      2. une raison « rate-limited » -> le moteur a constaté des 429/WAF PERSISTANTS après back-off
         (`engine.py`, relu sur le compteur du throttle). Un WAF qui coupe n'est pas un correctif ;
      3. aucun finding émis du tout ALORS QUE la sortie est illisible -> traité comme mesuré (cf.
         ci-dessous), car c'est le cas LÉGITIME de `GONE`.

    Un tir qui a mesuré et n'a rien trouvé rend `output=[]` : c'est le seul `GONE` honnête."""
    for reason in res.get("reasons") or ():
        if "rate-limited" in str(reason):
            return "blocage 429/WAF persistant pendant le re-tir (le débit, pas un correctif)"
    out = res.get("output")
    if isinstance(out, list):
        for d in out:
            if isinstance(d, dict) and d.get("status") == "skipped":
                ev = str(d.get("title") or "").strip()
                return f"le module a répondu « non vérifié »{f' : {ev}' if ev else ''}"
    return ""


def measured_pairs(coverage: dict[str, Any]) -> set[tuple[str, str]]:
    """Les couples `(target, kind)` qui ont RÉELLEMENT MESURÉ, lus sur `Engine.coverage()`.

    C'EST LA PIÈCE QUI AUTORISE `GONE`, et elle exige DEUX choses, pas une :
      · un verdict ROE `FIRE` — on ne lit ni `dry_run` (simulé : aucune requête émise), ni `vetoed`
        (refusé par le ROE), ni `errors` (crash, SKIP, cible injoignable) ;
      · ET l'absence de preuve de non-mesure (`_not_measured`) — un tir qui a eu lieu sans rien
        mesurer ne conclut pas davantage qu'un tir qui n'a pas eu lieu."""
    out: set[tuple[str, str]] = set()
    for r in (coverage or {}).get("fired") or ():
        if isinstance(r, dict) and not _not_measured(r):
            out.add((str(r.get("target") or ""), str(r.get("kind") or "")))
    return out


def unmeasured_reasons(coverage: dict[str, Any]) -> dict[tuple[str, str], str]:
    """Les couples qui ont TIRÉ SANS MESURER, avec la raison — pour que le verdict la DISE. Un
    `UNVERIFIED` muet renverrait l'opérateur à ses hypothèses ; celui-ci nomme ce qui a manqué."""
    out: dict[tuple[str, str], str] = {}
    for r in (coverage or {}).get("fired") or ():
        if not isinstance(r, dict):
            continue
        why = _not_measured(r)
        if why:
            out.setdefault((str(r.get("target") or ""), str(r.get("kind") or "")), why)
    return out


#: Alias RÉTRO-COMPATIBLE, et DÉLIBÉRÉMENT un simple renvoi vers `measured_pairs` : tout appelant
#: qui demande « les couples tirés » pour en déduire un `GONE` doit obtenir les couples MESURÉS.
#: Laisser un `fired_pairs` laxiste à côté rouvrirait le défaut par la porte de service.
fired_pairs = measured_pairs


def _norm_title(title: str) -> str:
    """Titre réduit à sa FORME, pour comparer deux runs sans comparer leurs mesures.

    Les suites de chiffres deviennent `#` et les blancs sont normalisés. Plusieurs oracles mettent une
    valeur MESURÉE dans leur titre (`f"… {successes} succès"`, un identifiant de session) : sans cette
    réduction, « 3 succès » et « 5 succès » sont deux findings différents, le premier sort `GONE` et le
    second `[NOUVEAU]` — pour une seule et même vulnérabilité, toujours présente.

    On ne réduit RIEN d'autre : les mots du titre restent le discriminant entre deux instances d'une
    même classe sur une même cible. Normaliser plus loin (casse, ponctuation) rapprocherait des
    findings réellement distincts et ferait apparaître de faux `HOLDS`, l'erreur symétrique et plus
    coûteuse encore (un rapport soumis sur une preuve qui n'est plus la bonne)."""
    out, digits = [], False
    for ch in str(title or ""):
        if ch.isdigit():
            if not digits:
                out.append("#")
            digits = True
        else:
            digits = False
            out.append(ch)
    return " ".join("".join(out).split())


def _index(findings: list[Any]) -> tuple[dict[tuple[str, str, str], dict[str, Any]],
                                         dict[tuple[str, str], dict[str, Any]]]:
    """Indexe les findings d'un run, par clé d'identité ET par clé de CLASSE.

    Accepte des `Finding` ou des dicts : le CLI tient des objets, les tests et les importeurs des
    dicts. Le PLUS FORT gagne en cas de collision — si une clé revient à la fois `vulnerable` et
    `tested`, c'est la preuve qui compte, sans quoi l'ordre d'émission déciderait du verdict.

    Les findings `skipped` sont ÉCARTÉS des deux index : ils disent « je n'ai pas vérifié » et ne
    peuvent donc ni confirmer un finding antérieur, ni compter comme une nouveauté."""
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    by_class: dict[tuple[str, str], dict[str, Any]] = {}
    for f in findings or ():
        d = f if isinstance(f, dict) else (f.to_dict() if hasattr(f, "to_dict") else None)
        if not isinstance(d, dict) or d.get("status") == "skipped":
            continue
        target = str(d.get("target") or "")
        cwe = str(d.get("cwe") or d.get("category") or "")
        for store, k in ((by_key, (target, cwe, _norm_title(d.get("title") or ""))),
                         (by_class, (target, cwe))):
            prev = store.get(k)
            if prev is None or (d.get("status") == PROVEN and prev.get("status") != PROVEN):
                store[k] = d
    return by_key, by_class


def verdicts(priors: list[PriorFinding], new_findings: list[Any],
             measured: set[tuple[str, str]],
             unmeasured: dict[tuple[str, str], str] | None = None) -> list[dict[str, Any]]:
    """Un verdict par finding retenu. `priors` sort de `select()`, `measured` de `measured_pairs()`,
    et `unmeasured` (optionnel) de `unmeasured_reasons()` pour que l'`UNVERIFIED` NOMME ce qui a manqué.

    L'ORDRE DES TESTS EST LE FOND DU MODULE. La preuve de MESURE est interrogée AVANT la recherche du
    finding : sans elle, une absence n'a aucune valeur informative et doit sortir `UNVERIFIED`, jamais
    `GONE`. Inverser ces deux blocs transformerait silencieusement chaque blocage WAF, chaque outil
    manquant, chaque veto ROE et chaque oracle sans configuration en « vulnérabilité corrigée » — le
    mode de défaillance le plus coûteux qu'un outil de retest puisse avoir, puisqu'il ferait abandonner
    des findings valides.

    LA RECHERCHE SE FAIT EN DEUX TEMPS, et c'est l'autre correction : clé exacte d'abord, clé de
    CLASSE ensuite. Un titre qui a changé (valeur mesurée incluse dans le libellé, ou libellé de
    non-preuve distinct du libellé de preuve) ne vaut pas une disparition — il vaut `WEAKENED`."""
    by_key, by_class = _index(new_findings)
    reasons = dict(unmeasured or {})
    out: list[dict[str, Any]] = []
    for p in priors:
        row: dict[str, Any] = {"target": p.target, "origin": p.origin, "module": p.kind,
                               "title": p.title, "cwe": p.cwe, "severity": p.severity,
                               "was": p.status, "seq": p.seq}
        pair = (p.origin, p.kind)
        if not p.kind:
            row.update(verdict=UNVERIFIED, now="",
                       why="module non associable dans le ledger (aucun run-record dans le bloc "
                           "d'action de ce finding)")
        elif pair not in measured:
            detail = reasons.get(pair)
            row.update(verdict=UNVERIFIED, now="",
                       why=(f"'{p.kind}' a tiré sur {p.origin} mais n'a RIEN mesuré — {detail}"
                            if detail else
                            f"'{p.kind}' n'a pas tiré sur {p.origin} (hors scope, veto ROE, outil "
                            f"absent, cible injoignable, ou run non armé)"))
        else:
            found = by_key.get(p.key)
            if found is not None:
                now = str(found.get("status") or "")
                row.update(now=now,
                           verdict=(HOLDS if now == PROVEN else WEAKENED),
                           why=("preuve reformée à l'identique" if now == PROVEN
                                else f"retrouvé mais statut '{now}' : la preuve ne se reforme plus"))
            else:
                near = by_class.get(p.class_key)
                if near is not None:
                    row.update(verdict=WEAKENED, now=str(near.get("status") or ""),
                               why=f"la classe est toujours présente sur {p.target} sous un AUTRE "
                                   f"libellé (« {str(near.get('title') or '')[:80]} ») : titre "
                                   f"changé ou preuve dégradée, pas une disparition")
                else:
                    row.update(verdict=GONE, now="",
                               why=f"'{p.kind}' a MESURÉ sur {p.origin} et ni ce finding ni sa "
                                   f"classe ({p.cwe or 'sans CWE'}) ne sont revenus")
        out.append(row)
    out.sort(key=lambda r: (VERDICT_ORDER.index(r["verdict"]), r["target"], r["title"]))
    return out


def appeared(priors_all: list[PriorFinding], new_findings: list[Any]) -> list[dict[str, Any]]:
    """Les findings du retest ABSENTS du ledger d'origine — restitués à part.

    Un retest re-tire des modules sur des cibles : il peut trouver du NEUF (la cible a changé, un
    correctif en a ouvert un autre). Le taire serait jeter une mesure déjà payée. On compare contre
    TOUS les findings du ledger (`priors_all`, pas la sélection) pour ne pas annoncer « nouveau » ce
    qui était simplement consigné au statut `tested`."""
    known = {p.key for p in priors_all}
    by_key, _ = _index(new_findings)
    out: list[dict[str, Any]] = []
    for key, d in by_key.items():
        if key in known:
            continue
        out.append({"target": key[0], "cwe": key[1], "title": str(d.get("title") or ""),
                    "severity": str(d.get("severity") or "INFO"),
                    "status": str(d.get("status") or "tested")})
    out.sort(key=lambda r: (r["target"], r["title"]))
    return out


def summary(rows: list[dict[str, Any]]) -> dict[str, int]:
    """Décompte par verdict, toutes les clés TOUJOURS présentes (même à zéro) : un consommateur —
    rapport, CI, console — lit des clés fixes et n'a pas à gérer l'absence."""
    counts = {v: 0 for v in VERDICT_ORDER}
    for r in rows or ():
        v = r.get("verdict")
        if v in counts:
            counts[v] += 1
    return counts
