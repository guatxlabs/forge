# SPDX-License-Identifier: AGPL-3.0-or-later
"""`forge traffic` et `forge preflight` — alimenter les oracles depuis une navigation réelle, et
vérifier les sessions avant de tirer (cf. `forge/traffic.py`, `forge/preflight.py`).

`traffic` n'émet AUCUNE requête : il lit des fichiers et écrit des fichiers. Le scope qu'il produit
porte le matériel de session des deux comptes : il est écrit en 0600 et son contenu n'est jamais
imprimé — la sortie console ne donne que des compteurs et des noms d'en-têtes.

`preflight` émet des GET bornés (cf. le module) ; avec `--write`, il réécrit le scope (0600) en y
complétant les marqueurs dérivés en direct.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from ..roe import Scope
from .. import traffic as _traffic
from .. import preflight as _preflight


def _write_secret(path: Path, data) -> None:
    """Écrit `data` en JSON dans un fichier créé 0600 (jamais lisible par un autre compte, même
    brièvement : le mode est posé à la création, pas après)."""
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.chmod(path, 0o600)


def _load(path):
    return _traffic.parse_traffic(Path(path).read_text(encoding="utf-8"))


def cmd_traffic(args):
    scope = Scope.load(args.scope)
    attacker = _load(args.attacker)
    victim = _load(args.victim) if args.victim else None
    kept, sel = _traffic.select(attacker, scope)
    actions, act = _traffic.build_actions(kept, include_writes=args.include_writes,
                                          max_params=args.max_params)
    Path(args.out_actions).write_text(json.dumps(actions, ensure_ascii=False, indent=2) + "\n",
                                      encoding="utf-8")
    print(f"# Trafic attaquant : {sel['total']} requête(s) — {sel['retenus']} route(s) retenue(s), "
          f"{sel['hors_scope']} hors périmètre, {sel['statique']} statique(s), {sel['doublon']} doublon(s)")
    print(f"# Actions : {len(actions)} écrites dans {args.out_actions} — {act['get_params']} paramètre(s) GET, "
          f"{act['json_fields']} champ(s) JSON, {act['ecritures_ignorees']} requête(s) d'écriture ignorée(s)"
          + ("" if args.include_writes else " (--include-writes pour les tester)"))
    if args.out_scope:
        auth, summ = _traffic.build_auth(attacker, victim, scope, max_targets=args.max_targets)
        raw = json.loads(Path(args.scope).read_text(encoding="utf-8"))
        merged_auth = dict(raw.get("auth") or {})
        merged_auth.update({k: v for k, v in auth.items() if v})
        if args.whoami:
            merged_auth["whoami_url"] = args.whoami
        raw["auth"] = merged_auth
        _write_secret(Path(args.out_scope), raw)
        for c in summ["comptes"]:
            print(f"# Compte {c['label']} : en-têtes de session {', '.join(c['en_tetes'])}")
        if not summ["comptes"]:
            print("# Aucun en-tête de session trouvé dans le trafic : la capture était-elle authentifiée ?")
        print(f"# idor_targets : {summ['idor_targets']} (dont {summ['avec_marqueur']} avec marqueur) "
              f"— scope écrit en 0600 dans {args.out_scope}")
        if victim is None:
            print("# Sans --victim, aucun idor_target : le test cross-compte exige la capture du 2e compte.")
    return 0


def cmd_preflight(args):
    scope = Scope.load(args.scope)
    pf = _preflight.Preflight(scope, timeout=args.timeout)
    report = pf.check_sessions()
    print(_preflight.summary_line(report))
    for s in report.get("sondes", []):
        print(f"  sonde #{s['url_index']} : anonyme={s['anon_statut']} "
              f"(corps {'stable' if s['anon_stable'] else 'instable'}) ; comptes={s['comptes']}")
    if args.derive_markers:
        targets, counts = pf.derive_markers()
        print(f"[PREFLIGHT] marqueurs : {counts['derives']} dérivé(s) sur {counts['tentes']} tentative(s), "
              f"{counts['sans_marqueur']} cible(s) sans marqueur au départ"
              + (f" — {counts['motif']}" if counts.get("motif") else ""))
        if args.write and counts["derives"]:
            raw = json.loads(Path(args.scope).read_text(encoding="utf-8"))
            raw.setdefault("auth", {})["idor_targets"] = targets
            _write_secret(Path(args.scope), raw)
            print(f"[PREFLIGHT] scope réécrit en 0600 : {args.scope}")
    print(f"[PREFLIGHT] {pf.requests} requête(s) émise(s)")
    return _preflight.EXIT_PREFLIGHT if report.get("statut") == _preflight.INERTE else 0


def add_parsers(sub):
    tr = sub.add_parser("traffic", help="convertit un HAR / une capture navigateur en actions ciblées "
                                        "et en bloc auth (2 comptes, marqueurs) — aucune requête émise")
    tr.add_argument("--scope", required=True)
    tr.add_argument("--attacker", required=True, help="HAR ou capture (/capture-dump) du compte ATTAQUANT")
    tr.add_argument("--victim", help="HAR ou capture du compte VICTIME (requis pour les idor_targets)")
    tr.add_argument("--out-actions", dest="out_actions", required=True,
                    help="fichier d'actions pour `forge run --actions`")
    tr.add_argument("--out-scope", dest="out_scope",
                    help="copie du scope augmentée du bloc auth (écrite en 0600 : elle porte les sessions)")
    tr.add_argument("--whoami", help="URL « mon profil » : permet à `forge preflight --derive-markers` "
                                     "de compléter les marqueurs en direct")
    tr.add_argument("--include-writes", dest="include_writes", action="store_true",
                    help="tester aussi les champs JSON des POST/PUT/PATCH (peut créer un état sur la cible)")
    tr.add_argument("--max-params", dest="max_params", type=int, default=5)
    tr.add_argument("--max-targets", dest="max_targets", type=int, default=40)
    tr.set_defaults(fn=cmd_traffic)

    pf = sub.add_parser("preflight", help="vérifie que la cible reconnaît chaque compte de scope.auth "
                                          "(GET bornés) ; --derive-markers complète les marqueurs")
    pf.add_argument("--scope", required=True)
    pf.add_argument("--derive-markers", dest="derive_markers", action="store_true")
    pf.add_argument("--write", action="store_true", help="réécrit le scope (0600) avec les marqueurs dérivés")
    pf.add_argument("--timeout", type=int, default=15)
    pf.set_defaults(fn=cmd_preflight)
