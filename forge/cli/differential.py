# SPDX-License-Identifier: AGPL-3.0-or-later
"""`forge sessions` (sessions fraîches depuis les onglets) et `forge diff` (différentiel deux comptes).

Codes de `diff` : 0 = refusé / public / inchangé, 1 = PROUVÉ, 2 = demande refusée, 3 = à lire ou
invalide (rien n'est établi), 4 = session non reconnue. La console et le ledger ne portent que des
labels, statuts, tailles et empreintes.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from .. import browser_session, differential, preflight
from ..ledger import Ledger
from ..roe import Scope
from .traffic import _write_secret

EXIT_REFUSED, EXIT_OPEN = 2, 3


def _pairs(values, what):
    out = {}
    for v in values or []:
        k, sep, val = v.partition("=")
        if not (sep and k and val):
            raise ValueError(f"{what} attendu sous la forme NOM=VALEUR")
        out[k] = val
    return out


def _refresh(args) -> None:
    tabs = _pairs(args.tab, "--tab")
    path = Path(args.scope)
    raw = json.loads(path.read_text(encoding="utf-8"))
    auth = raw.get("auth") or {}
    url = args.refresh_url or next(iter(auth.get("preflight_urls") or []), None) or auth.get("whoami_url")
    if not url:
        raise browser_session.RefreshError("--refresh-url requis (ni preflight_urls ni whoami_url au scope)")
    fresh = browser_session.refresh(Scope.load(path), tabs, url, api=args.api)
    _write_secret(path, browser_session.merge_accounts(raw, fresh))
    for label, headers in fresh.items():
        print(f"[SESSIONS] {label} : session fraîche lue dans l'onglet {tabs[label]} ({', '.join(sorted(headers))})")


def cmd_sessions(args):
    try:
        _refresh(args)
    except (browser_session.RefreshError, ValueError) as e:
        print(f"forge : sessions NON rafraîchies, scope inchangé — {e}", file=sys.stderr)
        return EXIT_REFUSED
    report = preflight.Preflight(Scope.load(args.scope)).check_sessions()
    print(preflight.summary_line(report))
    return preflight.EXIT_PREFLIGHT if report.get("statut") == preflight.INERTE else 0


def cmd_diff(args):
    try:
        headers = _pairs(args.header, "--header")
        if not args.state_url and (args.method.upper() not in differential.SAFE_METHODS or args.data
                                   or args.destructive):
            raise ValueError("une écriture se juge à l'état de la victime : --state-url est requis")
        if args.control_data is not None and not (args.state_url and args.data and args.state_marker
                                                  and args.own_marker):
            raise ValueError("une bascule (--control-data) exige --data, --state-url, --state-marker et --own-marker")
        if (args.data or "").lstrip()[:1] in ("{", "[") and "content-type" not in {h.lower() for h in headers}:
            headers["Content-Type"] = "application/json"     # sinon urllib annonce un formulaire
        if args.tab:
            _refresh(args)
        d = differential.Differential(Scope.load(args.scope), owner=args.owner, other=args.other)
        d._check(args.url, *([args.state_url] if args.state_url else []))
        if not args.no_preflight:
            pf = d.preflight()
            print(preflight.summary_line(pf))
            if not pf["pret"]:
                print("forge : différentiel REFUSÉ — les deux comptes doivent être reconnus, sinon une session "
                      "morte passerait pour un accès refusé.", file=sys.stderr)
                return preflight.EXIT_PREFLIGHT
        if args.control_data is not None:
            rep = d.switch(args.url, state_url=args.state_url, method=args.method, data=args.data,
                           control_data=args.control_data, victim_marker=args.state_marker,
                           own_marker=args.own_marker, headers=headers, delay=args.delay,
                           destructive=args.destructive)
        elif args.state_url:
            rep = d.write(args.url, state_url=args.state_url, method=args.method, data=args.data,
                          headers=headers, state_marker=args.state_marker or "", delay=args.delay,
                          destructive=args.destructive)
        else:
            rep = d.read(args.url, marker=args.marker or "", headers=headers)
    except (browser_session.RefreshError, ValueError) as e:
        print(f"forge : différentiel refusé — {e}", file=sys.stderr)
        return EXIT_REFUSED
    for name, o in rep["observations"].items():
        print(f"  {name:15s} statut={o['statut']} type={o['type'] or '-'} taille={o['taille']} sha={o['sha']}")
    print(f"[DIFF] {rep['mode']} : {rep['verdict'].upper()} — {rep['motif']} ({rep['requetes']} requête(s))")
    if rep.get("retour_verifie") is False:
        print("[DIFF] ⚠️ RETOUR NON VÉRIFIÉ : contrôler à la main l'identité affichée par l'acteur.", file=sys.stderr)
    if args.ledger:
        Ledger(args.ledger).append("diff.accounts", {"url": args.url.split("?")[0], "method": args.method.upper(),
                                                     "owner": args.owner, "other": args.other, **rep})
    if rep["verdict"] == differential.PROUVE:
        return 1
    return EXIT_OPEN if rep["verdict"] in (differential.A_LIRE, differential.INVALIDE) else 0


def add_parsers(sub):
    def browser_args(p, required):
        p.add_argument("--tab", action="append", required=required, metavar="COMPTE=ONGLET",
                       help="relit la session du compte dans cet onglet (répétable), ex. attacker=free-a")
        p.add_argument("--refresh-url", dest="refresh_url", help="page authentifiée à ouvrir (défaut : preflight_urls)")
        p.add_argument("--api", default=browser_session.DEFAULT_API)

    s = sub.add_parser("sessions", help="rafraîchit scope.auth depuis les onglets du navigateur, puis pré-vol")
    s.add_argument("--scope", required=True)
    browser_args(s, True)
    s.set_defaults(fn=cmd_sessions)

    d = sub.add_parser("diff", help="différentiel deux comptes : propriétaire / autre / anonyme, ou écriture "
                                    "jugée à l'état de la victime (--state-url)")
    d.add_argument("--scope", required=True)
    d.add_argument("--url", required=True)
    d.add_argument("--owner", default="victim")
    d.add_argument("--other", default="attacker")
    d.add_argument("--marker", help="lecture : valeur que seule la victime voit (requise pour PROUVER)")
    d.add_argument("--method", default="GET")
    d.add_argument("--data")
    d.add_argument("--header", action="append", metavar="NOM=VALEUR")
    d.add_argument("--state-url", dest="state_url", help="écriture : URL relue par la VICTIME avant et après")
    d.add_argument("--state-marker", dest="state_marker", help="valeur dont la présence définit l'état")
    d.add_argument("--control-data", dest="control_data", help="bascule : corps portant la valeur PROPRE de "
                   "l'acteur (témoin puis retour) ; l'état est alors lu chez l'ACTEUR, --state-marker = victime")
    d.add_argument("--own-marker", dest="own_marker", help="bascule : identité de l'acteur visible dans l'état")
    d.add_argument("--delay", type=float, default=3.0, help="attente avant de relire l'état")
    d.add_argument("--destructive", action="store_true", help="déclare une écriture irréversible (allow_destructive)")
    d.add_argument("--no-preflight", dest="no_preflight", action="store_true")
    d.add_argument("--ledger")
    browser_args(d, False)
    d.set_defaults(fn=cmd_diff)
