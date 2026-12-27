# SPDX-License-Identifier: AGPL-3.0-or-later
"""Vérification des sessions AVANT de tirer — refuser une campagne dont les comptes ne sont pas
reconnus par la cible.

LE MODE D'ÉCHEC QUE CE MODULE ANTICIPE. Une session morte ou mal copiée ne produit aucune erreur :
chaque oracle de contrôle d'accès constate, action par action, que la cible a répondu au compte
« EXACTEMENT comme à la sonde ANONYME » et rend `skipped`. Mesuré sur la campagne authentifiée du
2026-09-04 : 35 actions IDOR désarmées de cette façon, découvertes APRÈS le run. Le signal existait
(`Oracle.auth_inert`) ; il arrivait trop tard et en 35 exemplaires. Ici il arrive une fois, avant la
première action, et il bloque.

LA PREUVE. Pour chaque URL de sonde (les `idor_targets` du bloc `auth`, ou `auth.preflight_urls`),
la sonde anonyme est tirée DEUX fois — si ses deux corps diffèrent, la page est instable (jeton CSRF,
horodatage) et seul un écart de STATUT peut alors départager. Puis chaque compte est tiré une fois.
Un compte est :
  - `reconnu`    : sur au moins une URL, sa réponse diffère de celle de l'anonyme (statut, destination
                   de redirection, ou corps quand le corps anonyme est stable) ;
  - `inerte`     : sur toutes les URL, réponse identique à l'anonyme — la session n'achète rien ;
  - `indetermine`: aucune URL exploitable (injoignable, ou corps instable à statut égal).
Seul `inerte` bloque : on n'accuse jamais une session sur une observation ambiguë.

MARQUEURS EN DIRECT. Si `auth.whoami_url` est déclaré (l'endpoint « mon profil »), une cible de la
victime SANS marqueur reçoit un marqueur dérivé en direct : une valeur de la réponse de la VICTIME
absente de la réponse de l'ATTAQUANT à son propre profil, de la réponse anonyme et de l'URL elle-même
(`traffic.derive_marker`, la même règle que l'import hors ligne). On ne compare PAS à la réponse de
l'attaquant sur l'URL de la victime : si l'IDOR existe, elle contient justement la donnée de la
victime, et le marqueur serait écarté — l'oracle deviendrait aveugle au bug qu'il doit prouver.

GARDE-FOUS : GET seulement, URL in-scope seulement (scope-guard unique), au plus `MAX_URLS` URL de
sonde et `MAX_MARKERS` dérivations, débit borné par `scope.rate`, en-têtes imposés par le programme
sur chaque requête. Le rapport ne contient que des LABELS, des statuts et des compteurs — jamais un
en-tête, un cookie, un corps ni un marqueur.
"""
from __future__ import annotations

import re
import time
from typing import Any, Callable, Optional

from . import traffic
from .modules.oracle import Oracle
from .session import AuthContext

MAX_URLS = 3

#: Destination de redirection qui désigne une page de connexion.
_LOGIN = re.compile(r"(login|signin|sign-in|connexion|authent|/auth\b|/sso|/oauth)", re.I)
MAX_MARKERS = 10

RECONNU, INERTE, INDETERMINE = "reconnu", "inerte", "indetermine"

#: Code de sortie d'un run REFUSÉ par le pré-vol. Distinct de 1 (« vulnérabilité prouvée ») : une CI
#: qui lit le code ne doit pas confondre « la session est morte » avec « une faille a été trouvée ».
EXIT_PREFLIGHT = 4


class Preflight:
    def __init__(self, scope, *, http: Optional[Callable] = None, timeout: int = 15,
                 sleep: Callable[[float], None] = time.sleep):
        self.scope = scope
        self.ctx = AuthContext.from_scope(scope)
        self._http = http or (lambda url, headers: Oracle._http(url, headers=headers, timeout=timeout,
                                                               method="GET", maxlen=200000))
        self._sleep = sleep
        rate = max(1, int(getattr(scope, "rate", 5) or 5))
        self._interval = 1.0 / rate
        self.requests = 0

    # --- transport : en-têtes imposés + débit, sur URL in-scope uniquement ---
    def _get(self, url: str, auth_headers: Optional[dict] = None) -> tuple:
        if not self.scope.is_in_scope(url):
            return None, "", ""
        headers = dict(auth_headers or {})
        for k, v in (getattr(self.scope, "required_headers", None) or {}).items():
            for existing in [h for h in headers if h.lower() == k.lower()]:
                del headers[existing]
            headers[k] = v
        if self.requests:
            self._sleep(self._interval)
        self.requests += 1
        st, body, h = self._http(url, headers)
        loc = ""
        if h is not None:
            try:
                loc = h.get("Location") or h.get("location") or ""
            except AttributeError:
                loc = ""
        return st, body or "", loc

    def _raw_auth(self) -> dict:
        raw = getattr(self.scope, "auth", None)
        return raw if isinstance(raw, dict) else {}

    def probe_urls(self) -> list[str]:
        raw = self._raw_auth()
        urls = [u for u in (raw.get("preflight_urls") or []) if isinstance(u, str)]
        if not urls and self.ctx is not None:
            urls = [t["url"] for t in self.ctx.idor_targets]
        return [u for u in urls if self.scope.is_in_scope(u)][:MAX_URLS]

    # --- vérification des sessions ---
    def check_sessions(self) -> dict:
        if self.ctx is None or not self.ctx.accounts:
            return {"statut": "absent", "comptes": {}, "requetes": 0,
                    "motif": "aucun compte dans scope.auth : rien à vérifier"}
        urls = self.probe_urls()
        if not urls:
            return {"statut": "indetermine", "requetes": 0,
                    "comptes": {a.label: INDETERMINE for a in self.ctx.accounts},
                    "motif": "aucune URL de sonde in-scope (auth.preflight_urls ou auth.idor_targets)"}
        per_url = []
        for url in urls:
            a1, a2 = self._get(url), self._get(url)
            stable = a1[0] is not None and a1[:2] == a2[:2]
            accounts = {acc.label: self._get(url, acc.headers()) for acc in self.ctx.accounts}
            per_url.append((url, a1, stable, accounts))
        verdicts = {}
        for acc in self.ctx.accounts:
            seen_same, seen_diff, usable = 0, 0, 0
            for _url, anon, stable, accounts in per_url:
                st, body, loc = accounts[acc.label]
                if st is None or anon[0] is None:
                    continue
                if st != anon[0] or (300 <= st < 400 and loc != anon[2]):
                    usable += 1
                    seen_diff += 1
                elif 300 <= st < 400 and not _LOGIN.search(loc or ""):
                    # Redirection IDENTIQUE pour tous vers une page qui n'est pas une connexion : elle
                    # tient à l'URL (308 permanent, normalisation de chemin), pas à la session. Elle
                    # ne prouve rien — mesuré sur une app Next.js où `/account/v2/x` -> `/account/x`
                    # répond 308 à l'anonyme comme au compte connecté.
                    continue
                elif stable:
                    usable += 1
                    if body == anon[1]:
                        seen_same += 1
                    else:
                        seen_diff += 1
            if seen_diff:
                verdicts[acc.label] = RECONNU
            elif usable and seen_same == usable:
                verdicts[acc.label] = INERTE
            else:
                verdicts[acc.label] = INDETERMINE
        statut = INERTE if INERTE in verdicts.values() else (
            RECONNU if all(v == RECONNU for v in verdicts.values()) else INDETERMINE)
        detail = [{"url_index": i, "anon_statut": anon[0], "anon_stable": stable,
                   "comptes": {lbl: r[0] for lbl, r in accounts.items()}}
                  for i, (_u, anon, stable, accounts) in enumerate(per_url)]
        return {"statut": statut, "comptes": verdicts, "sondes": detail, "requetes": self.requests}

    # --- dérivation des marqueurs manquants ---
    def derive_markers(self) -> tuple[list[dict], dict]:
        """(idor_targets complétés, compteurs). Ne touche qu'aux cibles SANS marqueur, et seulement
        si `auth.whoami_url` (in-scope), un compte attaquant et un compte victime existent."""
        targets = [dict(t) for t in (self.ctx.idor_targets if self.ctx else [])]
        counts = {"sans_marqueur": sum(1 for t in targets if not t.get("marker")),
                  "derives": 0, "tentes": 0}
        whoami = self._raw_auth().get("whoami_url")
        attacker = self.ctx.attacker() if self.ctx else None
        victim = self.ctx.account("victim") if self.ctx else None
        if not (whoami and attacker and victim and counts["sans_marqueur"]):
            counts["motif"] = "whoami_url, compte attacker et compte victim requis"
            return targets, counts
        if not self.scope.is_in_scope(whoami):
            counts["motif"] = "whoami_url hors périmètre"
            return targets, counts
        st_self, own, _loc = self._get(whoami, attacker.headers())
        if st_self is None or not 200 <= st_self < 300:
            counts["motif"] = f"profil de l'attaquant illisible (statut {st_self})"
            return targets, counts
        for t in targets:
            if t.get("marker") or counts["tentes"] >= MAX_MARKERS:
                continue
            counts["tentes"] += 1
            st_v, body_v, _lv = self._get(t["url"], victim.headers())
            _st_a, body_anon, _la = self._get(t["url"])
            marker = traffic.derive_marker(
                {"url": t["url"], "body": "", "status": st_v, "response": body_v},
                own + "\n" + (body_anon or ""))
            if marker:
                t["marker"] = marker
                counts["derives"] += 1
        return targets, counts


def summary_line(report: dict) -> str:
    """Une ligne SÛRE (labels + verdicts + compteur de requêtes) pour la console et le ledger."""
    comptes = ", ".join(f"{k}={v}" for k, v in sorted((report.get("comptes") or {}).items()))
    motif = f" — {report['motif']}" if report.get("motif") else ""
    return (f"[PREFLIGHT] sessions : {report.get('statut')} ({comptes or 'aucun compte'}) ; "
            f"{report.get('requetes', 0)} requête(s){motif}")


def gate(scope, *, ledger: Any = None, say: Callable[[str], None] = print,
         http: Optional[Callable] = None) -> dict:
    """Vérifie les sessions et LÈVE `SystemExit` si un compte est `inerte`. Appelé par `run` et
    `campaign` en mode `auto` quand le scope porte des comptes. Journalise un événement SÛR.
    Sort en `EXIT_PREFLIGHT` (4) sur refus."""
    report = Preflight(scope, http=http).check_sessions()
    say(summary_line(report))
    if ledger is not None and report.get("statut") != "absent":
        ledger.append("engine.preflight", {"statut": report["statut"], "comptes": report["comptes"],
                                           "requetes": report.get("requetes", 0)})
    if report.get("statut") == INERTE:
        dead = sorted(k for k, v in report["comptes"].items() if v == INERTE)
        import sys
        print(
            f"forge : campagne REFUSÉE — la cible répond aux comptes {dead} exactement comme à un "
            "anonyme. Les oracles de contrôle d'accès rendraient tous 'skipped'. Rafraîchir la "
            "session (cookies/jeton) dans scope.auth, ou relancer avec --no-preflight en connaissance "
            "de cause.", file=sys.stderr, flush=True)
        raise SystemExit(EXIT_PREFLIGHT)
    return report
