# SPDX-License-Identifier: AGPL-3.0-or-later
"""Différentiel DEUX COMPTES : la même requête en propriétaire, en autre compte et en anonyme.

POURQUOI. Sur la session du 2026-12-18 ce geste a été réécrit à la main pour chaque objet testé, sans
pré-vol ni ledger ; un des essais est parti avec des cookies périmés et n'a rien testé. Deux pièges
réels sont verrouillés ici :
  - un TÉMOIN qui échoue (le propriétaire reçoit 404) rend le test INVALIDE, jamais « refusé » ;
  - une écriture se juge à l'ÉTAT relu chez la victime, jamais à la réponse : la cible répondait
    `{"success": true}` à une suppression qui n'avait rien supprimé.

LECTURE (`read`) — propriétaire x2 (stabilité), anonyme, autre compte :
  invalide   : le témoin propriétaire n'est pas un 2xx, le marqueur en est absent, ou injoignable ;
  public     : l'anonyme obtient déjà la donnée — pas un contrôle d'accès cassé entre comptes ;
  prouve     : l'autre compte obtient le MARQUEUR de la victime ;
  a_lire     : l'autre compte reçoit un 2xx sans marqueur pour trancher — un humain doit lire ;
  refuse     : l'autre compte n'obtient pas la donnée.

ÉCRITURE (`write`) — état lu chez la victime (x2), UNE requête de l'autre compte, état relu :
  prouve     : l'état de la victime a changé ;
  invalide   : état illisible, ou instable sans marqueur ;
  inchange   : l'état n'a pas bougé. Sans témoin positif : une requête mal formée donne le même
               résultat, le rapport le dit.

BASCULE (`switch`) — l'écriture change l'identité de l'ACTEUR (« passer sur la ligne X ») : l'état de la
victime ne bouge pas, c'est chez l'acteur qu'on lit. Témoin avec SA propre valeur (doit être 2xx), test
avec celle de la victime, relecture, puis retour TOUJOURS tenté et vérifié (`retour_verifie`). Les
`Set-Cookie` sont suivis d'une requête à l'autre : l'identité peut n'exister que dans le nouveau cookie.
Un test accepté (2xx) sans effet visible est `a_lire`, pas `inchange`.

GARDE-FOUS : URL in-scope seulement, `allow_exploit` requis, `allow_destructive` requis pour DELETE ou
une écriture déclarée destructive, débit `scope.rate`, en-têtes du programme sur chaque requête,
redirections jamais suivies. Le rapport ne porte ni en-tête, ni corps, ni marqueur.
"""
from __future__ import annotations

import hashlib
import time
from typing import Callable, Optional
from urllib.parse import urlsplit

from .modules.oracle import Oracle
from .preflight import RECONNU, Preflight
from .session import AuthContext

INVALIDE, PUBLIC, PROUVE, A_LIRE, REFUSE, INCHANGE = (
    "invalide", "public", "prouve", "a_lire", "refuse", "inchange")

MAXLEN = 5_000_000
SAFE_METHODS = ("GET", "HEAD")


class DifferentialError(ValueError):
    """Demande refusée AVANT toute requête (périmètre, ROE, compte ou marqueur inutilisable)."""


def _ok(r: dict) -> bool:
    return r["status"] is not None and 200 <= r["status"] < 300


def _absorb(jar: dict, set_cookies) -> None:
    for raw in set_cookies:
        first, *attrs = raw.split(";")
        name, sep, value = first.strip().partition("=")
        if not sep or not name:
            continue
        if not value or any(a.strip().lower().replace(" ", "") == "max-age=0" for a in attrs):
            jar.pop(name, None)
        else:
            jar[name] = value


class Differential:
    def __init__(self, scope, *, owner: str = "victim", other: str = "attacker",
                 http: Optional[Callable] = None, timeout: int = 20,
                 sleep: Callable[[float], None] = time.sleep):
        self.scope = scope
        ctx = AuthContext.from_scope(scope)
        self.owner = ctx.account(owner) if ctx else None
        self.other = ctx.account(other) if ctx else None
        if self.owner is None or self.other is None:
            raise DifferentialError(f"comptes '{owner}' et '{other}' requis dans scope.auth.accounts")
        if self.owner.label.lower() == self.other.label.lower() or self.owner.headers() == self.other.headers():
            raise DifferentialError("les deux comptes portent la MÊME session : le différentiel ne prouverait rien")
        self._http = http or (lambda url, headers, method, data: Oracle._http(
            url, headers=headers, timeout=timeout, method=method, data=data, maxlen=MAXLEN, error_body=True))
        self._sleep = sleep
        self._interval = 1.0 / max(1, int(getattr(scope, "rate", 5) or 5))
        self.requests = 0

    def _check(self, *urls: str) -> None:
        for u in urls:
            if not self.scope.is_in_scope(u):
                raise DifferentialError("URL hors périmètre : aucune requête émise")
        if not self.scope.allow_exploit:
            raise DifferentialError("allow_exploit=false dans le scope : test cross-compte non autorisé")

    def preflight(self) -> dict:
        """Les DEUX comptes doivent être positivement reconnus : une session morte côté `other`
        donnerait un faux « refusé », le plus coûteux des résultats."""
        report = Preflight(self.scope, sleep=self._sleep).check_sessions()
        labels = (self.owner.label, self.other.label)
        report["pret"] = all((report.get("comptes") or {}).get(x) == RECONNU for x in labels)
        return report

    def _send(self, account, url: str, method: str = "GET", data=None, headers=None, jar=None) -> dict:
        h = dict(headers or {})
        auth = account.headers() if account else {}
        if jar is not None:                      # cookies tenus à jour par les Set-Cookie (bascule)
            auth = {k: v for k, v in auth.items() if k.lower() != "cookie"}
            if jar:
                auth["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        for extra in (auth,
                      getattr(self.scope, "required_headers", None) or {}):
            for k, v in extra.items():
                for existing in [x for x in h if x.lower() == k.lower()]:
                    del h[existing]
                h[k] = v
        if self.requests:
            self._sleep(self._interval)
        self.requests += 1
        st, body, rh = self._http(url, h, method, data)
        body = body or ""
        if jar is not None and rh is not None:
            _absorb(jar, rh.get_all("Set-Cookie") or [])
        ctype = (rh.get("Content-Type") or "") if rh is not None else ""
        return {"status": st, "body": body, "type": ctype.split(";")[0], "size": len(body),
                "sha": hashlib.sha256(body.encode("utf-8", "surrogatepass")).hexdigest()[:12]}

    @staticmethod
    def _view(r: dict) -> dict:
        return {"statut": r["status"], "type": r["type"], "taille": r["size"], "sha": r["sha"]}

    def _report(self, mode, verdict, motif, obs) -> dict:
        return {"mode": mode, "verdict": verdict, "motif": motif, "requetes": self.requests,
                "observations": {k: self._view(v) for k, v in obs.items()}}

    # --- lecture ---
    def read(self, url: str, *, marker: str = "", headers=None) -> dict:
        self._check(url)
        if marker and marker in url:
            raise DifferentialError("le marqueur figure dans l'URL : un simple écho passerait pour une preuve")
        own = self._send(self.owner, url, headers=headers)
        own2 = self._send(self.owner, url, headers=headers)
        anon = self._send(None, url, headers=headers)
        oth = self._send(self.other, url, headers=headers)
        obs = {"proprietaire": own, "anonyme": anon, "autre": oth}
        done = lambda v, m: self._report("lecture", v, m, obs)      # noqa: E731
        if not _ok(own) or not _ok(own2):
            return done(INVALIDE, "témoin : le propriétaire lui-même n'obtient pas la ressource")
        if marker and marker not in own["body"]:
            return done(INVALIDE, "témoin : marqueur absent de la réponse du propriétaire")
        if anon["status"] is None or oth["status"] is None:
            return done(INVALIDE, "une des sondes n'a reçu aucune réponse")
        stable = own["sha"] == own2["sha"]
        # Le marqueur prouve quel que soit le statut : un 403/500 peut fuiter la donnée dans son corps.
        if marker in anon["body"] if marker else _ok(anon) and stable and anon["sha"] == own["sha"]:
            return done(PUBLIC, "l'anonyme obtient déjà la même donnée")
        if marker and marker in oth["body"]:
            return done(PROUVE, "l'autre compte obtient le marqueur de la victime"
                        + ("" if _ok(oth) else f" dans une réponse d'erreur (HTTP {oth['status']})"))
        if not _ok(oth):
            return done(REFUSE, "l'autre compte n'obtient pas la ressource")
        if marker:
            return done(REFUSE, "l'autre compte reçoit un 2xx sans le marqueur de la victime")
        if stable and own["size"] and oth["sha"] == own["sha"]:
            return done(A_LIRE, "réponse IDENTIQUE à celle du propriétaire : confirmer qu'elle porte sa donnée "
                                "(relancer avec un marqueur)")
        return done(A_LIRE, "2xx différent de celui du propriétaire : probablement sa propre donnée, à lire")

    # --- écriture ---
    def write(self, url: str, *, state_url: str, method: str = "GET", data=None, headers=None,
              state_marker: str = "", delay: float = 3.0, destructive: bool = False) -> dict:
        method = method.upper()
        self._check(url, state_url)
        if (destructive or method == "DELETE") and not self.scope.allow_destructive:
            raise DifferentialError("allow_destructive=false dans le scope : écriture destructive non autorisée")
        before = self._send(self.owner, state_url)
        before2 = self._send(self.owner, state_url)
        obs = {"etat_avant": before}
        if not _ok(before) or not _ok(before2):
            return self._report("ecriture", INVALIDE, "état de la victime illisible : écriture NON envoyée", obs)
        if state_marker:
            sig = lambda r: state_marker in r["body"]                # noqa: E731
        else:
            sig = lambda r: r["sha"]                                 # noqa: E731
        if sig(before) != sig(before2):
            return self._report("ecriture", INVALIDE, "état instable entre deux lectures : fournir un "
                                "marqueur d'état ; écriture NON envoyée", obs)
        obs["ecriture_autre"] = self._send(self.other, url, method, data, headers)
        self._sleep(delay)
        after = obs["etat_apres"] = self._send(self.owner, state_url)
        if not _ok(after):
            return self._report("ecriture", INVALIDE, "état illisible APRÈS l'écriture : vérifier à la main", obs)
        if sig(after) != sig(before):
            return self._report("ecriture", PROUVE, "l'état de la victime a changé après la requête de l'autre "
                                "compte", obs)
        return self._report("ecriture", INCHANGE, "état de la victime inchangé, quoi que dise la réponse ; sans "
                            "témoin positif, une requête mal formée donnerait le même résultat", obs)

    # --- bascule d'identité de l'acteur ---
    def switch(self, url: str, *, state_url: str, data: str, control_data: str, victim_marker: str,
               own_marker: str, method: str = "PUT", headers=None, delay: float = 1.0,
               destructive: bool = False) -> dict:
        method = method.upper()
        self._check(url, state_url)
        if (destructive or method == "DELETE") and not self.scope.allow_destructive:
            raise DifferentialError("allow_destructive=false dans le scope : écriture destructive non autorisée")
        if not (victim_marker and own_marker) or victim_marker == own_marker or victim_marker in state_url:
            raise DifferentialError("bascule : deux marqueurs distincts requis, celui de la victime hors de l'URL")
        if data == control_data:
            raise DifferentialError("bascule : la valeur testée et la valeur de retour sont identiques")
        if urlsplit(url).netloc != urlsplit(state_url).netloc:
            raise DifferentialError("bascule : écriture et état doivent être sur le même hôte (cookies suivis)")
        jar = {}
        for k, v in self.other.headers().items():
            if k.lower() == "cookie":
                _absorb(jar, v.split(";"))
        send = lambda u, m="GET", d=None, h=None: self._send(self.other, u, m, d, h, jar)   # noqa: E731
        own = lambda r: (_ok(r) and own_marker in r["body"] and victim_marker not in r["body"])   # noqa: E731
        obs = {"etat_avant": send(state_url)}
        if not own(obs["etat_avant"]):
            return self._report("bascule", INVALIDE, "l'état de l'acteur ne montre pas sa seule identité : rien "
                                "envoyé", obs)
        obs["temoin"] = send(url, method, control_data, headers)
        if not _ok(obs["temoin"]):
            return self._report("bascule", INVALIDE, "témoin : la cible refuse à l'acteur sa PROPRE valeur ; "
                                "test NON envoyé", obs)
        obs["etat_temoin"] = send(state_url)
        if not own(obs["etat_temoin"]):
            return self._report("bascule", INVALIDE, "le témoin a altéré l'état de l'acteur : test NON envoyé, "
                                "vérifier à la main", obs)
        try:
            obs["test"] = send(url, method, data, headers)
            self._sleep(delay)
            obs["etat_apres"] = send(state_url)
        finally:                                 # retour TOUJOURS tenté, même si la relecture a levé
            obs["retour"] = send(url, method, control_data, headers)
            obs["etat_final"] = send(state_url)
        if _ok(obs["etat_apres"]) and victim_marker in obs["etat_apres"]["body"]:
            rep = self._report("bascule", PROUVE, "la session de l'acteur montre l'identité de la victime", obs)
        elif not own(obs["etat_apres"]):
            rep = self._report("bascule", INVALIDE, "état de l'acteur illisible après le test", obs)
        elif _ok(obs["test"]):
            rep = self._report("bascule", A_LIRE, "la cible ACCEPTE la valeur de la victime sans effet visible sur "
                               "l'état lu : lire la réponse", obs)
        else:
            rep = self._report("bascule", REFUSE, "témoin accepté, valeur de la victime refusée, état inchangé", obs)
        rep["retour_verifie"] = own(obs["etat_final"])
        return rep
