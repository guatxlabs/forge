# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sessions FRAÎCHES : relit le matériel de session de chaque compte dans son onglet du navigateur
d'automatisation, juste avant un test, au lieu d'une capture qui a pu périmer.

Par onglet : armer la capture, ouvrir une page authentifiée, lire les en-têtes réellement émis. On ne
lit pas `/cookies` : il agrège les cookies de TOUS les onglets, donc mélangerait les deux comptes.

TOUT OU RIEN : onglet absent, page de connexion, capture sans session, ou même session dans deux
onglets -> `RefreshError`, et le scope n'est pas touché. L'API doit être en loopback (elle rend des
cookies). Aucune valeur n'apparaît dans une erreur.
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request
from typing import Callable, Optional

from . import traffic
from .preflight import _LOGIN

DEFAULT_API = "http://127.0.0.1:8080"


class RefreshError(RuntimeError):
    pass


def _api_call(api: str) -> Callable:
    if urllib.parse.urlsplit(api).hostname not in ("127.0.0.1", "localhost", "::1"):
        raise RefreshError("l'API du navigateur doit être en loopback : elle rend des cookies de session")

    def call(method: str, path: str, **query) -> dict:
        url = api.rstrip("/") + path + ("?" + urllib.parse.urlencode(query) if query else "")
        try:
            with urllib.request.urlopen(urllib.request.Request(url, method=method), timeout=60) as r:
                return json.loads(r.read().decode("utf-8", "replace"))
        except (OSError, ValueError) as e:
            raise RefreshError(f"API du navigateur : échec de {path} ({type(e).__name__})") from None
    return call


def _tab_names(reply: dict) -> set:
    tabs = reply.get("tabs") if isinstance(reply, dict) else reply
    if isinstance(tabs, dict):
        return set(tabs)
    return {t if isinstance(t, str) else str((t or {}).get("tab") or (t or {}).get("name")) for t in tabs or []}


def _check_program_headers(scope, tabs: dict, call: Callable) -> None:
    """Le navigateur porte-t-il l'User-Agent imposé ? Vérifié dans CHAQUE onglet AVANT de naviguer : un
    redémarrage du service rend un UA ordinaire sans prévenir (constaté le 2026-12-22)."""
    for name, value in (getattr(scope, "required_headers", None) or {}).items():
        if name.lower() != "user-agent":
            raise RefreshError(f"en-tête imposé '{name}' : le navigateur ne peut pas garantir son envoi")
        for tab in tabs.values():
            if call("POST", "/evaluate", tab=tab, script="navigator.userAgent").get("result") != value:
                raise RefreshError(f"onglet '{tab}' : User-Agent différent de celui imposé par le programme ; "
                                   "aucune page ouverte. Le régler (/set-user-agent) puis reconnecter les comptes")


def refresh(scope, tabs: dict, url: str, *, api: str = DEFAULT_API, call: Optional[Callable] = None) -> dict:
    """{label: en-têtes de session}. SECRET : à n'écrire que dans le bloc `auth` d'un scope 0600."""
    if not scope.is_in_scope(url):
        raise RefreshError("URL de rafraîchissement hors périmètre")
    call = call or _api_call(api)
    existing = _tab_names(call("GET", "/tabs"))
    missing = sorted(t for t in tabs.values() if t not in existing)
    if missing:                      # /goto CRÉERAIT l'onglet, sans session
        raise RefreshError(f"onglet(s) absent(s) du navigateur : {missing}")
    _check_program_headers(scope, tabs, call)
    out: dict = {}
    for label, tab in tabs.items():
        call("POST", "/capture-start", tab=tab, types="document,xhr,fetch")
        final = str(call("POST", "/goto", tab=tab, url=url, wait=3).get("url") or "")
        if not scope.is_in_scope(final) or _LOGIN.search(urllib.parse.urlsplit(final).path):
            raise RefreshError(f"onglet '{tab}' ({label}) déconnecté : il aboutit sur une page de connexion")
        dump = call("POST", "/capture-dump", tab=tab, limit=600)
        headers = traffic.session_headers(traffic.parse_traffic(json.dumps(dump)), scope)
        if not headers:
            raise RefreshError(f"onglet '{tab}' ({label}) : aucune session dans les requêtes émises")
        if headers in out.values():
            raise RefreshError("deux onglets portent la MÊME session : un seul compte est connecté")
        out[label] = headers
    return out


def merge_accounts(raw: dict, fresh: dict) -> dict:
    """Copie de `raw` (scope JSON) où les comptes de `fresh` sont remplacés ; le reste est conservé."""
    raw = dict(raw)
    auth = dict(raw.get("auth") or {})
    kept = [a for a in auth.get("accounts") or []
            if not (isinstance(a, dict) and str(a.get("label") or "").lower() in {k.lower() for k in fresh})]
    auth["accounts"] = [{"label": k, "headers": v} for k, v in fresh.items()] + kept
    raw["auth"] = auth
    return raw
