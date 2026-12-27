# SPDX-License-Identifier: AGPL-3.0-or-later
"""Import de TRAFIC authentifié — faire d'une navigation réelle les cibles, paramètres, comptes et
marqueurs que les oracles réclament.

LE TROU QUE CE MODULE COMBLE. Mesuré sur la seule campagne authentifiée réelle (2026-09-04) :
275 actions non testées, dont ~240 pour « configuration manquante » (`params.param`, marqueur du
compte B, champ fichier…) et 35 IDOR désarmés parce que la session de l'attaquant n'était pas
reconnue. Les oracles n'étaient pas en défaut : personne ne leur donnait la surface que la
navigation authentifiée connaît déjà. Un crawler découvre des chemins ; le trafic d'un utilisateur
réel porte les VRAIS paramètres, les VRAIS corps JSON et les VRAIS identifiants d'objet.

CE QUE FAIT CE MODULE — et rien d'autre :
  - PUR DATA, ZÉRO RÉSEAU : il lit un fichier HAR ou une capture du navigateur d'automatisation
    (`/capture-dump` : `{"captured": [{method, url, headers, post_data}]}`) ;
  - SCOPE-GUARD : toute requête hors périmètre est écartée AVANT d'entrer dans quoi que ce soit
    (`roe.Scope.is_in_scope`, le garde unique) ;
  - LECTURE SEULE PAR DÉFAUT : seules les requêtes GET/HEAD deviennent des actions d'injection. Une
    requête qui écrit (POST/PUT/PATCH/DELETE) rejouée avec une charge peut créer un état sur la
    cible : elle n'est retenue que sur demande explicite (`include_writes=True`), et DELETE jamais ;
  - DEUX COMPTES -> MARQUEURS : avec la capture de l'attaquant ET celle de la victime, un marqueur
    est une valeur présente dans la réponse de la victime et ABSENTE de tout le trafic de
    l'attaquant (et de la requête elle-même, sinon un simple écho d'identifiant prouverait un faux
    IDOR). C'est ce qui rend le différentiel de `access_control.idor` concluant sans saisie manuelle ;
  - SECRETS : les en-têtes d'authentification extraits (Cookie, Authorization, jetons CSRF…) ne
    sortent que dans le bloc `auth` destiné au scope (fichier 0600 côté CLI). Le résumé, lui, ne
    porte que des compteurs et des NOMS d'en-têtes.

Ce que ce module ne sait PAS faire, et le dit : un corps `x-www-form-urlencoded` ou multipart n'est
pas converti en gabarit (la charge n'y serait pas encodée) ; une capture sans réponses (le dump du
navigateur ne garde que les requêtes) ne produit aucun marqueur — `preflight` les dérive alors en
direct, par trois GET par cible.
"""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, urlsplit

#: Méthodes qui ne modifient pas l'état par contrat HTTP.
SAFE_METHODS = ("GET", "HEAD")
#: Méthodes d'écriture admises sous `include_writes`. DELETE n'y est PAS : une charge d'injection
#: dans une suppression ne prouve rien qu'une lecture ne prouverait, et détruit.
WRITE_METHODS = ("POST", "PUT", "PATCH")

#: Ressources statiques : aucune logique serveur à tester derrière.
_STATIC_EXT = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|otf|eot|"
                         r"mp4|webm|mp3|wav|pdf|zip)$", re.I)

#: En-têtes qui portent du matériel d'authentification (comparaison en minuscules).
_AUTH_HEADER_EXACT = {"cookie", "authorization", "proxy-authorization"}
_AUTH_HEADER_HINT = re.compile(r"(token|csrf|xsrf|auth|session|api[-_]?key|bearer|jwt)", re.I)
#: En-têtes de transport ou de navigateur : jamais du matériel de session.
_NEVER_AUTH = {"user-agent", "accept", "accept-language", "accept-encoding", "content-type",
               "content-length", "host", "origin", "referer", "connection", "cache-control",
               "pragma", "te", "upgrade-insecure-requests", "priority", "dnt"}

#: Segment de chemin qui désigne un OBJET (identifiant) plutôt qu'une route.
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEXID = re.compile(r"^[0-9a-f]{16,}$", re.I)
_NUMID = re.compile(r"^\d{2,}$")
#: Nom de paramètre de requête qui désigne un objet.
_ID_PARAM = re.compile(r"(^id$|_id$|id$|^uuid$|^ref$|^num(ero)?$|^number$|^contract|^account|^ligne$|"
                       r"^line$|^msisdn$|^customer|^client|^user)", re.I)
#: Clés JSON d'identité : un marqueur tiré de ces clés est préféré à toute autre valeur.
_IDENTITY_KEY = re.compile(r"(id$|^id|email|mail|login|user|name|nom|phone|tel|msisdn|ligne|line|"
                           r"account|compte|customer|client|contract|contrat|iban|ref|number|numero)",
                           re.I)
#: Valeurs trop génériques ou changeantes pour prouver une appartenance.
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}([T ][\d:.]+)?(Z|[+-]\d{2}:?\d{2})?$")
_GENERIC = {"true", "false", "null", "none", "undefined", "success", "error", "ok", "active",
            "inactive", "pending", "fr", "en", "eur", "default"}

#: Paramètres de cache ou de transport des frameworks : ils ne portent aucune donnée applicative.
#: Les injecter n'est que du bruit (mesuré sur une app Next.js : le seul paramètre de toute la
#: navigation était `_rsc`, le cache-buster des Server Components).
IGNORED_PARAMS = {"_rsc", "_", "__nextdatareq", "_t", "cb", "cachebuster", "nocache"}

MIN_MARKER_LEN = 4
MAX_MARKER_LEN = 120


# =================================================================================================
#  Lecture des formats
# =================================================================================================
def _har_text(content: dict) -> str:
    text = content.get("text") or ""
    if text and str(content.get("encoding") or "").lower() == "base64":
        try:
            text = base64.b64decode(text).decode("utf-8", "replace")
        except (ValueError, TypeError):
            return ""
    return text if isinstance(text, str) else ""


def _headers_dict(raw: Any) -> dict:
    """HAR : liste de {name, value} ; capture : dict. Les pseudo-en-têtes HTTP/2 (`:authority`…)
    sont jetés — ils ne se rejouent pas comme en-têtes."""
    out: dict = {}
    if isinstance(raw, dict):
        items = raw.items()
    elif isinstance(raw, list):
        items = ((h.get("name"), h.get("value")) for h in raw if isinstance(h, dict))
    else:
        return out
    for k, v in items:
        if not k or str(k).startswith(":") or v is None:
            continue
        out[str(k)] = str(v)
    return out


def parse_traffic(text: str) -> list[dict]:
    """Normalise un HAR ou une capture du navigateur en échanges :
    `{method, url, headers, body, status, response, response_type}`.
    `status`/`response` valent None quand le format ne porte pas la réponse (capture navigateur).
    Lève ValueError sur un document qui n'est ni l'un ni l'autre."""
    data = json.loads(text)
    out: list[dict] = []
    if isinstance(data, dict) and isinstance(data.get("log"), dict):
        for e in data["log"].get("entries") or []:
            req, resp = e.get("request") or {}, e.get("response") or {}
            content = resp.get("content") or {}
            post = req.get("postData") or {}
            out.append({
                "method": str(req.get("method") or "GET").upper(),
                "url": str(req.get("url") or ""),
                "headers": _headers_dict(req.get("headers")),
                "body": post.get("text") if isinstance(post.get("text"), str) else None,
                "status": resp.get("status") if isinstance(resp.get("status"), int) else None,
                "response": _har_text(content) if content else None,
                "response_type": str(content.get("mimeType") or ""),
            })
        return out
    items = data.get("captured") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("format de trafic inconnu : ni HAR (log.entries) ni capture (captured[])")
    for r in items:
        if not isinstance(r, dict) or not r.get("url"):
            continue
        pd = r.get("post_data")
        out.append({
            "method": str(r.get("method") or "GET").upper(),
            "url": str(r["url"]),
            "headers": _headers_dict(r.get("headers")),
            "body": pd if isinstance(pd, str) else None,
            "status": None, "response": None, "response_type": "",
        })
    return out


# =================================================================================================
#  Sélection : périmètre, statique, déduplication par gabarit de route
# =================================================================================================
def is_id_segment(seg: str) -> bool:
    return bool(_NUMID.match(seg) or _UUID.match(seg) or _HEXID.match(seg))


def route_template(url: str) -> str:
    """`/api/contrats/12345/lignes?x=1&y=2` -> `/api/contrats/{id}/lignes?x&y` (noms de paramètres
    triés). Deux appels au même endpoint sur deux objets ont le même gabarit."""
    sp = urlsplit(url)
    path = "/".join("{id}" if is_id_segment(s) else s for s in sp.path.split("/"))
    names = sorted({k for k, _ in parse_qsl(sp.query, keep_blank_values=True)
                    if k.lower() not in IGNORED_PARAMS})
    return f"{sp.netloc.lower()}{path}" + (("?" + "&".join(names)) if names else "")


def carries_object_id(url: str) -> bool:
    """Vrai si l'URL désigne un objet : segment identifiant, ou paramètre nommé comme un identifiant
    et porteur d'une valeur."""
    sp = urlsplit(url)
    if any(is_id_segment(s) for s in sp.path.split("/")):
        return True
    return any(_ID_PARAM.search(k) and v for k, v in parse_qsl(sp.query, keep_blank_values=True))


def select(exchanges: Iterable[dict], scope) -> tuple[list[dict], dict]:
    """Échanges retenus (dans le périmètre, non statiques, un par gabarit de route et méthode) et
    compteurs de ce qui a été écarté, par motif. L'ordre de première apparition est conservé."""
    kept, seen = [], set()
    counts = {"total": 0, "hors_scope": 0, "statique": 0, "doublon": 0, "retenus": 0}
    for ex in exchanges:
        counts["total"] += 1
        url = ex.get("url") or ""
        if not url.lower().startswith(("http://", "https://")) or not scope.is_in_scope(url):
            counts["hors_scope"] += 1
            continue
        if _STATIC_EXT.search(urlsplit(url).path):
            counts["statique"] += 1
            continue
        key = (ex.get("method"), route_template(url))
        if key in seen:
            counts["doublon"] += 1
            continue
        seen.add(key)
        kept.append(ex)
    counts["retenus"] = len(kept)
    return kept, counts


# =================================================================================================
#  Matériel de session (SECRET)
# =================================================================================================
def is_auth_header(name: str) -> bool:
    lo = str(name).lower()
    if lo in _NEVER_AUTH:
        return False
    return lo in _AUTH_HEADER_EXACT or bool(_AUTH_HEADER_HINT.search(lo))


def session_headers(exchanges: Iterable[dict], scope) -> dict:
    """En-têtes d'authentification de la DERNIÈRE requête in-scope qui en porte (la plus fraîche).
    SECRET : à n'écrire que dans le bloc `auth` du scope, jamais dans un journal."""
    found: dict = {}
    for ex in exchanges:
        url = ex.get("url") or ""
        if not url or not scope.is_in_scope(url):
            continue
        auth = {k: v for k, v in (ex.get("headers") or {}).items() if is_auth_header(k)}
        if auth:
            found = auth
    return found


# =================================================================================================
#  Marqueurs : ce que seule la victime voit
# =================================================================================================
def _json_leaves(obj: Any, key: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _json_leaves(v, str(k))
    elif isinstance(obj, list):
        for v in obj[:50]:
            yield from _json_leaves(v, key)
    elif isinstance(obj, bool) or obj is None:
        return
    elif isinstance(obj, (int, float)):
        yield key, str(obj)
    elif isinstance(obj, str):
        yield key, obj


def _usable(value: str) -> bool:
    v = value.strip()
    if not (MIN_MARKER_LEN <= len(v) <= MAX_MARKER_LEN):
        return False
    if v.lower() in _GENERIC or _TIMESTAMP.match(v):
        return False
    if "\n" in v or v.startswith(("http://", "https://", "/")):
        return False
    return True


def derive_marker(exchange: dict, attacker_corpus: str) -> str:
    """Marqueur de propriété pour la réponse `exchange` (victime), ou "".

    Retenu : une valeur scalaire de la réponse JSON (à défaut, aucune — le texte libre est trop
    ambigu) qui n'apparaît NI dans le trafic de l'attaquant (`attacker_corpus` : ses URL, corps et
    réponses) NI dans la requête de la victime elle-même. Cette seconde exclusion est ce qui empêche
    un écho d'identifiant (« objet 123 introuvable ») de passer pour une donnée lue. Priorité aux
    clés d'identité, puis à la valeur la plus longue (la plus spécifique)."""
    body = exchange.get("response")
    status = exchange.get("status")
    if not body or (status is not None and not 200 <= int(status) < 300):
        return ""
    try:
        doc = json.loads(body)
    except (ValueError, TypeError):
        return ""
    own_request = (exchange.get("url") or "") + "\n" + (exchange.get("body") or "")
    best: Optional[tuple] = None
    for key, value in _json_leaves(doc):
        v = value.strip()
        if not _usable(v) or v in attacker_corpus or v in own_request:
            continue
        rank = (1 if _IDENTITY_KEY.search(key or "") else 0, len(v))
        if best is None or rank > best[0]:
            best = (rank, v)
    return best[1] if best else ""


def corpus(exchanges: Iterable[dict]) -> str:
    """Tout ce que l'attaquant a vu ou envoyé : URL, corps de requête, réponses."""
    parts = []
    for ex in exchanges:
        parts += [ex.get("url") or "", ex.get("body") or "", ex.get("response") or ""]
    return "\n".join(parts)


# =================================================================================================
#  Actions
# =================================================================================================
def _injection_panel() -> tuple:
    """(kind, libellé) des oracles d'injection paramétrés — MÊME panel que le chaînage du cerveau
    sur un endpoint découvert (source unique : `HeuristicBrain._PARAM_INJECTION_ORACLES`)."""
    from .brain import HeuristicBrain
    head = (("sqli.probe", "SQLi"), ("xss.reflected", "XSS reflected"))
    return head + tuple((k, label) for k, _v, _c, _cost, label in HeuristicBrain._PARAM_INJECTION_ORACLES)


def _json_string_paths(obj: Any, path: tuple = ()) -> Iterable[tuple]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _json_string_paths(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:20]):
            yield from _json_string_paths(v, path + (i,))
    elif isinstance(obj, str):
        yield path


def _template_with_slot(doc: Any, path: tuple, slot: str) -> str:
    clone = json.loads(json.dumps(doc))
    cur = clone
    for p in path[:-1]:
        cur = cur[p]
    cur[path[-1]] = slot
    return json.dumps(clone, ensure_ascii=False)


def build_actions(exchanges: Iterable[dict], *, include_writes: bool = False,
                  max_params: int = 5) -> tuple[list[dict], dict]:
    """Actions `forge run --actions` tirées des échanges RETENUS (déjà passés par `select`).

    - paramètre de query d'une requête GET -> le panel d'injection, une fois par paramètre ;
    - champ texte d'un corps JSON d'une requête d'écriture (seulement sous `include_writes`) ->
      le même panel, via un `body_template` dont le champ porte le créneau d'injection ;
    - une action `access_control.idor` par hôte : elle consomme les comptes et `idor_targets` du
      bloc `auth` (injectés par le moteur), c'est là que vit le test cross-compte.
    Rend (actions, compteurs). Les identifiants d'action sont uniques par (oracle, route, champ)."""
    from .modules.oracle import Oracle
    panel = _injection_panel()
    actions: list[dict] = []
    counts = {"get_params": 0, "json_fields": 0, "ecritures_ignorees": 0, "corps_non_json": 0}
    hosts: list[str] = []
    for ex in exchanges:
        method, url = ex.get("method") or "GET", ex.get("url") or ""
        sp = urlsplit(url)
        origin = f"{sp.scheme}://{sp.netloc}"
        if origin not in hosts:
            hosts.append(origin)
        tmpl = route_template(url)
        if method in SAFE_METHODS:
            names = []
            for k, v in parse_qsl(sp.query, keep_blank_values=True):
                if k and k.lower() not in IGNORED_PARAMS and k not in [n for n, _ in names]:
                    names.append((k, v))
            for name, value in names[:max_params]:
                counts["get_params"] += 1
                for kind, label in panel:
                    params = {"param": name, "method": "GET"}
                    if value:
                        params["value"] = value
                    actions.append({"kind": kind, "target": url, "params": params,
                                    "id": f"{kind}:{tmpl}#{name}",
                                    "desc": f"{label} sur {method} {tmpl} (param={name}, trafic importé)"})
            continue
        if method not in WRITE_METHODS or not include_writes:
            counts["ecritures_ignorees"] += 1
            continue
        try:
            doc = json.loads(ex.get("body") or "")
        except (ValueError, TypeError):
            counts["corps_non_json"] += 1
            continue
        for path in list(_json_string_paths(doc))[:max_params]:
            counts["json_fields"] += 1
            field = ".".join(str(p) for p in path)
            body_template = _template_with_slot(doc, path, Oracle.PAYLOAD_SLOT)
            for kind, label in panel:
                actions.append({"kind": kind, "target": url,
                                "params": {"param": field, "method": method,
                                           "headers": {"Content-Type": "application/json"},
                                           "body_template": body_template},
                                "id": f"{kind}:{method}:{tmpl}#{field}",
                                "desc": f"{label} sur {method} {tmpl} (champ JSON {field}, trafic importé)"})
    for origin in hosts:
        actions.append({"kind": "access_control.idor", "target": origin, "params": {},
                        "id": f"access_control.idor:{origin}#trafic",
                        "desc": "IDOR cross-compte sur les cibles du bloc auth (trafic importé)"})
    return actions, counts


def build_auth(attacker: list[dict], victim: Optional[list[dict]], scope, *,
               max_targets: int = 40) -> tuple[dict, dict]:
    """Bloc `auth` du scope (SECRET) et un résumé SÛR (compteurs + noms d'en-têtes).

    `attacker` / `victim` : échanges BRUTS de chaque compte (avant `select`, pour que les en-têtes de
    session soient lus sur la requête la plus fraîche). Les `idor_targets` sont les GET de la victime
    qui désignent un objet (`carries_object_id`) — puis ceux qui n'en désignent pas — munis d'un
    marqueur quand les réponses le permettent. Une cible SANS marqueur est gardée : l'oracle sait
    conclure sur le différentiel de statut anonyme/attaquant sans jamais promouvoir sur lui seul, et
    `preflight` peut dériver le marqueur en direct."""
    auth: dict = {"accounts": []}
    summary: dict = {"comptes": [], "idor_targets": 0, "avec_marqueur": 0}
    att_headers = session_headers(attacker, scope)
    if att_headers:
        auth["accounts"].append({"label": "attacker", "headers": att_headers})
        summary["comptes"].append({"label": "attacker", "en_tetes": sorted(att_headers)})
    if victim:
        vic_headers = session_headers(victim, scope)
        if vic_headers:
            auth["accounts"].append({"label": "victim", "headers": vic_headers})
            summary["comptes"].append({"label": "victim", "en_tetes": sorted(vic_headers)})
        kept, _ = select(victim, scope)
        gets = [ex for ex in kept if ex.get("method") in SAFE_METHODS]
        gets.sort(key=lambda ex: 0 if carries_object_id(ex.get("url") or "") else 1)
        att_corpus = corpus(attacker)
        targets = []
        for ex in gets[:max_targets]:
            marker = derive_marker(ex, att_corpus)
            targets.append({"url": ex["url"], "owner": "victim", "marker": marker})
        auth["idor_targets"] = targets
        summary["idor_targets"] = len(targets)
        summary["avec_marqueur"] = sum(1 for t in targets if t["marker"])
    return auth, summary
