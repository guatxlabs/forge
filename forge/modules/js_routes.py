# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lire dans du JavaScript livré les ROUTES qu'il appelle et les FICHIERS qu'il charge à la demande.

Une application monopage livre une page vide et un script. Ses routes sont dans ce script, ou plus souvent
dans des morceaux chargés au premier clic, que rien ne référence dans le HTML. Deux lectures, partagées par
`recon.js_endpoints` et `evasion.discover` :

  - `routes`  : chemins littéraux, et chemins PARAMÉTRÉS (`/api/users/${id}`, `"/api/users/"+id`,
                `/users/:id`, `/search?q=`), où la partie variable devient `1` ;
  - `scripts` : morceaux nommés en clair (`import("./x.js")`, listes de Vite) ou recomposés par webpack
                (`"static/js/"+e+"."+{12:"ab"}[e]+".js"`).

C'est une lecture par motifs, pas une exécution : une route assemblée depuis plusieurs variables échappe.
Pur, sans réseau, ne lève jamais.
"""
from __future__ import annotations

import re
import urllib.parse

_Q = "[\"'`]"
#: Valeur mise à la place d'une partie variable.
FILL = "1"

_LITERAL = re.compile(_Q + r"(/[a-zA-Z0-9_\-./]+(?:\?[\w\-.=&%\[\]]*)?)" + _Q)
_NAMED = re.compile(_Q + r"(/[\w\-./]*:[A-Za-z_][\w\-./:?]*)" + _Q)
#: Gabarit : la première variable, si elle ouvre la chaîne, est l'adresse de l'API et elle est ignorée.
_TEMPLATE = re.compile(r"`(?:\$\{[^{}`]*\})?(/(?!/)(?:[\w\-./?=&%:,~@]|\$\{[^{}`]*\})*)`")
_CONCAT = re.compile(_Q + r"(/[\w\-./]*(?:/|\?[\w\-.=&%]*=))" + _Q + r"\s*(?:\+|\.concat\()")
_HOLE = re.compile(r"\$\{[^{}`]*\}")
_API = re.compile(r"(?i)^/(?:[\w-]+/)?(?:api|v\d+|graphql|gql|rest|internal|admin|auth|oauth|users?|accounts?|"
                  r"session)(?=[/?]|$)")
_CODE = re.compile(r"(?i)\.(?:m?js|css|map|json5?|html?\.gz)$")

_CHUNK = re.compile(_Q + r"((?:\.{0,2}/)?[\w@~][\w\-./@~]*\.m?js)" + _Q)
_WEBPACK = re.compile(
    r"\"([\w\-./]*)\"\s*\+\s*(?:\w+|\(\s*\{([^{}]*)\}\[\w+\]\s*\|\|\s*\w+\s*\))\s*\+\s*\"([.\-_])\"\s*\+\s*"
    r"\{([^{}]*)\}\[\w+\]\s*\+\s*\"([\w\-.]*\.m?js)\"")
_ENTRY = re.compile(r"[\"']?([\w\-~]+)[\"']?\s*:\s*[\"']([\w\-~./]+)[\"']")


def _fill(path):
    path = _HOLE.sub(FILL, path)
    path = re.sub(r":[A-Za-z_]\w*\??", FILL, path)
    return re.sub(r"=(?=&|$)", "=" + FILL, path)            # `?q=` sans valeur


def routes(text):
    """Chemins référencés par `text`, les plus utiles d'abord : ceux qui portent un paramètre, puis ceux
    d'une API, puis le reste. Les fichiers de code n'en sont pas."""
    text = text or ""
    filled = {_fill(p) for rx in (_NAMED, _TEMPLATE, _CONCAT)
              for p in (m if rx is not _CONCAT else m + FILL for m in rx.findall(text))}
    plain = {p for p in _LITERAL.findall(text)}
    # `"/api/users/"+id` est aussi lu comme littéral `/api/users/` : la forme remplie le remplace.
    bare = {p[:-len(FILL)] for p in filled if p.endswith("/" + FILL)}
    filled -= bare
    plain -= bare
    plain = {_fill(p) if "?" in p else p for p in plain}
    out = {p for p in filled | plain
           if len(p) > 2 and "//" not in p and not _CODE.search(p.partition("?")[0])}
    return ranked(out)


def ranked(paths):
    """Ordre d'essai : une route qui porte une valeur (`?x=1`, `/users/1`) donne une cible aux oracles, puis
    une route d'API, puis le reste. Un plafond d'endpoints coupe la fin de cette liste."""
    return sorted(paths, key=lambda p: (not ("?" in p or f"/{FILL}/" in p + "/"), not _API.search(p), p))


def _pairs(blob):
    return dict(_ENTRY.findall(blob or ""))


def scripts(text, script_url, page_url):
    """URLs absolues des morceaux que `text` (servi à `script_url`) charge. Un nom relatif (`./x.js`) part du
    script ; un nom sans point (`assets/x.js`) part de la racine publique, donc de la page."""
    out = []
    try:
        for name in _CHUNK.findall(text or ""):
            out.append(urllib.parse.urljoin(script_url if name.startswith(".") else page_url, name))
        for prefix, names, sep, hashes, suffix in _WEBPACK.findall(text or ""):
            labels = _pairs(names)
            for key, digest in _pairs(hashes).items():
                out.append(urllib.parse.urljoin(page_url, f"{prefix}{labels.get(key, key)}{sep}{digest}{suffix}"))
    except ValueError:                                      # adresse illisible
        pass
    return list(dict.fromkeys(out))
