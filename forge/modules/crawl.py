# SPDX-License-Identifier: AGPL-3.0-or-later
"""recon.crawl — explorer un site de lien en lien, AVEC la session gouvernée (T1594).

Les crawlers externes (katana, feroxbuster) explorent en anonyme : leur donner la session l'exposerait
dans l'argv ou à un conteneur tiers (docs/CONFIGURATION.fr.md §2quinquies). Sur une application dont tout
le contenu est derrière un login, ils ne voient que la page de connexion. Ce module explore depuis le
moteur : la session passe par `PassiveSurface._http_get`, sous le même scope-guard, le même pin d'IP et le
même débit que le reste de la recon, et elle ne quitte jamais le processus.

CE QU'IL SUIT : les `href`/`src` des liens et cadres, et le `Location` des redirections, sur l'origine de
la cible uniquement. Un lien vers un autre hôte du périmètre est émis comme endpoint, jamais visité.

CE QU'IL NE FAIT PAS : il ne soumet aucun formulaire, n'exécute aucun JavaScript, et ne suit pas un lien
dont l'adresse ou le texte annonce un changement d'état (déconnexion, suppression…). Une session de
connexion rend ces GET dangereux. Le filtre lit des mots : une application qui modifie son état sur un GET
au nom anodin y échappe.

BORNES : pages (`crawl_max_endpoints` du profil), profondeur, durée. Ce qu'elles coupent est compté dans le
constat de synthèse.
"""
from __future__ import annotations

import re
import time
import unicodedata
import urllib.parse
from collections import deque
from html.parser import HTMLParser

from ._scopeguard import web_url_candidates
from .recon_surface import PassiveSurface, _host_only
from .registry import register
from .. import blindness as _blind
from .. import resource_profile
from .. import session as _session
from .. import techniques
from ..interrupt import ACTION_BUDGET_PARAM

MAX_DEPTH = 4            # liens depuis la page d'entrée
MAX_LINKS = 300          # liens lus par page
MAX_RUNTIME = 300        # secondes, pour l'exploration entière
MAX_FAILURES = 3         # échecs de transport consécutifs avant abandon

#: Mots qui annoncent un changement d'état, cherchés n'importe où (`userLogout`, `deleteItem`).
_STATE_WORDS = re.compile(
    r"log[-_ ]?(?:out|off)|sign[-_ ]?(?:out|off)|deconnexion|deconnecter|delete|remove|destroy|supprim|"
    r"unsubscribe|desinscri|desabonn|revoke|revoqu|deactivat|desactiv|purge|uninstall|shutdown|terminate")
#: Mots courts ou ambigus : seulement isolés (`/reset?`, pas `/presets`).
_STATE_TOKENS = re.compile(
    r"(?<![a-z])(?:reset|cancel|annuler|disable|disconnect|drop|erase|effacer|kill|reboot|restart|truncate)"
    r"(?![a-z])")


def names_state_change(text):
    """True si `text` nomme un changement d'état, `camelCase` compris (`resetPassword`). Pur."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text or "")
    flat = unicodedata.normalize("NFKD", spaced).encode("ascii", "ignore").decode().lower()
    return bool(_STATE_WORDS.search(flat) or _STATE_TOKENS.search(flat))


def changes_state(url, text=""):
    """True si l'adresse ou le texte du lien annonce un changement d'état. Pur, ne lève jamais."""
    parts = urllib.parse.urlsplit(url)
    return techniques.flips_setting(url) or names_state_change(urllib.parse.unquote_plus(f"{parts.path}?{parts.query}") + " " + (text or ""))


def shape(url):
    """Forme d'une URL : segments et valeurs numériques confondus. `/item/1` et `/item/2` ont la même forme,
    `?page=accueil` et `?page=profil` non (une application peut router sur une valeur). Pur."""
    p = urllib.parse.urlsplit(url)
    path = "/".join("0" if seg.isdigit() else seg for seg in (p.path or "/").split("/"))
    query = sorted((k, re.sub(r"\d+", "0", v) if len(v) <= 64 else "")
                   for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True))
    return p.scheme, p.netloc.lower(), path, tuple(query)


class _Page(HTMLParser):
    """Liens d'une page [(url brute, texte)], `<base href>`, et présence d'un champ mot de passe."""

    _SRC = {"a": "href", "area": "href", "iframe": "src", "frame": "src"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.base, self.password, self._open = [], "", False, None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "base" and not self.base:
            self.base = a.get("href", "")
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password = True
        elif tag in self._SRC and a.get(self._SRC[tag]) and len(self.links) < MAX_LINKS:
            label = " ".join(a.get(k, "") for k in ("title", "aria-label", "id", "class"))
            self.links.append([a[self._SRC[tag]], label])
            self._open = self.links[-1] if tag == "a" else None
        elif tag == "img" and self._open is not None:
            self._open[1] += " " + a.get("alt", "")

    def handle_endtag(self, tag):
        if tag == "a":
            self._open = None

    def handle_data(self, data):
        if self._open is not None and len(self._open[1]) < 400:
            self._open[1] += " " + data


def parse_page(body, url):
    """(liens absolus [(url, texte)], la page demande un mot de passe). Ne lève jamais : un HTML cassé rend
    ce qui a été lu avant la cassure."""
    page = _Page()
    try:
        page.feed(body or "")
        page.close()
    except Exception:                                       # noqa: BLE001 — HTML hostile
        pass
    out = []
    for raw, text in page.links:
        try:
            full = urllib.parse.urldefrag(
                urllib.parse.urljoin(urllib.parse.urljoin(url, page.base), raw.strip())).url
            ok = urllib.parse.urlsplit(full).scheme in ("http", "https")
        except ValueError:                                  # adresse illisible (`http://[`)
            continue
        if ok:
            out.append((full, text))
    return out, page.password


def _origin(url):
    """(hôte, port), le passage http -> https par défaut restant la même origine."""
    p = urllib.parse.urlsplit(url)
    try:
        port = p.port
    except ValueError:
        port = -1
    return _host_only(url), None if port in (None, 80, 443) else port


@register("recon.crawl")
class Crawl(PassiveSurface):
    kind = "recon.crawl"
    mitre = techniques.mitre_for("recon.crawl")             # T1594
    tool = "forge/modules/crawl.py:recon.crawl"
    description = ("Explore le site de lien en lien avec la session gouvernée et émet les pages trouvées. "
                   "GET seulement, sur l'origine de la cible ; aucun formulaire soumis, aucun lien de "
                   "déconnexion ou de suppression suivi (T1594).")

    def dry(self, action):
        return (f"# GET {action.target} puis ses liens de même origine — session gouvernée portée, "
                f"aucun formulaire soumis, liens à changement d'état écartés")

    def max_runtime(self, action):
        """Borne annoncée au moteur, et tenue par `fire`."""
        try:
            left = float((action.params or {}).get(ACTION_BUDGET_PARAM))
        except (TypeError, ValueError):
            return float(MAX_RUNTIME)
        return max(0.0, min(float(MAX_RUNTIME), left)) if left == left else float(MAX_RUNTIME)

    def fire(self, action):
        if not self._target_allowed(action):
            return [self._skipped(action.target, "recon.crawl non exécuté — cible hors périmètre (fail-closed)",
                                  "Cible hors in-scope ; aucune requête émise.", self.dry(action))]
        timeout = action.params.get("timeout", 10)
        deadline = time.monotonic() + self.max_runtime(action)
        start, first = None, (None, "", {})
        for cand in web_url_candidates(action.target) or [self._url(action.target)]:
            first = self._http_get(cand, timeout=timeout, follow=False)
            if first[0] is not None:
                start = cand
                break
        if start is None:
            return [self._skipped(action.target, "recon.crawl non concluant — page injoignable",
                                  "La page d'entrée n'a pu être récupérée (réseau indisponible).",
                                  self.dry(action))]
        walk = self._walk(action, start, first, timeout, deadline)
        return self._report(action, start, first[0], walk)

    def _walk(self, action, start, first, timeout, deadline):
        """Parcours en largeur. Rend {pages, found, unsafe, login, cut} : pages lues [(url, statut)], liens
        retenus, liens écartés (changement d'état), 1re page HTML = page de connexion, cause d'arrêt."""
        budget = resource_profile.resolve("crawl_max_endpoints", default=self.MAX_ENDPOINTS)
        home = _origin(start)
        queue, seen = deque([(start, 0)]), {shape(start)}
        pages, found, unsafe, login, cut, failures = [], [], [], None, "", 0
        while queue:
            if len(pages) >= budget:
                cut = f"borne de {budget} pages"
                break
            if time.monotonic() >= deadline:
                cut = "borne de durée"
                break
            if failures >= MAX_FAILURES:
                cut = f"{failures} échecs réseau de suite"
                break
            url, depth = queue.popleft()
            st, body, hdrs = first if url == start else self._http_get(url, timeout=timeout, follow=False)
            if st is None:
                failures += 1
                continue
            failures = 0
            pages.append((url, st))
            low = {str(k).lower(): str(v) for k, v in (hdrs or {}).items()}
            if 300 <= st < 400:
                links, step = [(urllib.parse.urljoin(url, low.get("location", "")), "")], 0
            elif "html" in low.get("content-type", "html"):
                links, has_password = parse_page(body, url)
                step = 1
                if login is None:
                    login = has_password
            else:
                continue
            for link, text in links:
                if shape(link) in seen or not self._host_in_scope(action, _host_only(link)):
                    continue
                if changes_state(link, text):
                    unsafe.append(link)
                    continue
                if self._is_static_asset(link):
                    continue
                seen.add(shape(link))
                found.append(link)
                if _origin(link) == home and self._partition_infra(action, [link])[0]:
                    if depth + step <= MAX_DEPTH:
                        queue.append((link, depth + step))
                    else:
                        cut = cut or f"borne de profondeur ({MAX_DEPTH})"
        return {"pages": pages, "found": found, "unsafe": list(dict.fromkeys(unsafe)), "login": bool(login),
                "cut": cut}

    def _report(self, action, start, first_status, walk):
        store = _session.current()
        carried = bool(store is not None and store.headers_for(start))
        status = dict(walk["pages"])
        # Une page lue n'est une cible que si elle a répondu 2xx ; un lien jamais visité le reste.
        targets = [u for u in walk["found"] if status.get(u) is None or 200 <= status[u] < 300]
        targets.sort(key=lambda u: "?" not in u)            # un paramètre donne une cible aux oracles
        kept, dropped = self._select_endpoints(action, targets)
        unsafe = walk["unsafe"]
        evidence = (
            f"HTTP {first_status} sur {start} ; {len(walk['pages'])} page(s) lue(s), "
            f"{len(walk['found'])} lien(s) in-scope, {len(kept)} émis ; session "
            f"{'portée' if carried else 'absente (exploration anonyme)'}. "
            f"Exploration {'coupée : ' + walk['cut'] if walk['cut'] else 'complète'}. "
            f"Liens à changement d'état non suivis ({len(unsafe)}) : {', '.join(unsafe[:10]) or '—'}")
        out = [self._finding(action.target, f"Exploration du site : {len(walk['pages'])} page(s) lue(s)",
                             evidence, self.dry(action))]
        if carried and walk["login"]:
            out.append(self._skipped(
                action.target, "recon.crawl — page de connexion servie malgré la session",
                "La première page lue demande un mot de passe alors que la session a été envoyée : elle est "
                "sans doute expirée ou refusée. L'intérieur du site n'a probablement pas été exploré.",
                self.dry(action)))
        if not kept:
            out = _blind.downgrade(_blind.tool_witness(action.target), out)
        for u in kept:
            seen = f"HTTP {status[u]}" if u in status else "lien relevé, page non visitée"
            out.append(self._finding(u, f"{techniques.DISCOVERY_ENDPOINT_MARKER} : {u}",
                                     f"Page trouvée par exploration ({seen}).",
                                     f"# endpoint in-scope à vérifier : {u}"))
        if dropped:
            out.append(self._infra_non_target_finding(action, dropped))
        return out
