# SPDX-License-Identifier: AGPL-3.0-or-later
"""Modules PASSIFS de cartographie de surface d'attaque — énumération en lecture seule, verrouillée
au périmètre, NON destructive et sans exploitation.

Cinq modules, calqués sur le pattern de `recon.py` (wrappers d'outils) et `origin.py` (re-validation
fail-closed du périmètre sur les hôtes DÉCOUVERTS à runtime) :

  - recon.subdomains  : énumère les sous-domaines des racines IN-SCOPE via sources passives
                        (certificate transparency crt.sh + passive DNS optionnel), STRICTEMENT
                        verrouillé aux racines déclarées (T1590).
  - recon.dns         : résout A/AAAA/CNAME/MX/TXT/NS des hôtes in-scope (dnspython > dig > socket) (T1590.002).
  - recon.js_endpoints: récupère les pages in-scope et extrait routes/URLs d'API référencées dans
                        leur JavaScript — cartographie de surface, jamais appelée (T1594).
  - recon.urls        : découverte passive d'URLs historiques (Wayback CDX / CommonCrawl) pour les
                        hôtes in-scope, filtrée aux racines déclarées (T1596).
  - recon.tech        : fingerprint techno depuis les réponses HTTP (Server/X-Powered-By/cookies/
                        meta), enrichi par httpx -tech-detect si disponible (T1592.002).

DISCIPLINE (héritée de recon.py + origin.py + la base Oracle) :
  - exploit=False, destructive=False : lecture/énumération seule — AUCUNE exploitation, aucune mutation.
  - ROE / scope-guard : la cible (`action.target`) est gatée en amont par l'engine (Couche 2,
    in-scope fail-closed). En profondeur, CHAQUE hôte découvert ou dérivé à runtime est RE-VALIDÉ
    fail-closed contre le périmètre (miroir de `origin.find`) : l'engine injecte `in_scope`/`out_scope`
    dans `action.params` ; tout hôte hors périmètre est ÉCARTÉ (jamais émis, jamais requêté). Sans
    scope injecté (appel direct dev/test), on ne connecte pas hors des racines fournies.
  - Dégradation gracieuse : source/outil optionnel ou réseau indisponible -> finding `status='skipped'`
    (INFO) au lieu d'un crash — la suite de tests offline reste verte.
  - Modèle à preuve : findings de surface informatifs (`status='tested'`, sévérité INFO) ; jamais de
    promotion en `vulnerable` (pas de preuve d'exploitabilité — c'est de la cartographie).

Zéro dépendance obligatoire (stdlib : urllib/socket/re/json) ; dnspython/dig/httpx sont OPTIONNELS
et leur absence dégrade proprement. Tout accès réseau passe par un seam monkeypatchable
(`_http_get` / `_resolve_all`) : les tests unitaires mockent le réseau (hermétiques).
"""
import json
import re
import shutil
import socket
import urllib.error
import urllib.parse
import urllib.request

from ._scopeguard import ScopeGuardMixin, web_url_candidates
from .oracle import _NoRedirect
from . import js_routes
from .registry import register, Module
from .. import blindness as _blind
from .. import clearance as _clearance
from .. import infra_urls
from .. import pin as _pin
from .. import resource_profile
from .. import runner
from .. import session as _session
from .. import techniques
from .. import throttle
from ..roe import Scope


# --- helpers de périmètre (hôte canonique / racine / containment hiérarchique) ----------------------
def _host_only(value):
    """Hôte canonique (scheme/port/path/userinfo retirés, casefold) — délègue à Scope._host."""
    return Scope._host(value)


def _root_of(pattern):
    """Racine enregistrable approx. d'un motif de scope : hôte canonique, wildcard `*.` retiré.
    (`https://*.app.test:443/x` -> `app.test`). Sert à verrouiller les hôtes découverts aux racines."""
    h = _host_only(pattern)
    return h[2:] if h.startswith("*.") else h


def _under(host, root):
    """True si `host` est la racine `root` ou un sous-domaine de `root` (containment hiérarchique)."""
    return bool(root) and (host == root or host.endswith("." + root))


#: Prélèvement BORNÉ du corps d'une réponse d'ERREUR, à des fins de CLASSIFICATION UNIQUEMENT (jamais
#: rendu à l'appelant) — même borne et même raison que `oracle._ERROR_BODY_PEEK`.
_ERROR_BODY_PEEK = 8192


def _mark_if_challenged(url, err, headers):
    """Marque l'hôte de `url` `CHALLENGED` dans le store gouverné SI la réponse d'erreur porte une
    signature EXPLICITE de défi managé (en-tête `cf-mitigated`/DataDome, ou interstitiel dans le corps
    prélevé). JAMAIS sur un simple code de statut : un 403 NU reste un refus applicatif, et le
    marquer ferait taire des constats parfaitement valides.

    Effet de bord PUR-ÉTAT : ni le corps prélevé ni les en-têtes ne remontent à l'appelant. Le
    scope-guard est celui du store (un hôte hors périmètre n'est jamais marqué). Ne lève JAMAIS —
    aucun suivi ne doit pouvoir faire échouer une requête de recon."""
    try:
        body = err.read(_ERROR_BODY_PEEK).decode("utf-8", "replace")
    except Exception:                                       # noqa: BLE001 (flux déjà consommé/fermé)
        body = ""
    try:
        if not _clearance.response_is_challenge(err.code, body, headers):
            return False
    except Exception:                                       # noqa: BLE001
        return False
    store = _session.current()
    if store is None:
        return False
    try:
        return bool(store.mark_challenged(url))
    except Exception:                                       # noqa: BLE001
        return False


class _PinnedFollowRedirect(urllib.request.HTTPRedirectHandler):
    """Handler de suivi de redirection GATÉ anti-rebinding pour le GET passif de recon. Câblé DANS
    l'opener `pin.build_pinned_opener` UNIQUEMENT quand un pin gouverné s'applique à l'hôte de départ
    (cf. `_http_get`). Contrairement à `oracle._NoRedirect` (qui ne suit JAMAIS), recon SUIT les
    redirections (cartographie de surface) — mais un saut CROSS-HOST est gaté fail-closed, MIROIR de la
    boucle de redirection d'`Oracle._http` :

      - saut MÊME hôte : reste ÉPINGLÉ (la connexion par-IP de l'opener dial l'IP du pin de cet hôte
        via `pin.ip_for`) -> suivi urllib NORMAL.
      - saut CROSS-HOST sous contexte de pin gouverné : le nouvel hôte N'EST PAS épinglé par le ROE
        (qui n'a épinglé QUE l'hôte de départ) -> la couche connexion urllib RE-RÉSOUDRAIT le DNS
        (fenêtre de DNS-rebinding). On résout le nouvel hôte sous les MÊMES règles fail-closed que le
        ROE (`Scope.safe_pinned_ip` : privé/out_scope/timeout/inconnu => None) et on l'ÉPINGLE
        (`pin.bind`) -> le follow se connecte PAR-IP. `None` (ou aucun scope gouverné lié) => on NE
        SUIT PAS (retour None -> la 3xx remonte telle quelle, aucun 2e connect).
      - saut CROSS-HOST d'un hôte in-scope vers un hôte HORS PÉRIMÈTRE : JAMAIS suivi, pin ou pas
        (même règle que `oracle._redirect_target`). `safe_pinned_ip` ne vérifie que l'IP, pas le nom.
      - saut CROSS-HOST vers un autre hôte in-scope : le matériel de session de l'hôte de départ est
        RETIRÉ (urllib recopie sinon tous les en-têtes), puis celui du nouvel hôte est posé.

    Ne duplique AUCUNE logique de résolution : réutilise `Scope.safe_pinned_ip` + `pin.bind`/`ip_for`
    (source unique, comme l'oracle). Ne lève jamais dans son propre code (fail-safe)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        cross_host = Scope._host(newurl) != Scope._host(req.full_url)
        store = _session.current()
        scope = getattr(store, "scope", None) if store is not None else None
        if (cross_host and scope is not None and scope.is_in_scope(req.full_url)
                and not scope.is_in_scope(newurl)):
            return None                                      # sortie du périmètre : la 3xx remonte
        if _pin.current() is not None and cross_host:
            if _pin.ip_for(newurl) is None:                  # hôte dérivé pas encore épinglé
                safe_ip = scope.safe_pinned_ip(newurl) if scope is not None else None
                if safe_ip is None:
                    return None                              # fail-closed : ne pas suivre (la 3xx remonte)
                _pin.bind(newurl, safe_ip)                   # épingle -> le follow connecte PAR-IP
        nxt = super().redirect_request(req, fp, code, msg, headers, newurl)
        if nxt is not None and cross_host:
            self._swap_session(nxt, req.full_url, store)
        return nxt

    @staticmethod
    def _swap_session(req, from_url, store):
        """Remplace, sur la requête du saut `req`, le matériel de session de l'hôte `from_url` par celui
        de l'hôte de destination (scope-guardé par le store). `Cookie` et `Authorization` partent
        toujours, même fournis par l'appelant : ils n'ont de sens que pour l'hôte de départ."""
        own = store.headers_for(from_url) if store is not None else {}
        for name in ("Cookie", "Authorization", *own):
            req.remove_header(str(name).capitalize())        # urllib indexe ses en-têtes en `Capitalized`
        for name, value in (store.headers_for(req.full_url) if store is not None else {}).items():
            if not req.has_header(str(name).capitalize()):
                req.add_header(name, value)
        if not req.has_header("User-agent"):
            req.add_header("User-Agent", "forge-surface")


class PassiveSurface(ScopeGuardMixin, Module):
    """Base des modules passifs de surface : plomberie Finding + HTTP + périmètre partagée.

    Un module concret déclare ses métadonnées (kind/mitre/tool/description) et surcharge `fire()`
    (et `dry()`). Tout accès réseau passe par `_http_get` (seam monkeypatché par les tests)."""

    exploit = False          # énumération : jamais d'exploitation
    destructive = False      # lecture seule : aucune mutation
    web_allowed = True       # interaction web (réseau) -> gardée par le ROE
    available = True         # stdlib (urllib/socket) -> toujours disponible ; dégrade à runtime
    category = "recon"       # catégorie de finding (comme recon.httpx) ; pas de CWE (surface, pas vuln)
    mitre = ""
    tool = ""

    # --- périmètre : scope-guard fail-closed dans ScopeGuardMixin (`_scope`/`_in_scope_flat`) ---
    def _roots(self, action):
        return [r for r in (_root_of(p) for p in action.params.get("in_scope", [])) if r]

    def _out_roots(self, action):
        return [r for r in (_root_of(p) for p in action.params.get("out_scope", [])) if r]

    def _target_allowed(self, action):
        return self._in_scope_flat(action, action.target)

    def _host_in_scope(self, action, host):
        """Verrou STRICT des hôtes DÉCOUVERTS aux racines déclarées : un hôte est conservé s'il est
        (sous-)domaine d'une racine in-scope ET n'est pas exclu par out_scope. Repli sur la gate plate
        pour les entrées in_scope explicites (hôte exact / glob). Fail-closed : sans scope -> écarté."""
        h = _host_only(host)
        if not h:
            return False
        if any(_under(h, r) for r in self._out_roots(action)):
            return False                                    # exclusion out_scope l'emporte
        if any(_under(h, r) for r in self._roots(action)):
            return True                                     # sous-domaine d'une racine déclarée
        enforce, sc = self._scope(action)
        return bool(enforce) and sc.is_in_scope(h)          # hôte/glob in_scope explicite

    # --- HTTP partagé (seam monkeypatché par les tests — aucun réseau réel en test) ---
    @staticmethod
    def _http_get(url, headers=None, timeout=20, maxlen=500000, follow=True):
        """GET urllib partagé -> (status, body, headers_dict).
        - succès       : (r.status, corps décodé tronqué, dict d'en-têtes minuscule-insensible) ;
        - HTTPError    : (code, "", en-têtes|{}) ;
        - transport KO : (None, "", {}) — réseau indisponible, on ne crashe jamais (offline-safe).
        `follow=False` : la 3xx est rendue telle quelle, `Location` compris, et l'appelant décide du saut.

        SESSION GOUVERNÉE : si un `SessionStore` est lié (moteur, autour de fire()), le matériel d'auth
        SECRET applicable à `url` — et UNIQUEMENT si `url` est IN-SCOPE (scope-guard du store) — est
        fusionné SOUS les en-têtes de l'appelant. Jamais renvoyé, jamais exposé dans un finding (les
        findings recon dérivent de la RÉPONSE). Sans store lié -> aucune modification (byte-à-byte).

        ANTI-REBINDING : si le ROE a épinglé l'IP de l'hôte de `url` au fire-time (`pin.ip_for`), on ouvre
        via l'opener PARTAGÉ `pin.build_pinned_opener` (source UNIQUE avec Oracle._pinned_open) qui SE
        CONNECTE à l'IP épinglée AU LIEU de re-résoudre le DNS — Host/SNI/cert restent l'hôte d'origine
        (TLS non affaibli). Pin ABSENT (hôte non épinglé, ex crt.sh/Wayback, ou aucun contexte lié) ->
        `urllib.request.urlopen` NORMAL, BYTE-IDENTIQUE à l'historique."""
        # ORDRE DE PRÉCÉDENCE (le bug qu'il corrige) : appelant > session gouvernée > DÉFAUT DE POLITESSE.
        # Le défaut `User-Agent: forge-surface` était posé AVANT la fusion de session, donc le
        # `setdefault` en aval ne pouvait plus le remplacer : l'UA du NAVIGATEUR, récolté avec le cookie
        # de franchissement, perdait systématiquement. Or un `cf_clearance` est lié à l'UA EXACT — sous
        # un autre UA il est INOPÉRANT. Mesuré, même store, même URL : `Oracle._http` -> 200 avec contenu,
        # `PassiveSurface._http_get` -> 403 vide. Toute la recon (js_endpoints/content/tech/urls/
        # subdomains) restait donc DEHORS pendant que les ~40 oracles passaient — et émettait le marqueur
        # « découverte HTTP challengée » sur une cible pourtant franchie. Le défaut est désormais posé
        # EN DERNIER : il ne s'applique que si NI l'appelant NI la session n'ont fourni d'UA.
        req_headers = dict(headers or {})
        store = _session.current()
        governed = store.headers_for(url) if store is not None else {}
        if governed:                                     # scope-guard PAR-URL : {} si url hors-scope
            for k, v in governed.items():
                req_headers.setdefault(k, v)             # les en-têtes explicites de l'appelant priment
        # EN-TÊTES IMPOSÉS PAR LE PROGRAMME : ils PRIMENT, comme dans `Oracle._http`.
        required = store.required_headers_for(url) if store is not None else {}
        for k, v in required.items():
            for existing in [h for h in req_headers if h.lower() == k.lower()]:
                del req_headers[existing]
            req_headers[k] = v
        # Défaut de politesse EN DERNIER RECOURS. Hors-scope, `headers_for` rend {} (scope-guard INTACT) :
        # la requête part avec ce seul UA et AUCUN matériel — le cookie de clearance ne peut physiquement
        # pas fuiter vers un tiers.
        req_headers.setdefault("User-Agent", "forge-surface")
        req = urllib.request.Request(url, headers=req_headers)
        # ANTI-REBINDING : hôte épinglé par le ROE -> opener partagé (connexion PAR-IP) ; sinon urlopen normal
        # (byte-identique). L'override reste None : le dial consulte le pin thread-local PAR hôte, donc un
        # saut de redirection vers le MÊME hôte reste épinglé. Un saut CROSS-HOST est gaté fail-closed par
        # `_PinnedFollowRedirect` (câblé dans l'opener) : résolu via `Scope.safe_pinned_ip` + épinglé, ou NON
        # suivi — fermant le résidu de re-résolution du suivi auto d'urllib (miroir d'Oracle._http).
        # Sans pin mais AVEC des en-têtes gouvernés, le même suivi gaté s'applique : `urlopen` les
        # recopierait vers l'hôte de destination, périmètre ou pas.
        redirect = _PinnedFollowRedirect if follow else _NoRedirect
        opener = (_pin.build_pinned_opener(extra_handlers=(redirect,))
                  if _pin.ip_for(url) else
                  PassiveSurface._session_opener(redirect) if governed or required or not follow else None)
        # DÉBIT — cette voie NE PASSE PAS par `Oracle._http`, le chokepoint qui honore les deux étages
        # de débit : toute la recon de surface (js_endpoints, tech, urls, subdomains…) y échappait.
        # Même trou que celui mesuré dans `httpflow` (10 requêtes en 5 ms sous un plafond de 5 req/s),
        # et même remède : on consulte le contexte lié par l'engine autour du `fire()`. Hors contexte
        # (test unitaire, script hors moteur) `current()` rend None -> no-op total, byte-identique.
        #
        # S'APPLIQUE AUSSI AUX TIERS interrogés par cette voie (crt.sh, Wayback) — délibérément : un
        # plafond déclaré par l'engagement borne ce que FORGE émet, pas seulement ce que la cible
        # reçoit, et ces services ont leurs propres limites qu'on n'a aucune raison de bousculer.
        _b = throttle.current()
        if _b is not None:
            _b.wait()
        try:
            with (opener.open(req, timeout=timeout) if opener is not None
                  else urllib.request.urlopen(req, timeout=timeout)) as r:
                body = r.read(maxlen).decode("utf-8", "replace")
                return r.status, body, {k: v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            # LE CORPS D'ERREUR EST PRÉLEVÉ POUR JUGER, PAS POUR ÊTRE RENDU — même cause racine que
            # celle corrigée dans `Oracle._http` au premier lot, et le même remède. L'interstitiel de
            # défi (5 229 octets de « Just a moment… » + `/cdn-cgi/challenge-platform`) vit EXACTEMENT
            # ici, dans le corps de la 403 ; le jeter ne laissait que le code de statut, c'est-à-dire
            # la voie LARGE (« tout 403 est un défi »), la seule qu'on s'interdit d'utiliser pour
            # taire un constat. On lit donc le corps ICI, on s'en sert pour marquer l'hôte
            # `CHALLENGED` (scope-guardé, sans secret), et on rend `""` : le contrat public de
            # `_http_get` reste BYTE-IDENTIQUE — en particulier `recon.js_endpoints` ne doit
            # SURTOUT PAS extraire des « endpoints » depuis la page de défi.
            try:
                hdrs = {k: v for k, v in e.headers.items()}
            except Exception:                               # noqa: BLE001
                hdrs = {}
            _mark_if_challenged(url, e, hdrs)
            return e.code, "", hdrs
        except Exception:                                   # noqa: BLE001  (transport hostile)
            return None, "", {}

    @staticmethod
    def _session_opener(redirect=_PinnedFollowRedirect):
        """Opener d'une requête NON épinglée dont les redirections sont gouvernées par `redirect` (seam
        monkeypatché par les tests)."""
        return urllib.request.build_opener(redirect)

    @staticmethod
    def _url(target):
        """Assure un scheme (défaut https) pour une cible nue (`app.test` -> `https://app.test`)."""
        return target if "://" in str(target) else "https://" + str(target)

    def _fetch_web(self, target, timeout=20, headers=None):
        """GET robuste au SCHEME : essaie les candidats http/https (cf. web_url_candidates, ordonnés par
        vraisemblance) et GARDE la 1re réponse -> (url_utilisée, status, body, headers_dict). Une cible
        `host:port` HTTP sur un port non standard (ex. console interne :7100) était injoignable en
        https-only via `_url` ; on tente désormais http aussi. Une URL déjà formée = un seul candidat
        (byte-identique). Passe par `self._http_get` (seam monkeypatché par les tests). Aucun candidat
        joignable -> renvoie (dernier_candidat, None, '', {}) : l'appelant dégrade en `skipped`."""
        cands = web_url_candidates(target) or [self._url(target)]
        url, st, body, hdrs = cands[0], None, "", {}
        for cand in cands:
            st, body, hdrs = self._http_get(cand, headers=headers, timeout=timeout)
            url = cand
            if st is not None:
                break
        return url, st, body, hdrs

    # --- construction de Finding (informatif de surface / dégradation skipped) ---
    def _finding(self, target, title, evidence, poc, status="tested", severity="INFO"):
        return self.finding(
            target=target, title=title, severity=severity, category=self.category,
            mitre=self.mitre, status=status, tool=self.tool,
            evidence=(evidence or "")[:1800], poc=poc)

    def _skipped(self, target, title, evidence, poc):
        """Dégradation gracieuse : source/outil/réseau indisponible -> INFO `status='skipped'`."""
        return self._finding(target, title, evidence, poc, status="skipped")

    # borne PARTAGÉE du nombre de findings PAR-ENDPOINT émis (fan-out) — le chaînage relira ces cibles.
    MAX_ENDPOINTS = 25

    # Assets STATIQUES : jamais une cible d'injection, quel que soit l'oracle. Mesuré le 2026-09-23
    # en conditions réelles sur un site à CMS : recon.urls a rendu une majorité de médias (chemins
    # de type `/-/m/...jpg`) qui saturaient le budget d'endpoints et le fan-out d'oracles sans qu'aucun
    # ne porte de paramètre injectable. Un `.png` historique n'a rien à recevoir. On les écarte du
    # CHAÎNAGE, jamais en silence (constat unique compté), et JAMAIS quand l'URL porte une query
    # (`?`) : un `.css?v=` peut être généré dynamiquement, on reste conservateur.
    _STATIC_EXT = (
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif", ".tif", ".tiff",
        ".woff", ".woff2", ".ttf", ".eot", ".otf",
        ".css", ".map",
        ".mp4", ".webm", ".mp3", ".wav", ".ogg", ".ogv", ".avi", ".mov", ".m4a", ".m4v",
    )

    @classmethod
    def _is_static_asset(cls, url):
        """True si l'URL désigne un asset statique inerte (extension connue, AUCUNE query).
        Pur, ne lève jamais."""
        s = str(url)
        if "?" in s or "#" in s:                     # une query/fragment => potentiellement dynamique
            return False
        path = urllib.parse.urlsplit(s).path.lower().rstrip("/")
        return path.endswith(cls._STATIC_EXT)

    def _drop_static_assets(self, urls):
        """(cibles chaînables, assets statiques écartés) — pur, sans réseau. Écarte les médias/CSS/
        fontes/vidéos qui ne sont cible d'AUCUN oracle d'injection. Préserve l'ordre."""
        kept, dropped = [], []
        for u in urls:
            (dropped if self._is_static_asset(u) else kept).append(u)
        return kept, dropped

    def _partition_infra(self, action, urls):
        """(gardées, écartées[(url, famille)]) — point UNIQUE de reconnaissance des non-cibles d'edge
        pour ce module (émission d'endpoints ET récupération de JS référencé). Pur, sans réseau.
        L'échappatoire « le périmètre nomme le namespace » est lue depuis le scope injecté."""
        allow = action.params.get("in_scope", ())
        kept, dropped = [], []
        for u in urls:
            fam = infra_urls.classify(u, allow_patterns=allow)
            (dropped.append((u, fam)) if fam else kept.append(u))
        return kept, dropped

    def _endpoint_findings(self, action, urls, marker, extra_dropped=()):
        """Findings informatifs PAR-ENDPOINT in-scope (dédupliqués, RE-VALIDÉS fail-closed, bornés à
        MAX_ENDPOINTS) : chaque endpoint devient une cible du graphe que le cerveau CHAÎNE vers les
        oracles de vérification (edge C). Le TITRE porte `marker` (partagé avec le détecteur du cerveau,
        techniques.DISCOVERY_*). Cartographie de surface seule — aucun endpoint n'est appelé ici, et un
        endpoint dont l'hôte sortirait du périmètre est ÉCARTÉ (jamais émis).

        NON-CIBLES D'INFRASTRUCTURE (`infra_urls`) : une URL d'un namespace d'edge RÉSERVÉ (Cloudflare
        `/cdn-cgi/`, défi Akamai/Incapsula…) n'est PAS un endpoint applicatif — c'est le MUR. La
        découverte backed-browser capture la requête que le navigateur émet vers le CDN pour résoudre
        SON PROPRE défi ; adoptée comme cible, elle a mangé 85 des 1573 tirs d'un run réel. Elle est
        écartée ICI, avant d'entrer dans le graphe — mais JAMAIS en silence : un CONSTAT unique
        (`status='skipped'`, marqueur partagé) est émis, qui NOMME la famille, COMPTE les URLs écartées
        et rappelle les deux échappatoires. `skipped` = « je n'ai pas vérifié », jamais `tested`.

        `extra_dropped` : non-cibles écartées PLUS TÔT par l'appelant (ex. les `<script src>` d'edge que
        `recon.js_endpoints` refuse de récupérer) — fusionnées dans le MÊME constat, pour qu'il en reste
        UN SEUL par action au lieu d'un par point d'écart."""
        kept, dropped = self._select_endpoints(action, urls, extra_dropped=extra_dropped)
        out = [self._finding(
            u, f"{marker} : {u}",
            "Endpoint in-scope référencé (cartographie de surface — jamais appelé ici).",
            f"# endpoint in-scope à vérifier : {u}") for u in kept]
        if dropped:
            out.append(self._infra_non_target_finding(action, dropped))
        return out

    def _select_endpoints(self, action, urls, extra_dropped=()):
        """(endpoints RETENUS, non-cibles ÉCARTÉES) — SOURCE UNIQUE de la SÉLECTION d'endpoints
        chaînables : dédup (ordre préservé), non-cibles d'infra reconnues AVANT le scope-guard,
        re-validation fail-closed du périmètre, cap `crawl_max_endpoints`.

        Extraite de `_endpoint_findings` (dont elle ne change RIEN au rendu) parce qu'un second
        émetteur en a besoin SANS son évidence : `recon.content` a, lui, un STATUT HTTP réel à
        rapporter — « jamais appelé ici » y serait faux. Un module qui recopierait la sélection pour
        écrire sa propre évidence ferait diverger le cap, le filtre d'infra et le scope-guard : c'est
        exactement la dérive que ce dépôt ferme partout ailleurs. Pur, ne lève jamais."""
        allow = action.params.get("in_scope", ())            # échappatoire 1 : le périmètre nomme le namespace
        # Cap RÉSOLU par profil de ressources (`crawl_max_endpoints`) : override éventuel > profil >
        # défaut-classe (`self.MAX_ENDPOINTS`, préservant un éventuel override de sous-classe). `balanced`
        # == 25 == défaut -> byte-identique ; `low` réduit (10), `full` élargit (50).
        max_endpoints = resource_profile.resolve("crawl_max_endpoints", default=self.MAX_ENDPOINTS)
        out, dropped = [], list(extra_dropped)
        for u in list(dict.fromkeys(urls)):                  # dédup en préservant l'ordre
            if len(out) >= max_endpoints:
                break
            # NON-CIBLE reconnue AVANT le scope-guard : elle ne consomme pas le budget d'endpoints
            # (le cap reste disponible pour de VRAIS endpoints applicatifs).
            if (fam := infra_urls.classify(u, allow_patterns=allow)):
                dropped.append((u, fam))
                continue
            if not self._host_in_scope(action, _host_only(u)):   # défense en profondeur (fail-closed)
                continue
            out.append(u)
        return out, dropped

    def _infra_non_target_finding(self, action, dropped):
        """CONSTAT UNIQUE des non-cibles d'infra écartées de la cartographie (`status='skipped'`).
        Dit-le une fois, clairement : combien, quelles familles, quelles URLs (bornées), et comment
        les tester quand même. C'est ce qui rend l'écart VISIBLE au lieu d'une troncature silencieuse."""
        families = sorted({fam for _u, fam in dropped})
        detail = " ; ".join(infra_urls.skip_reason(f) for f in families)
        urls = ", ".join(u for u, _f in dropped[:5]) + (" …" if len(dropped) > 5 else "")
        return self._skipped(
            action.target,
            f"{infra_urls.NON_TARGET_MARKER} — {len(dropped)} endpoint(s) écarté(s) de la cartographie",
            f"Famille(s) : {', '.join(families)}. {detail} URL(s) écartée(s) : {urls}",
            f"# non-cible(s) d'edge reconnue(s) ({len(dropped)}) — non ajoutée(s) au graphe : {urls}")

    def dry(self, action):
        raise NotImplementedError

    def fire(self, action):
        raise NotImplementedError


# =================================================================================================
@register("recon.subdomains")
class SubdomainEnum(PassiveSurface):
    kind = "recon.subdomains"
    mitre = techniques.mitre_for("recon.subdomains")        # T1590 (source de vérité : techniques.py)
    tool = "forge/modules/recon_surface.py:recon.subdomains"
    description = ("Énumération PASSIVE de sous-domaines (certificate transparency crt.sh + passive "
                   "DNS optionnel), STRICTEMENT verrouillée aux racines in-scope. Découverte informative (T1590).")
    MAX_HOSTS = 500

    def _sources(self, domain, action):
        """(nom, url) des sources passives à interroger. crt.sh (CT) par défaut ; passive DNS via un
        gabarit d'URL optionnel `params.passive_dns_url` (contenant `{domain}`)."""
        srcs = [("crt.sh", f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json")]
        tmpl = action.params.get("passive_dns_url")
        if tmpl:
            try:
                srcs.append(("passive_dns", tmpl.format(domain=domain)))
            except Exception:                               # noqa: BLE001
                pass
        return srcs

    def dry(self, action):
        return (f"# passif : crt.sh CT + passive DNS pour %.{action.target} ; "
                f"filtrer STRICTEMENT aux racines in-scope (hôtes hors périmètre jamais émis)")

    def fire(self, action):
        domain = action.target
        if not self._target_allowed(action):
            return [self._skipped(domain, "recon.subdomains non exécuté — cible hors périmètre (fail-closed)",
                                  "La cible n'appartient pas au périmètre in-scope ; aucune requête émise.",
                                  self.dry(action))]
        discovered, reached, tried = set(), 0, []
        for name, url in self._sources(domain, action):
            tried.append(name)
            st, body, _ = self._http_get(url, timeout=action.params.get("timeout", 20))
            if st is None:
                continue                                    # source injoignable -> on tente la suivante
            reached += 1
            discovered |= self._parse(body)
        if reached == 0:
            return [self._skipped(domain, "recon.subdomains non concluant — sources passives injoignables",
                                  f"Aucune source atteinte ({', '.join(tried) or 'aucune'}) — réseau/source indisponible.",
                                  self.dry(action))]
        # VERROU périmètre : ne garder que les (sous-)domaines des racines déclarées, hors out_scope.
        in_scope_hosts = sorted(h for h in discovered if self._host_in_scope(action, h))
        filtered = len(discovered) - len(in_scope_hosts)
        findings = [self._finding(
            domain, f"Sous-domaines découverts (passif) : {len(in_scope_hosts)} in-scope",
            (f"{len(in_scope_hosts)} sous-domaine(s) in-scope via {', '.join(tried)} "
             f"({filtered} hors périmètre écarté(s), jamais émis). "
             f"Exemples : {', '.join(in_scope_hosts[:40]) or '—'}"),
            self.dry(action))]
        for h in in_scope_hosts[:self.MAX_HOSTS]:           # un finding informatif par hôte (enrichit le graphe)
            # TITRE-marqueur partagé (techniques.DISCOVERY_SUBDOMAIN_MARKER) : le cerveau le détecte pour
            # CHAÎNER la vérification (recon.tech/recon.waf + oracles) sur ce nouvel hôte in-scope.
            findings.append(self._finding(
                h, f"{techniques.DISCOVERY_SUBDOMAIN_MARKER} : {h}",
                f"Découvert via source(s) passive(s) {', '.join(tried)} ; racine {domain}.",
                f"# hôte passif in-scope ; vérifier : dig +short {h}"))
        return findings

    @staticmethod
    def _parse(body):
        """Extrait un set d'hôtes d'une réponse crt.sh (JSON array OU objets ligne-à-ligne) ou d'un
        flux texte passive-DNS générique (un hôte par ligne/jeton). Robuste, ne lève jamais."""
        hosts = set()
        if not body:
            return hosts

        def _add(v):
            for line in str(v).splitlines():
                h = line.strip().lstrip("*.").casefold()
                if h and "." in h and "@" not in h and "/" not in h and " " not in h:
                    hosts.add(h)

        parsed = None
        try:
            parsed = json.loads(body)
        except ValueError:
            rows = []                                        # crt.sh « legacy » : un objet JSON / ligne
            for line in body.splitlines():
                line = line.strip().rstrip(",")
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    rows = None
                    break
            parsed = rows
        if isinstance(parsed, list):
            for e in parsed:
                if isinstance(e, dict):
                    for key in ("name_value", "common_name", "name", "hostname"):
                        if e.get(key):
                            _add(e[key])
                elif isinstance(e, str):
                    _add(e)
            return hosts
        for tok in re.split(r"[\s,]+", body):                # flux texte générique
            _add(tok)
        return hosts


# =================================================================================================
@register("recon.dns")
class DnsRecords(PassiveSurface):
    kind = "recon.dns"
    mitre = techniques.mitre_for("recon.dns")               # T1590.002
    tool = "forge/modules/recon_surface.py:recon.dns"
    description = ("Résolution DNS (A/AAAA/CNAME/MX/TXT/NS) des hôtes in-scope. Backend dnspython > "
                   "dig > socket (A/AAAA seul) ; résolution impossible -> skipped (T1590.002).")
    RTYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")

    def _hosts(self, action):
        """Cible + hôtes additionnels (`params.hosts`), dédupliqués en préservant l'ordre."""
        raw = [action.target] + [h for h in (action.params.get("hosts") or []) if h]
        seen, out = set(), []
        for h in raw:
            if h not in seen:
                seen.add(h)
                out.append(h)
        return out

    def dry(self, action):
        return f"# résolution {'/'.join(self.RTYPES)} pour {action.target} (dnspython | dig | socket)"

    def fire(self, action):
        if not self._target_allowed(action):
            return [self._skipped(action.target, "recon.dns non exécuté — cible hors périmètre (fail-closed)",
                                  "Cible hors in-scope ; aucune résolution émise.", self.dry(action))]
        findings = []
        for host in self._hosts(action):
            if not self._in_scope_flat(action, host):        # verrou fail-closed sur la liste d'hôtes
                findings.append(self._skipped(
                    host, f"recon.dns — hôte hors périmètre écarté : {host}",
                    "Hôte hors in-scope ; non résolu (fail-closed).", self.dry(action)))
                continue
            records, backend, ok = self._resolve_all(host, self.RTYPES)
            if not ok:
                findings.append(self._skipped(
                    host, f"recon.dns non concluant — résolution indisponible ({host})",
                    f"Backend '{backend}' indisponible ou échec (réseau ou outil DNS absent).", self.dry(action)))
                continue
            lines = []
            for rt in self.RTYPES:
                vals = records.get(rt) or []
                if vals:
                    lines.append(f"{rt}: {', '.join(vals[:12])}")
            evidence = f"backend={backend} ; " + (" | ".join(lines) if lines else "aucun enregistrement")
            findings.append(self._finding(
                host, f"Enregistrements DNS — {host}", evidence,
                f"dig +short A/AAAA/CNAME/MX/TXT/NS {host}"))
        return findings

    @staticmethod
    def _resolve_all(host, rtypes):
        """(records: dict[str,list[str]], backend: str, ok: bool). ok=False => résolution impossible
        (réseau/outil) -> l'appelant émet `skipped`. Backends, dans l'ordre : dnspython > dig > socket.
        Seam monkeypatché par les tests (aucun réseau réel en test). Ne lève jamais."""
        # 1) dnspython (optionnel) — tous les types d'enregistrement
        try:
            import dns.resolver as _dnsr                     # noqa: WPS433
            records, any_ok = {}, False
            for rt in rtypes:
                try:
                    ans = _dnsr.resolve(host, rt, lifetime=8)
                    records[rt] = [x.to_text().strip() for x in ans]
                    if records[rt]:
                        any_ok = True
                except Exception:                            # noqa: BLE001 (NXDOMAIN/NoAnswer/timeout par type)
                    records[rt] = []
            return records, "dnspython", any_ok
        except ImportError:
            pass
        except Exception:                                    # noqa: BLE001
            pass
        # 2) dig (optionnel) — tous les types via +short
        if shutil.which("dig"):
            records, any_ok = {}, False
            for rt in rtypes:
                rc, out, _ = runner.tool("dig", None, ["+short", rt, host], timeout=15)
                if rc == 127:                                # dig disparu entre-temps -> repli socket
                    break
                vals = [ln.strip() for ln in (out or "").splitlines() if ln.strip()]
                records[rt] = vals
                if vals:
                    any_ok = True
            else:
                return records, "dig", any_ok
        # 3) socket (toujours présent) — A/AAAA uniquement
        records = {rt: [] for rt in rtypes}
        try:
            for fam, _, _, _, sockaddr in socket.getaddrinfo(host, None):
                ip = sockaddr[0]
                if fam == socket.AF_INET and ip not in records["A"]:
                    records["A"].append(ip)
                elif fam == socket.AF_INET6 and ip not in records["AAAA"]:
                    records["AAAA"].append(ip)
            return records, "socket", bool(records["A"] or records["AAAA"])
        except Exception:                                    # noqa: BLE001 (réseau/NXDOMAIN)
            return records, "socket", False


# =================================================================================================
@register("recon.js_endpoints")
class JsEndpoints(PassiveSurface):
    kind = "recon.js_endpoints"
    mitre = techniques.mitre_for("recon.js_endpoints")      # T1594
    tool = "forge/modules/recon_surface.py:recon.js_endpoints"
    description = ("Récupère les pages in-scope et extrait routes/URLs d'API référencées dans leur "
                   "JavaScript (cartographie de surface). Endpoints jamais appelés (T1594).")
    MAX_JS = 12              # scripts cités par la page
    MAX_CHUNKS = 20          # morceaux chargés à la demande, trouvés dans ces scripts
    JS_MAXLEN = 4_000_000    # un script applicatif dépasse souvent la borne commune de 500 000 octets
    _SCRIPT_SRC = re.compile(r'<(?:script|link)\b[^>]+(?:src|href)=["\']([^"\']+\.m?js(?:\?[^"\']*)?)["\']'
                             r'|<script[^>]+src=["\']([^"\']+)["\']', re.I)
    _LINK = re.compile(r'<a\b[^>]+href=["\'](?!#|javascript:)', re.I)
    _URL = re.compile(r'https?://[^\s"\'`<>()\\]{4,}')

    def dry(self, action):
        return (f"# GET {action.target} + fichiers JS in-scope ; extraire routes/URLs d'API par regex "
                f"(cartographie — jamais appelées)")

    def fire(self, action):
        page = action.target
        if not self._target_allowed(action):
            return [self._skipped(page, "recon.js_endpoints non exécuté — cible hors périmètre (fail-closed)",
                                  "Cible hors in-scope ; aucune requête émise.", self.dry(action))]
        st, html, _ = self._http_get(self._url(page), timeout=action.params.get("timeout", 20))
        if st is None:
            return [self._skipped(page, "recon.js_endpoints non concluant — page injoignable",
                                  "La page in-scope n'a pu être récupérée (réseau indisponible).", self.dry(action))]
        texts = [html or ""]
        # fichiers JS référencés (<script src>) — UNIQUEMENT même périmètre in-scope (verrou STRICT
        # fail-closed sur l'hôte : jamais récupérer un JS hors des racines déclarées), bornés.
        js_urls = []
        for src in (a or b for a, b in self._SCRIPT_SRC.findall(html or "")):
            absu = urllib.parse.urljoin(self._url(page), src)
            if absu.startswith("http") and self._host_in_scope(action, _host_only(absu)):
                js_urls.append(absu)
        # NON-CIBLES D'INFRASTRUCTURE, 2e point d'écart : une page derrière un challenge managé référence
        # les SCRIPTS DE L'EDGE (`/cdn-cgi/challenge-platform/scripts/…`). Depuis que la recon franchit le
        # défi (cf. l'ordre de précédence d'UA dans `_http_get`), ces scripts sont IN-SCOPE par l'hôte et
        # seraient récupérés : effort perdu et requêtes de plus vers le CDN (le « hammering » qui se
        # remarque sur un vrai programme). On ne les récupère PAS ; ils rejoignent le MÊME constat unique.
        js_urls, dropped_js = self._partition_infra(action, js_urls)
        # MORCEAUX CHARGÉS À LA DEMANDE : une application monopage range l'essentiel de ses routes dans des
        # scripts que le HTML ne cite pas. Mêmes gardes que les scripts de la page, budget à part.
        queue = list(dict.fromkeys(js_urls))[:self.MAX_JS]
        seen, budget, left = set(queue), len(queue) + self.MAX_CHUNKS, 0
        while queue:
            ju = queue.pop(0)
            jst, jbody, _ = self._http_get(ju, timeout=action.params.get("timeout", 20), maxlen=self.JS_MAXLEN)
            if jst is None or not jbody:
                continue
            texts.append(jbody)
            chunks, dropped = self._partition_infra(action, [
                u for u in js_routes.scripts(jbody, ju, self._url(page))
                if u not in seen and u.startswith("http") and self._host_in_scope(action, _host_only(u))])
            dropped_js += dropped
            for u in chunks:
                if len(seen) < budget:
                    seen.add(u)
                    queue.append(u)
                else:
                    left += 1
        # extraction : routes/paths + URLs absolues (classées in-scope vs externes, jamais appelées).
        paths, ext_urls, inscope_urls = set(), set(), set()
        for t in texts:
            paths.update(js_routes.routes(t))
            for u in self._URL.findall(t):
                u = u.rstrip('\\",\')')
                (inscope_urls if self._host_in_scope(action, _host_only(u)) else ext_urls).add(u)
        sorted_paths = js_routes.ranked(paths)
        if not (sorted_paths or inscope_urls or ext_urls):
            # AUCUN endpoint extrait : soit page « nue » (rien à découvrir), soit recon CHALLENGÉE par un
            # WAF/challenge managé (403 / interstitiel Cloudflare « Just a moment »…). Dans le 2e cas on
            # émet le MARQUEUR DE CHALLENGE partagé (techniques.DISCOVERY_CHALLENGE_MARKER) : le cerveau
            # le détecte (edge f) pour AUTO-PROPOSER la découverte backed-browser evasion.discover, qui
            # franchit le challenge et ré-alimente la chaîne discovery->oracle (là où la recon HTTP n'a
            # rien pu voir). C'est LA réponse au trou « WAF -> 0 endpoint -> 0 oracle ».
            if techniques.looks_like_challenge(st, html):
                # LE MODULE SAVAIT DÉJÀ, ET DISAIT QUAND MÊME « tested ». Ce marqueur a été émis
                # **20 fois** dans `gxrun2` avec `status='tested'` : le titre nommait le challenge
                # pendant que le statut affirmait « j'ai vérifié, rien trouvé ». L'information n'était
                # pas manquante — elle n'était pas SUIVIE D'EFFET.
                #
                # Le déclassement n'est PAS appliqué sur ce marqueur seul : `looks_like_challenge` est
                # la voie LARGE (tout 403/429/503 en est un), bonne pour BASCULER la recon vers le
                # navigateur, mauvaise pour taire un constat. On exige la MÊME preuve explicite que
                # partout ailleurs — l'hôte marqué `CHALLENGED` par le corps d'erreur prélevé
                # ci-dessus (`_mark_if_challenged`), par `Oracle._http` ou par `recon.httpx`. Un 403
                # NU laisse donc le marqueur en `tested`, exactement comme avant (résiduel assumé).
                challenged = [self._finding(
                    page, f"recon.js_endpoints — {techniques.DISCOVERY_CHALLENGE_MARKER}",
                    (f"HTTP {st} et aucun endpoint extrait : signature de challenge/WAF managé observée "
                     f"(découverte plain-HTTP bloquée). Bascule sur la découverte backed-browser "
                     f"(evasion.discover) recommandée pour franchir le challenge et cartographier la surface."),
                    self.dry(action))]
                return _blind.downgrade(_blind.tool_witness(page), challenged)
            none_found = [self._finding(page, "recon.js_endpoints — aucun endpoint extrait",
                                        "Aucune route/URL d'API détectée dans le JS de la page.",
                                        self.dry(action))]
            return _blind.downgrade(_blind.tool_witness(page), none_found)
        cut = f" ; {left} morceau(x) non lu(s), borne de {self.MAX_CHUNKS} atteinte" if left else ""
        evidence = (f"scripts lus : {len(texts) - 1}{cut} || "
                    f"routes/paths ({len(paths)}) : {', '.join(sorted_paths[:60]) or '—'} || "
                    f"URLs in-scope ({len(inscope_urls)}) : {', '.join(sorted(inscope_urls)[:20]) or '—'} || "
                    f"URLs externes non appelées ({len(ext_urls)}) : {', '.join(sorted(ext_urls)[:10]) or '—'}")
        summary = self._finding(
            page, f"Endpoints extraits du JS : {len(paths) + len(inscope_urls)} in-scope",
            evidence, self.dry(action))
        # cibles CHAÎNABLES (edge C) : URLs absolues in-scope + chemins relatifs rattachés à la racine de
        # la page. Émises comme findings par-endpoint que le cerveau vérifie via les oracles.
        endpoints = sorted(inscope_urls) + [urllib.parse.urljoin(self._url(page), p) for p in sorted_paths]
        out = [summary]
        if len(texts) > 1 and not self._LINK.search(html or ""):
            # Page livrée sans un seul lien : la navigation est construite par le script.
            out.append(self._finding(
                page, f"recon.js_endpoints — {techniques.DISCOVERY_SPA_MARKER}",
                "La page ne contient aucun lien et charge un script : sa navigation n'existe qu'à "
                "l'exécution. Les routes ci-dessus sont LUES dans le script. Le navigateur gouverné "
                "(evasion.discover), s'il est disponible, peut observer celles qu'il assemble.",
                self.dry(action)))
        return out + self._endpoint_findings(action, endpoints,
                                                   techniques.DISCOVERY_ENDPOINT_MARKER,
                                                   extra_dropped=dropped_js)


# =================================================================================================
@register("recon.urls")
class HistoricalUrls(PassiveSurface):
    kind = "recon.urls"
    mitre = techniques.mitre_for("recon.urls")              # T1596
    tool = "forge/modules/recon_surface.py:recon.urls"
    description = ("Découverte PASSIVE d'URLs historiques (Wayback CDX / CommonCrawl) pour les hôtes "
                   "in-scope, filtrée aux racines déclarées. Aucune URL n'est requêtée (T1596).")
    MAX_URLS = 800

    def _sources(self, domain, action):
        limit = action.params.get("limit", 2000)
        srcs = [("wayback",
                 f"http://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(domain)}/*"
                 f"&output=json&fl=original&collapse=urlkey&limit={limit}")]
        cc = action.params.get("commoncrawl_url")            # gabarit optionnel avec `{domain}`
        if cc:
            try:
                srcs.append(("commoncrawl", cc.format(domain=domain)))
            except Exception:                                # noqa: BLE001
                pass
        return srcs

    def dry(self, action):
        return (f"# passif : Wayback CDX / CommonCrawl pour {action.target}/* "
                f"(filtré STRICTEMENT aux racines in-scope)")

    def fire(self, action):
        domain = action.target
        if not self._target_allowed(action):
            return [self._skipped(domain, "recon.urls non exécuté — cible hors périmètre (fail-closed)",
                                  "Cible hors in-scope ; aucune requête émise.", self.dry(action))]
        found, reached, tried = set(), 0, []
        for name, url in self._sources(domain, action):
            tried.append(name)
            st, body, _ = self._http_get(url, timeout=action.params.get("timeout", 25))
            if st is None:
                continue
            reached += 1
            found |= self._parse(body)
        if reached == 0:
            return [self._skipped(domain, "recon.urls non concluant — archives injoignables",
                                  f"Aucune source atteinte ({', '.join(tried) or 'aucune'}) — réseau indisponible.",
                                  self.dry(action))]
        in_scope_urls = sorted(u for u in found if self._host_in_scope(action, _host_only(u)))
        filtered = len(found) - len(in_scope_urls)
        # ÉCART DES ASSETS STATIQUES avant le chaînage : un média historique n'est cible d'aucun
        # oracle et saturerait le budget d'endpoints (mesuré en conditions réelles, cf. _STATIC_EXT).
        chainable, static_assets = self._drop_static_assets(in_scope_urls)
        summary = self._finding(
            domain, f"URLs historiques (passif) : {len(in_scope_urls)} in-scope",
            (f"{len(in_scope_urls)} URL(s) in-scope via {', '.join(tried)} "
             f"({filtered} hors périmètre écartée(s) ; {len(static_assets)} asset(s) statique(s) "
             f"écarté(s) du chaînage). Exemples chaînables : {', '.join(chainable[:40]) or '—'}"),
            self.dry(action))
        out = [summary]
        if static_assets:
            # NON en silence : un constat unique compté, comme pour les non-cibles d'infra.
            ex = ", ".join(static_assets[:5]) + (" …" if len(static_assets) > 5 else "")
            out.append(self._skipped(
                domain, f"recon.urls — {len(static_assets)} asset(s) statique(s) écarté(s) du chaînage",
                (f"Médias/CSS/fontes/vidéos sans paramètre injectable : cible d'aucun oracle. "
                 f"Exemples : {ex}. Pour en tester un explicitement, l'ajouter comme cible."),
                f"# {len(static_assets)} asset(s) statique(s) non chaîné(s) : {ex}"))
        # cibles CHAÎNABLES (edge C) : chaque URL historique in-scope émise comme finding par-endpoint
        # (bornée) que le cerveau vérifie via les oracles.
        return out + self._endpoint_findings(action, chainable, techniques.DISCOVERY_HISTORICAL_URL_MARKER)

    @staticmethod
    def _parse(body):
        """URLs d'une réponse Wayback CDX (JSON : lignes de listes, 1ère = en-tête) ou d'un flux texte
        (une URL par ligne). Robuste, ne lève jamais."""
        urls = set()
        if not body:
            return urls
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if isinstance(data, list):
            for row in data:
                if isinstance(row, list) and row:
                    v = str(row[0]).strip()
                    if v.lower() == "original":              # ligne d'en-tête CDX
                        continue
                    if v.startswith("http"):
                        urls.add(v)
                elif isinstance(row, str) and row.strip().startswith("http"):
                    urls.add(row.strip())
            return urls
        for line in body.splitlines():                       # flux texte générique
            line = line.strip()
            if line.startswith("http"):
                urls.add(line)
        return urls


# =================================================================================================
@register("recon.tech")
class TechFingerprint(PassiveSurface):
    kind = "recon.tech"
    mitre = techniques.mitre_for("recon.tech")              # T1592.002
    tool = "forge/modules/recon_surface.py:recon.tech"
    description = ("Fingerprint techno depuis les réponses HTTP (Server/X-Powered-By/cookies/meta) ; "
                   "enrichi par httpx -tech-detect si disponible. Passif, in-scope seulement (T1592.002).")
    HX, HX_IMG = "httpx", "projectdiscovery/httpx"
    _HEADER_SIGS = {
        "server": "Server", "x-powered-by": "X-Powered-By", "via": "Via", "x-generator": "X-Generator",
        "x-aspnet-version": "ASP.NET", "x-aspnetmvc-version": "ASP.NET MVC",
        "x-drupal-cache": "Drupal", "x-drupal-dynamic-cache": "Drupal", "x-shopify-stage": "Shopify",
        "x-vercel-id": "Vercel", "x-served-by": "Varnish/Fastly", "cf-ray": "Cloudflare",
        "x-amz-cf-id": "AWS CloudFront", "x-envoy-upstream-service-time": "Envoy",
    }
    _VALUE_HEADERS = ("server", "x-powered-by", "via", "x-generator")
    _COOKIE_SIGS = {
        "phpsessid": "PHP", "jsessionid": "Java/JSP", "asp.net_sessionid": "ASP.NET",
        "aspxauth": "ASP.NET", "laravel_session": "Laravel", "_rails": "Ruby on Rails",
        "connect.sid": "Node/Express", "csrftoken": "Django", "sessionid": "Django",
    }
    _BODY_SIGS = [
        ("wp-content", "WordPress"), ("wp-includes", "WordPress"),
        ('name="generator" content="drupal', "Drupal"), ("__next_data__", "Next.js"),
        ("/_nuxt/", "Nuxt.js"), ("ng-version", "Angular"), ("data-reactroot", "React"),
        ("__react", "React"),
    ]

    def dry(self, action):
        return (f"# GET {action.target} -> analyse Server/X-Powered-By/cookies/meta "
                f"(+ httpx -tech-detect si disponible)")

    def fire(self, action):
        target = action.target
        if not self._target_allowed(action):
            return [self._skipped(target, "recon.tech non exécuté — cible hors périmètre (fail-closed)",
                                  "Cible hors in-scope ; aucune requête émise.", self.dry(action))]
        techs, evidence_bits = set(), []
        url, st, body, headers = self._fetch_web(target, timeout=action.params.get("timeout", 20))
        if st is not None:
            low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
            for hk, label in self._HEADER_SIGS.items():
                if hk in low:
                    techs.add(f"{label}={low[hk]}" if hk in self._VALUE_HEADERS else label)
            setc = low.get("set-cookie", "").lower()
            for ck, label in self._COOKIE_SIGS.items():
                if ck in setc:
                    techs.add(label)
            bl = (body or "").lower()
            for sig, label in self._BODY_SIGS:
                if sig in bl:
                    techs.add(label)
            evidence_bits.append(
                f"HTTP {st} ; Server={low.get('server', '—')} ; X-Powered-By={low.get('x-powered-by', '—')}")
        # enrichissement OPTIONNEL par httpx -tech-detect (si binaire/docker présent et non désactivé).
        if action.params.get("use_httpx", True) and runner.available(self.HX, self.HX_IMG, prefer_docker=True):
            rc, out, _ = runner.tool(
                self.HX, self.HX_IMG,
                ["-u", url, "-tech-detect", "-silent", "-json", "-no-color"],
                timeout=60, prefer_docker=True)
            if rc == 0 and out:
                evidence_bits.append("httpx: " + out.strip()[:400])
                for line in out.splitlines():
                    try:
                        j = json.loads(line)
                    except ValueError:
                        continue
                    for t in (j.get("tech") or j.get("technologies") or []):
                        techs.add(str(t))
        if st is None and not techs:                         # aucune réponse HTTP ET pas de httpx -> dégradé
            return [self._skipped(target, "recon.tech non concluant — cible injoignable et httpx indisponible",
                                  "Aucune réponse HTTP et pas de httpx pour le fingerprint (dégradation).",
                                  self.dry(action))]
        return [self._finding(
            target, f"Fingerprint techno : {len(techs)} signature(s)",
            (", ".join(sorted(techs)) or "aucune signature détectée")
            + (" || " + " ; ".join(evidence_bits) if evidence_bits else ""),
            self.dry(action))]
