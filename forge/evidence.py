# SPDX-License-Identifier: AGPL-3.0-or-later
"""forge.evidence — LE MAGASIN DE PREUVES : la paire requête/réponse qui JUSTIFIE un finding.

POURQUOI. Un finding dont l'impact n'est pas DÉMONTRÉ ne convainc pas un triager, même quand la
détection est juste. Or un `Finding` ne portait jusqu'ici qu'`evidence`, une CITATION que l'oracle
rédige LUI-MÊME, et `poc`, une commande à rejouer. Un triager demande l'ÉCHANGE : la requête telle
qu'elle est PARTIE, la réponse telle qu'elle est REVENUE. C'est ce que ce module conserve.

CE QU'IL GARANTIT

  1. RIEN SANS CONTEXTE LIÉ. `record()` est un NO-OP hors d'un contexte `using` — que le moteur ne lie
     autour de `fire()` que si l'opérateur a passé `--evidence`. Un run par défaut reste donc
     BYTE-IDENTIQUE à l'historique : aucun octet capturé, et pas une clef de plus dans le ledger
     (cf. `schema.Finding.to_dict`, qui OMET `evidence_ref` quand il est vide).

  2. RÉDACTION À LA CAPTURE, JAMAIS À LA SORTIE (fail-closed). Le secret n'ENTRE PAS dans le magasin :
     il est neutralisé AVANT la construction de l'`Exchange`, donc avant le hachage, avant l'écriture
     et avant le rapport. Deux couches, dans cet ordre :
       a) les en-têtes TOUJOURS-SECRETS sont écrasés PAR LA CLEF (`ALWAYS_REDACT`). C'est la garde
          PRIMAIRE, et elle est indispensable : la regex « masque jusqu'en fin de ligne » de
          `redact.redact_secrets` attend une LIGNE `Cookie: sid=…` et ne voit donc PAS une paire
          STRUCTURÉE `("Cookie", "sid=…")`. S'en remettre à elle seule ici laisserait fuir la session.
       b) tout texte restant — URL, valeurs d'en-tête, corps — passe par `redact.redact_secrets`, la
          surface UNIQUE et auditée du dépôt (JWT, AWS, GitHub, Slack, PEM, `user:pass@`, `clef=val`…).
     ⚠️ On n'écrit PAS un second rédacteur ici. Trois implémentations avaient déjà divergé dans ce
     dépôt et de vrais secrets FUYAIENT par deux des trois : il n'existe qu'un rédacteur, c'est
     `forge.redact`, et tout chemin délègue.
     La CLEF est conservée avec `[REDACTED]` pour valeur : « cette requête PORTAIT une session
     authentifiée » est une information de PREUVE dont le triager a besoin. On masque la valeur, on
     n'efface pas le fait.

  3. BORNÉ. Corps tronqués (`MAX_BODY`), en-têtes plafonnés (`MAX_HEADERS`), échanges plafonnés par
     action (`MAX_EXCHANGES`). Une réponse de 50 Mo ne peut donc ni faire exploser la RAM d'un poste à
     16 Go, ni gonfler le fichier de preuves. Toute troncature est DÉCLARÉE dans l'échange
     (`truncated`) : un corps coupé ne doit jamais se faire passer pour un corps complet.

  4. ADRESSÉ PAR LE CONTENU, donc DÉTERMINISTE. `exchange_id` = SHA-256 du JSON canonique de l'échange
     RÉDIGÉ ; `bundle_id` = SHA-256 des ids TRIÉS du lot. Deux conséquences, et la seconde est la plus
     intéressante :
       · le ledger SIGNÉ reste déterministe — l'égalité pool=1 ≡ pool=8 que prouve
         `tests/test_engine_parallel.py` tient encore. ⚠️ PORTÉE EXACTE, car la première version
         de cette ligne disait « même si un oracle tire ses sondes en parallèle » et c'était FAUX :
         le collecteur est **thread-local**, donc les threads PROPRES d'un oracle (`race.condition`
         dans son `ThreadPoolExecutor`) ne le voient pas du tout — ils ne produisent aucune preuve,
         et le moteur le DÉCLARE. Ce qui est garanti, c'est le parallélisme des WORKERS DU MOTEUR,
         chacun liant son propre collecteur ;
       · le `evidence_ref` journalisé dans le ledger signé S'ENGAGE sur le contenu EXACT des échanges.
         Quiconque détient le ledger et le fichier de preuves peut vérifier qu'aucun des deux n'a été
         retouché, SANS détenir de secret — exactement comme `forge ledger verify`. Une preuve dont le
         lien au finding est lui-même infalsifiable, ce qu'un magasin de trafic ordinaire n'offre pas.
     C'est POUR CETTE RAISON que le lot est trié par id et non chronologique : la chronologie
     intra-action n'est pas garantie déterministe, le tri l'est. Le compromis est assumé et documenté.

  5. STDLIB SEULE, ZÉRO EFFET DE BORD RÉSEAU. Ce module n'ouvre AUCUNE connexion : il enregistre ce
     que `Oracle._http` a déjà émis. Et il ne REJOUE rien — pas de « traffic replay » :
     re-tirer une requête mutante sur une cible tierce serait un effet de bord NON gouverné
     par le ROE ni par le scope-guard, donc hors de ce que ce dépôt s'autorise.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import redact

# --- BORNES (module-level : patchables par un test, lisibles par l'opérateur) ----------------------
MAX_BODY: int = 8192        # CARACTÈRES de corps conservés PAR SENS (requête / réponse). Caractères
                            # et non octets : le texte est déjà décodé quand il arrive ici. En UTF-8
                            # un caractère pèse jusqu'à 4 octets, donc ce plafond borne le fichier à
                            # 4×MAX_BODY octets par sens dans le pire cas — borné, mais pas égal.
MAX_HEADERS: int = 32       # en-têtes conservés par sens (triés, donc déterministe)
MAX_NAME: int = 128         # longueur d'un NOM d'en-tête. Défaut mesuré en vérification adverse : le
                            # NOMBRE d'en-têtes était plafonné, pas la LONGUEUR de leurs noms — un
                            # hôte hostile renvoyant 32 noms de 60 Kio produisait **27,9 Mo pour UNE
                            # action**, donc « borné » était faux.
MAX_HEADER_VALUE: int = 512  # longueur d'une VALEUR d'en-tête (troncature DÉCLARÉE, cf. `_clean_headers`)
MAX_EXCHANGES: int = 16     # échanges conservés PAR ACTION (les premiers : la sonde qui prouve est tôt)
MAX_URL: int = 2048         # longueur d'URL conservée
MAX_RAW: int = 4 * MAX_BODY  # PLAFOND DUR sur le texte soumis au rédacteur, AVANT rédaction.
                            # Pourquoi : `redact.redact_secrets` porte un motif PEM `.*?` en DOTALL,
                            # dont le coût est QUADRATIQUE sur une entrée adverse. Mesuré en
                            # vérification : un corps de 200 Ko rempli de `-----BEGIN PRIVATE KEY-----`
                            # occupait **7,6 s avec le GIL tenu** — donc un déni de service sur NOTRE
                            # propre run, pas sur la cible. Ce plafond ramène le pire cas à ~0,2 s.
                            # ⚠️ Il est appliqué AVANT la rédaction, donc un secret situé au-delà
                            # pourrait être coupé en deux : c'est DÉCLARÉ (`truncated` porte
                            # `*_raw`), et un secret à 32 Kio d'un corps est de toute façon hors de
                            # ce qu'on conserve.

REDACTED: str = redact.REDACTED

# En-têtes dont la VALEUR est TOUJOURS un secret -> écrasés par la CLEF (garde primaire, cf. §2a).
# Miroir délibéré de la famille « en-têtes toujours-secrets » de `forge.redact`, en forme de CLEFS.
ALWAYS_REDACT: frozenset = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "api-key", "x-csrf-token", "x-xsrf-token",
})

# FRAGMENTS DE NOM qui rendent une valeur d'en-tête SECRÈTE par défaut.
#
# ⚠️ CE BLOC EXISTE PARCE QUE LA LISTE FERMÉE CI-DESSUS A FUI, ET C'EST MESURÉ. Première version du
# module : seuls ces 9 noms étaient masqués. Or `forge.session.Session` accepte N'IMPORTE QUEL nom
# d'en-tête, et `scope.example.json` documente précisément `"headers": {"X-CSRF": "<VALUE>"}` comme
# mécanisme de session. Vérification adverse : `X-CSRF`, `X-Session-Token`, `X-Access-Token`,
# `X-Amz-Security-Token` partaient EN CLAIR dans le fichier de preuves — y compris de bout en bout
# sur `access_control.idor`, c'est-à-dire sur le cas d'usage CENTRAL du lot. Une liste fermée de noms
# est une garde qui n'attrape que ce qu'elle sait nommer ; c'est exactement la leçon déjà écrite dans
# `rule-guatxlabs-public-register`, et elle s'appliquait ici.
#
# POSTURE : FAIL-CLOSED. Sur-masquer une valeur coûte une information de preuve ; sous-masquer écrit
# un secret sur le disque. Les deux ne se valent pas. Les en-têtes qui PORTENT une preuve —
# `Location` (open-redirect), `ETag` et `Content-Length` (canaux auxiliaires), `Content-Type`,
# `Date`, `Server`, `Allow`, `Vary` — ne contiennent aucun de ces fragments et restent lisibles.
SECRET_NAME_HINTS: tuple = (
    "auth", "token", "cookie", "session", "secret", "credential", "password", "passwd",
    "key", "csrf", "xsrf", "sid", "signature", "bearer", "jwt", "otp", "totp",
    "apikey", "api-key", "sso", "saml", "assertion", "nonce", "hmac", "private",
)


def name_is_secret(name, extra=()) -> bool:
    """Un NOM d'en-tête désigne-t-il une valeur secrète ? Trois sources, de la plus sûre à la moins :

      1. `extra` — les noms que le `SessionStore` a RÉELLEMENT injectés pour cette requête. C'est
         EXACT, pas heuristique : ce que la session gouvernée a fusionné est secret par construction,
         quel que soit son nom. `Oracle._http` les transmet.
      2. `ALWAYS_REDACT` — les noms toujours-secrets du protocole.
      3. `SECRET_NAME_HINTS` — fragment de nom. Heuristique, donc faillible, mais fail-closed.

    ⚠️ LA SOURCE 2 EST AUJOURD'HUI REDONDANTE, et c'est MESURÉ, pas supposé : chacun de ses 9 noms
    contient aussi un fragment de la source 3, si bien qu'une mutation qui supprime ENTIÈREMENT le
    test `low in ALWAYS_REDACT` est **behavior-neutral** — elle survit au banc, et c'est correct.
    Elle est gardée parce qu'elle est la liste EXPLICITE et auditable des en-têtes secrets par
    protocole : un lecteur ne doit pas avoir à dériver « Cookie est protégé » d'un fragment. Le test
    `test_les_deux_couches_se_recouvrent` épingle précisément cette relation, et criera le jour où
    on ajoutera à `ALWAYS_REDACT` un nom dont la protection ne tiendrait QU'À une seule couche.

    RISQUE RÉSIDUEL, et il est déclaré : un en-tête fourni par l'APPELANT (p. ex. via
    `params["accounts"][i]["headers"]`) dont le nom ne dit rien — `X-Ctx: <jeton>` — et que la session
    gouvernée n'a pas injecté, n'est attrapé par aucune des trois sources. Passer par `session` /
    `sessions` du scope, et non par des en-têtes d'appelant anonymes, met la source 1 en jeu."""
    low = str(name or "").strip().lower()
    if not low:
        return False
    if low in ALWAYS_REDACT:
        return True
    for e in extra or ():
        if str(e).strip().lower() == low:
            return True
    return any(h in low for h in SECRET_NAME_HINTS)

_state = threading.local()   # contexte courant (PAR THREAD, comme throttle/session/pin) : Recorder|None


# --- (1) l'échange, rédigé et borné ---------------------------------------------------------------
@dataclass(frozen=True)
class Exchange:
    """Une paire requête/réponse, DÉJÀ rédigée et DÉJÀ bornée. Immuable par construction : ce qui est
    haché est ce qui sera écrit, et ce qui sera écrit est ce qui sera rendu dans le rapport."""
    method: str
    url: str
    status: Optional[int]
    req_headers: Tuple[Tuple[str, str], ...] = ()
    req_body: str = ""
    resp_headers: Tuple[Tuple[str, str], ...] = ()
    resp_body: str = ""
    truncated: Tuple[str, ...] = ()      # ce qui a été coupé : 'req_body' | 'resp_body' | '*_headers' | 'url'

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "req_headers": [list(p) for p in self.req_headers],
            "req_body": self.req_body,
            "resp_headers": [list(p) for p in self.resp_headers],
            "resp_body": self.resp_body,
            "truncated": list(self.truncated),
        }


def _canon(obj) -> str:
    """JSON canonique (clefs triées, séparateurs serrés) — la MÊME discipline que le ledger signé,
    pour que l'id d'un échange soit reproductible d'une machine à l'autre."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def exchange_id(ex: Exchange) -> str:
    """SHA-256 (tronqué à 32 hex) du JSON canonique de l'échange RÉDIGÉ. Adressé par le contenu :
    deux sondes identiques partagent un id (dédup gratuite), et l'id ne dépend d'aucun compteur,
    d'aucune horloge et d'aucun ordre d'arrivée — c'est ce qui préserve le déterminisme du ledger."""
    return hashlib.sha256(_canon(ex.to_dict()).encode("utf-8")).hexdigest()[:32]


def bundle_id(ids: Iterable[str]) -> str:
    """SHA-256 (tronqué à 32 hex) des ids TRIÉS. Un lot est un ENSEMBLE d'échanges : son id ne doit pas
    dépendre de l'ordre dans lequel un oracle a tiré ses sondes.
    Lot vide -> chaîne vide : « aucune preuve liée » ne se distingue pas d'un champ absent."""
    xs = sorted(set(str(i) for i in ids if i))
    if not xs:
        return ""
    return hashlib.sha256(("\n".join(xs)).encode("utf-8")).hexdigest()[:32]


# --- (2) rédaction + bornage (le seul endroit où un octet brut est touché) -------------------------
def _text(value) -> str:
    """Normalise en str sans jamais lever (bytes réseau hostiles compris)."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _clean_text(value, limit: int) -> Tuple[str, bool, bool]:
    """RÉDIGE puis TRONQUE. Rendu : (texte, tronqué_après_rédaction, tronqué_AVANT_rédaction).

    L'ORDRE IMPORTE : tronquer d'abord pourrait couper un secret EN DEUX et faire échouer la regex
    qui l'aurait sinon reconnu (un JWT coupé au milieu ne matche plus `eyJ….….…`), laissant une
    MOITIÉ de secret sur le disque. On rédige donc sur le texte entier, puis on coupe.

    MAIS « le texte entier » ne peut pas être illimité : `redact_secrets` a un coût QUADRATIQUE sur
    une entrée adverse (motif PEM `.*?` en DOTALL) — 7,6 s avec le GIL tenu sur 200 Ko, mesuré en
    vérification adverse. On borne donc l'entrée à `MAX_RAW` AVANT de rédiger, et on le DÉCLARE
    séparément (3e valeur de retour -> marqueur `*_raw` dans `truncated`), parce que c'est le seul
    endroit du module où un secret pourrait être coupé en deux. Deux plafonds, deux aveux distincts :
    ne pas les confondre serait mentir sur lequel des deux a joué."""
    raw = _text(value)
    if not raw:
        return "", False, False
    cut_raw = len(raw) > MAX_RAW
    if cut_raw:
        raw = raw[:MAX_RAW]
    safe = redact.redact_secrets(raw)
    if len(safe) <= limit:
        return safe, False, cut_raw
    return safe[:limit], True, cut_raw


def _clean_headers(headers, extra_secret=()) -> Tuple[Tuple[Tuple[str, str], ...], Tuple[str, ...]]:
    """Rédige, borne et TRIE une table d'en-têtes. Accepte un dict comme un
    `email.message.Message` (ce que rend urllib) : les deux exposent `.items()`.
    Rendu : (paires, marqueurs de troncature).

    Un en-tête jugé secret par `name_is_secret` garde sa CLEF et perd sa VALEUR — « la requête
    portait une session » est une information de preuve. Les autres valeurs passent par la surface
    unique de rédaction, et sous leur FORME DE LIGNE (`Nom: valeur`) : les motifs d'en-tête de
    `forge.redact` sont ancrés sur `nom:` et masquent jusqu'en fin de ligne, donc leur passer la
    valeur NUE les désarme. Deuxième leçon de la vérification adverse, après la liste fermée.

    Le NOM est borné (`MAX_NAME`) : le nombre d'en-têtes l'était, leur longueur non — un hôte
    hostile produisait 27,9 Mo par action. Le tri rend la sortie déterministe (un `Message` ne
    garantit pas d'ordre stable)."""
    try:
        items = list(headers.items()) if headers is not None else []
    except Exception:          # noqa: BLE001 — table d'en-têtes hostile/exotique : on ne crashe pas
        return (), ()
    out: List[Tuple[str, str]] = []
    cut_name = cut_value = cut_raw = False
    for key, value in items:
        name = _text(key).strip()
        if not name:
            continue
        if len(name) > MAX_NAME:
            name, cut_name = name[:MAX_NAME], True
        if name_is_secret(name, extra_secret):
            out.append((name, REDACTED))
            continue
        # FORME DE LIGNE : `redact_secrets` voit ainsi ses motifs d'en-tête (`Nom: …` jusqu'en fin de
        # ligne). On ne lui redonne QUE la valeur après coup — le nom est déjà borné et sûr.
        line, trunc, raw_trunc = _clean_text(f"{name}: {_text(value)}", MAX_NAME + MAX_HEADER_VALUE)
        safe = line[len(name) + 2:] if line.startswith(f"{name}: ") else line
        if len(safe) > MAX_HEADER_VALUE:
            safe, trunc = safe[:MAX_HEADER_VALUE], True
        cut_value = cut_value or trunc
        cut_raw = cut_raw or raw_trunc
        out.append((name, safe))
    out.sort()
    marks: List[str] = []
    if len(out) > MAX_HEADERS:
        marks.append("count")
    if cut_name:
        marks.append("name")
    if cut_value:
        marks.append("value")
    if cut_raw:
        marks.append("raw")
    return tuple(out[:MAX_HEADERS]), tuple(marks)


def build(method, url, status, *, req_headers=None, req_body=None,
          resp_headers=None, resp_body=None, secret_names=()) -> Exchange:
    """Construit un `Exchange` RÉDIGÉ et BORNÉ. Pur, ne lève jamais : utilisable depuis `Oracle._http`,
    qui a pour contrat de ne JAMAIS crasher sur un réseau hostile.

    `secret_names` : les noms d'en-têtes que la session GOUVERNÉE a réellement injectés pour cette
    requête (cf. `name_is_secret`, source 1 — exacte). `Oracle._http` les fournit.

    TOUTE troncature est déclarée dans `truncated`, et chaque plafond a son propre marqueur :
    `url` · `req_headers:count|name|value|raw` · `req_body` · `req_body_raw` · `resp_headers:…` ·
    `resp_body` · `resp_body_raw`. Un marqueur agrégé (« quelque chose a été coupé ») ne dirait pas
    LEQUEL des deux plafonds a joué, et c'est précisément ce qui distingue une coupe inoffensive
    d'une coupe qui a pu scinder un secret."""
    safe_url, url_cut, url_raw = _clean_text(url, MAX_URL)
    rq_h, rq_marks = _clean_headers(req_headers, secret_names)
    rs_h, rs_marks = _clean_headers(resp_headers, secret_names)
    rq_b, rq_b_cut, rq_b_raw = _clean_text(req_body, MAX_BODY)
    rs_b, rs_b_cut, rs_b_raw = _clean_text(resp_body, MAX_BODY)
    cut: List[str] = []
    if url_cut:
        cut.append("url")
    if url_raw:
        cut.append("url_raw")
    cut += [f"req_headers:{m}" for m in rq_marks]
    if rq_b_cut:
        cut.append("req_body")
    if rq_b_raw:
        cut.append("req_body_raw")
    cut += [f"resp_headers:{m}" for m in rs_marks]
    if rs_b_cut:
        cut.append("resp_body")
    if rs_b_raw:
        cut.append("resp_body_raw")
    try:
        st = int(status) if status is not None else None
    except Exception:          # noqa: BLE001
        st = None
    return Exchange(method=_text(method).upper()[:16] or "GET", url=safe_url, status=st,
                    req_headers=rq_h, req_body=rq_b, resp_headers=rs_h, resp_body=rs_b,
                    truncated=tuple(cut))


# --- (3) le collecteur lié au thread --------------------------------------------------------------
@dataclass
class Recorder:
    """Collecteur d'échanges d'UNE action. Plafonné à `MAX_EXCHANGES` : au-delà, on ne garde rien de
    plus et on le DÉCLARE (`overflow`) — un lot silencieusement amputé serait une preuve trompeuse."""
    _by_id: Dict[str, Exchange] = field(default_factory=dict)
    overflow: int = 0
    errors: int = 0            # captures ABANDONNÉES sur exception -> déclarées, jamais tues

    @property
    def full(self) -> bool:
        """Le plafond est-il atteint ? Interrogé AVANT de construire l'échange : rédiger puis hacher
        un échange pour le jeter ensuite est du travail pur — mesuré en vérification adverse à 184
        constructions inutiles sur 200 requêtes, à 183 ms chacune sur un corps de 233 Ko."""
        return len(self._by_id) >= MAX_EXCHANGES

    def add(self, ex: Exchange) -> str:
        """Ajoute un échange et rend son id. Dédup par contenu : deux sondes identiques ne sont
        stockées qu'une fois (et l'id rendu est le même)."""
        eid = exchange_id(ex)
        if eid in self._by_id:
            return eid
        if self.full:
            self.overflow += 1
            return ""
        self._by_id[eid] = ex
        return eid

    @property
    def ids(self) -> List[str]:
        return sorted(self._by_id)

    @property
    def exchanges(self) -> List[Exchange]:
        """Les échanges TRIÉS PAR ID (cf. §4 : déterminisme avant chronologie)."""
        return [self._by_id[i] for i in sorted(self._by_id)]

    @property
    def ref(self) -> str:
        """L'id du lot — la valeur qui ira dans `Finding.evidence_ref`, donc dans le ledger signé."""
        return bundle_id(self._by_id)

    def __len__(self) -> int:
        return len(self._by_id)


def current() -> Optional[Recorder]:
    """Collecteur lié au thread, ou None (hors contexte -> `record()` est un no-op). Ne lève jamais."""
    return getattr(_state, "recorder", None)


class using:
    """Context manager : lie un collecteur le temps d'un `fire()`. Miroir exact de `throttle.using` /
    `session.using` / `pin.using` — même discipline thread-local, même restauration du contexte
    précédent en sortie (réentrance sûre).

    `enabled=False` (le DÉFAUT du moteur, sans `--evidence`) lie None : aucun octet n'est capturé et
    le comportement est byte-identique à l'historique."""

    def __init__(self, enabled: bool = True):
        self.recorder = Recorder() if enabled else None

    def __enter__(self) -> Optional[Recorder]:
        self.prev = getattr(_state, "recorder", None)
        _state.recorder = self.recorder
        return self.recorder

    def __exit__(self, *a):
        _state.recorder = self.prev
        return False


def record(method, url, status, *, req_headers=None, req_body=None,
           resp_headers=None, resp_body=None, secret_names=()) -> str:
    """CHOKEPOINT D'ENREGISTREMENT, appelé depuis `Oracle._http`. NO-OP (rend "") hors contexte lié.
    Ne lève JAMAIS : le contrat de `_http` est de survivre à un réseau hostile, et enregistrer une
    preuve ne doit pas pouvoir faire échouer un tir.

    Le plafond est consulté AVANT `build` : passé 16 échanges, on ne rédige ni ne hache plus rien.
    Une exception est AVALÉE (contrat) mais COMPTÉE (`errors`) : le moteur la remonte dans les
    raisons du run. Une capture perdue en silence laisserait croire qu'il n'y avait rien à capturer."""
    rec = current()
    if rec is None:
        return ""
    if rec.full:
        rec.overflow += 1
        return ""
    try:
        return rec.add(build(method, url, status, req_headers=req_headers, req_body=req_body,
                             resp_headers=resp_headers, resp_body=resp_body,
                             secret_names=secret_names))
    except Exception:          # noqa: BLE001 — jamais au prix du tir, mais jamais en silence
        rec.errors += 1
        return ""


# --- (4) persistance : un sidecar JSONL, JAMAIS le ledger -----------------------------------------
class Store:
    """Magasin JSONL append-only, en SIDECAR du ledger — délibérément PAS dedans.

    Pourquoi pas dans le ledger : il est signé, chaîné et destiné à être lu et vérifié par un tiers ;
    y verser des corps de réponse le ferait gonfler sans borne et mêlerait la PREUVE (volumineuse,
    parfois sensible) à l'ATTESTATION (compacte, publiable). Le lien entre les deux ne perd rien :
    `evidence_ref` est un HACHAGE DE CONTENU, donc le ledger signé s'engage sur les octets exacts du
    sidecar (cf. §4 de l'en-tête de module).

    Une ligne par LOT : {"bundle": <id>, "exchanges": [...]}. `flock` exclusif à l'écriture, comme
    `ledger.append` : deux runs concurrents partageant un fichier n'entrelacent pas leurs lignes."""

    def __init__(self, path: str):
        self.path = str(path)
        # RÉFÉRENCES DÉJÀ PRÉSENTES dans le fichier, relues à l'ouverture. Sans ça, `_seen` ne
        # couvrait que l'instance courante : relancer une campagne sur le même fichier RÉÉCRIVAIT les
        # mêmes lots (mesuré en vérification adverse — 2 lignes pour un lot identique), alors que la
        # documentation affirmait l'inverse. La dédup est maintenant vraie d'un run à l'autre.
        self._seen: set = set(load(self.path))

    def put(self, ref: str, exchanges: Sequence[Exchange]) -> bool:
        """Écrit un lot. Rend True s'il a été écrit, False s'il n'y avait rien à écrire ou si le lot
        est déjà dans le fichier (dédup par contenu : réécrire serait inutile, pas faux)."""
        if not ref or not exchanges or ref in self._seen:
            return False
        line = _canon({"bundle": ref, "exchanges": [e.to_dict() for e in exchanges]})
        d = os.path.dirname(os.path.abspath(self.path))
        if d:
            os.makedirs(d, exist_ok=True)
        # PERMISSIONS 0600 À LA CRÉATION. Le fichier contient des corps de réponse d'une cible tierce
        # et les noms (pas les valeurs) de ses en-têtes d'auth : le `umask` par défaut le créerait en
        # 0644, lisible par tout compte de la machine. `O_CREAT` + mode ne s'applique qu'à la
        # création ; un fichier déjà là garde ses permissions (on ne touche pas aux choix de
        # l'opérateur sur un fichier existant).
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            _lock(fh)
            try:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            finally:
                _unlock(fh)
        self._seen.add(ref)
        return True


def _lock(fh) -> None:
    try:
        import fcntl
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
    except Exception:          # noqa: BLE001 — plateforme sans flock : on écrit quand même
        pass


def _unlock(fh) -> None:
    try:
        import fcntl
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except Exception:          # noqa: BLE001
        pass


def load(path: str) -> Dict[str, List[dict]]:
    """Relit un magasin -> {bundle_id: [échanges]}. TOLÉRANT comme `retest.read_entries` : une ligne
    corrompue ou tronquée (SIGKILL en cours d'écriture) est SAUTÉE, pas une exception — le reste des
    preuves doit rester lisible. Ne VÉRIFIE pas les ids : c'est le rôle de `verify`."""
    out: Dict[str, List[dict]] = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:      # noqa: BLE001
                    continue
                if not isinstance(rec, dict):
                    continue
                ref = str(rec.get("bundle") or "")
                exs = rec.get("exchanges")
                if ref and isinstance(exs, list):
                    out[ref] = [e for e in exs if isinstance(e, dict)]
    except OSError:
        return out
    return out


def verify(path: str) -> List[str]:
    """Re-calcule chaque id depuis le CONTENU relu et rend la liste des lots dont le hachage ne
    correspond PAS à leur contenu. Liste vide = chaque lot est intègre EN LUI-MÊME.

    ⚠️ CE QUE CECI NE DIT PAS, et la première version du module le prétendait à tort : un hachage
    qui concorde ne prouve PAS que le fichier est celui auquel le ledger s'est engagé. Un lot
    SUPPRIMÉ, un lot AJOUTÉ, ou un lot falsifié *dont on a recalculé le hachage* passent tous ici
    sans bruit — vérification adverse : 5 altérations sur 5 rendaient « tout concorde ».
    Le croisement avec le ledger est une opération DISTINCTE : `cross_check`."""
    bad: List[str] = []
    for ref, exs in load(path).items():
        try:
            ids = [hashlib.sha256(_canon(e).encode("utf-8")).hexdigest()[:32] for e in exs]
        except Exception:          # noqa: BLE001
            bad.append(ref)
            continue
        if bundle_id(ids) != ref:
            bad.append(ref)
    return sorted(bad)


def ledger_refs(ledger_path: str) -> List[str]:
    """Les `evidence_ref` référencés par les entrées `finding` d'un ledger. Lecture tolérante (une
    ligne corrompue est sautée) ; ne VÉRIFIE PAS la chaîne de hachage du ledger — c'est le rôle de
    `forge ledger verify`, et les deux vérifications se composent sans se remplacer."""
    out: List[str] = []
    try:
        with open(ledger_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except Exception:      # noqa: BLE001
                    continue
                if not isinstance(e, dict) or e.get("kind") != "finding":
                    continue
                ref = str(((e.get("detail") or {}) if isinstance(e.get("detail"), dict) else {})
                          .get("evidence_ref") or "")
                if ref:
                    out.append(ref)
    except OSError:
        return out
    return out


def cross_check(path: str, ledger_path: str) -> Dict[str, List[str]]:
    """CROISE le magasin de preuves avec un ledger. C'est CECI qui répond à « ce fichier est-il bien
    celui auquel le ledger signé s'est engagé ? » — `verify` seul ne répondait qu'à « chaque lot est-il
    cohérent avec lui-même », ce qui laissait passer une suppression et un ajout.

    Rendu : trois listes, et chacune nomme un mode d'altération distinct :
      · `mismatched` — hachage ≠ contenu (lot retouché sans recalcul) ;
      · `missing`    — le ledger RÉFÉRENCE un lot absent du fichier (lot SUPPRIMÉ, ou preuve jamais
                       écrite : c'est le cas qu'une falsification par suppression produit) ;
      · `unreferenced` — le fichier porte un lot qu'AUCUN finding du ledger ne référence (lot AJOUTÉ,
                       ou résidu d'un autre run partageant le fichier — ambigu, donc signalé et non
                       jugé).
    Tout vide = le magasin et le ledger se recouvrent exactement."""
    store = load(path)
    refs = set(ledger_refs(ledger_path))
    return {
        "mismatched": verify(path),
        "missing": sorted(refs - set(store)),
        "unreferenced": sorted(set(store) - refs),
    }
