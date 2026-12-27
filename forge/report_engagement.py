# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rapport d'ENGAGEMENT agrégé — le LIVRABLE CLIENT (couche à la Ghostwriter).

`report.py` produit le rapport markdown d'UN run (transparence ROE). Ce module produit, lui, le
rapport AGRÉGÉ d'un ENGAGEMENT (tous ses findings/runs), brandé au commanditaire, dans plusieurs
formats de livraison : HTML (primaire), PDF (via weasyprint/wkhtmltopdf résolus par `shutil.which`,
dégradé proprement en HTML+note d'impression si absents), DOCX (OOXML minimal VALIDE via `zipfile`
stdlib — zéro dépendance lourde ; repli documenté « DOCX via pandoc » si indisponible), CSV et JSON.

CONTRAT D'ENTRÉE (dict, tolérant aux clefs manquantes) — assemblé PAR L'APPELANT (la console Rust
l'exporte ISOLÉ à un seul engagement, ou un pipeline CLI) :

    {
      "generated":  "<iso ts>",                     # optionnel (auto si absent)
      "branding":   {"customer_name","logo","vendor","confidentiality"},
      "engagement": {"id","name","mode","status","classification","scope_in":[],"scope_out":[]},
      "findings":   [ {"target","title","severity","category"/"vuln_class","cwe","mitre",
                       "cvss_vector","cvss_score","status","tool","evidence","poc","fix",
                       "campaign","ts","engagement_id"} , ... ],
      "runs":       [ {"run_id","campaign","mode","status","started","finished","started_by",
                       "fired","dry_run","vetoed","errors"} , ... ],
      "attack":     {"techniques":[{"mitre","kinds":[],"targets":[],"fires"}],
                     "detection_source_configured": bool,
                     # jointure purple à TROIS états : detected-exact / detected-parent-approx / missed.
                     # `techniques_detected` et `detection_rate` ne comptent QUE l'exact ; le MTTD n'est
                     # échantillonné que sur l'exact (cf. console/src/detection.rs).
                     "techniques_fired","techniques_detected","techniques_parent_approx",
                     "techniques_missed","detection_rate",
                     "detected":[{"mitre","alert_count","mttd_secs"}],
                     "parent_approx":[{"mitre","parent","fires","parent_alert_count"}],
                     "missed":[{"mitre","fires"}]},
      "custody":    {"ledger_path","entries","head","alg","chain_ok","why","pubkey","actor"}
    }

ISOLATION : le générateur rend EXACTEMENT les findings/runs qu'on lui donne — il ne va JAMAIS lire
d'autres données. `filter_findings_for_engagement` sert de garde côté appelant. SECRETS : chaque
champ texte est passé par `redact_secrets` AVANT rendu, dans TOUS les formats (HTML/CSV/JSON/DOCX).
"""
import csv
import functools
import io
import json
import os
import re
import shutil
import subprocess
import unicodedata
from collections import OrderedDict
from datetime import datetime, timezone

from .redact import redact_secrets as _canonical

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

REDACT = "[REDACTED]"

# --- rédaction des secrets -------------------------------------------------------------------
# DÉLÉGATION à la surface UNIQUE et auditée `forge.redact` (cf. son docstring : trois rédacteurs
# avaient divergé et laissaient fuir des secrets). `redact_secrets` reste un WRAPPER FIN au nom/à la
# signature publics inchangés (les appelants de ce module — normalize/redact_finding/build_* — ne
# bougent pas). `REDACT` (== `_canonical.REDACTED`) est conservé pour les tests et la lisibilité.


def redact_secrets(text):
    """Neutralise les secrets d'une chaîne — DÉLÈGUE à `forge.redact.redact_secrets` (surface unique).
    Renvoie l'entrée telle quelle si ce n'est pas une chaîne (int/None…). Pur, ne lève jamais."""
    return _canonical(text)


def redact_finding(f):
    """Copie d'un finding avec TOUS ses champs texte passés au rédacteur (evidence/poc/fix/title/…).
    Les champs non-texte (cvss_score, engagement_id) sont conservés tels quels."""
    out = {}
    for k, v in (f or {}).items():
        out[k] = redact_secrets(v) if isinstance(v, str) else v
    return out


# --- normalisation / agrégation --------------------------------------------------------------

def _vuln_class(f):
    """Classe de vuln d'un finding : `vuln_class` explicite, sinon `category` (fourre-tout console)."""
    return (f.get("vuln_class") or f.get("category") or "").strip()


def _norm_sev(f):
    s = (f.get("severity") or "INFO").strip().upper()
    return s if s in SEV_RANK else "INFO"


def filter_findings_for_engagement(findings, engagement_id):
    """GARDE D'ISOLATION (côté appelant) : ne retient QUE les findings estampillés `engagement_id`
    == la valeur demandée. Un finding sans `engagement_id` n'est JAMAIS attribué à un engagement
    ciblé (fail-closed). Pur."""
    out = []
    for f in findings or []:
        if str(f.get("engagement_id", "")) == str(engagement_id):
            out.append(f)
    return out


def summarize(findings):
    """Compteurs du résumé exécutif : par sévérité, par classe de vuln, par statut, + total.
    Aucune donnée sensible (juste des comptes). Déterministe (clefs triées)."""
    by_sev = OrderedDict((s, 0) for s in reversed(SEVERITIES))
    by_class = {}
    by_status = {}
    for f in findings or []:
        by_sev[_norm_sev(f)] = by_sev.get(_norm_sev(f), 0) + 1
        vc = _vuln_class(f) or "(non classé)"
        by_class[vc] = by_class.get(vc, 0) + 1
        st = (f.get("status") or "tested").strip() or "tested"
        by_status[st] = by_status.get(st, 0) + 1
    return {
        "total": sum(by_sev.values()),
        "by_severity": dict(by_sev),
        "by_vuln_class": dict(sorted(by_class.items())),
        "by_status": dict(sorted(by_status.items())),
    }


def group_findings(findings):
    """Groupe les findings PAR SÉVÉRITÉ (décroissante) PUIS PAR CLASSE DE VULN (alpha). Renvoie une
    liste de tuples `(severity, [(vuln_class, [findings]) , ...])`. Déterministe."""
    buckets = {}
    for f in findings or []:
        buckets.setdefault(_norm_sev(f), {}).setdefault(_vuln_class(f) or "(non classé)", []).append(f)
    out = []
    for sev in sorted(buckets, key=lambda s: -SEV_RANK.get(s, 0)):
        classes = [(vc, buckets[sev][vc]) for vc in sorted(buckets[sev])]
        out.append((sev, classes))
    return out


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize(data):
    """Renvoie une copie NORMALISÉE et RÉDIGÉE du dict d'entrée : findings redigés, summary (re)calculé,
    horodatage `generated` posé si absent. C'est cette structure qui alimente tous les formats."""
    data = dict(data or {})
    # MAGASIN DE PREUVES : `evidence_path` (un chemin) est relu en `evidence` ({réf: [échanges]}).
    # Optionnel et SANS effet si absent — un rapport d'un run sans `--evidence` est inchangé.
    # `evidence.load` est tolérant ligne à ligne et rend {} sur un fichier absent.
    # ⚠️ APRÈS la copie `dict(data)` : muter le dict de l'APPELANT serait un effet de bord (premier
    # jet de ce lot, corrigé). Et la clef doit être recopiée dans `out` ci-dessous — voir le
    # commentaire du bloc « partialité » : `normalize()` reconstruit `out` depuis une LISTE FERMÉE
    # de clefs, et c'est exactement par là que `partial` avait déjà été JETÉ en silence.
    if data.get("evidence_path") and not data.get("evidence"):
        from . import evidence as _ev
        data["evidence"] = _ev.load(str(data["evidence_path"]))
    findings = [redact_finding(f) for f in (data.get("findings") or [])]
    runs = [{k: (redact_secrets(v) if isinstance(v, str) else v) for k, v in (r or {}).items()}
            for r in (data.get("runs") or [])]
    out = {
        "generated": data.get("generated") or _now_iso(),
        "branding": dict(data.get("branding") or {}),
        "engagement": dict(data.get("engagement") or {}),
        "findings": findings,
        "runs": runs,
        "attack": dict(data.get("attack") or {}),
        "custody": dict(data.get("custody") or {}),
        # LISTE FERMÉE : sans cette ligne, le magasin relu juste au-dessus serait jeté ici et
        # `build_html` n'afficherait JAMAIS d'échange. Le défaut a été commis puis mesuré.
        "evidence": dict(data.get("evidence") or {}),
    }
    out["summary"] = summarize(findings)
    return out


# --- partialité de l'engagement ---------------------------------------------------------------
# RUPTURE CORRIGÉE — le DOCX était le SEUL format du livrable à ne pas pouvoir dire qu'un engagement
# est PARTIEL (md/HTML/JSON de la console le disent depuis le lot précédent). Or le DOCX est
# précisément ce que le commanditaire ouvre : un rapport tronqué qui se présente comme complet fait
# lire « aucun risque critique » comme un VERDICT, alors qu'une partie du plan n'a jamais tourné.
#
# La console POSE bien une clef `partial` dans la Value du rapport (cf. reports/mod.rs) — mais
# `normalize()` ci-dessus reconstruit `out` à partir d'une LISTE FERMÉE de clefs : `partial` y était
# JETÉ. Lui transmettre la clef ne suffisait donc pas. On DÉRIVE la partialité de `runs[*].status`,
# qui, lui, survit à `normalize()` et fait déjà partie du contrat d'entrée documenté en tête de
# module — aucun champ nouveau n'est exigé de l'appelant (console Rust comme pipeline CLI).

#: Statuts de run qui signent un plan NON MENÉ À TERME. MIROIR EXACT de
#: `console/src/report_render/view.rs::partial_cause` — les deux tables doivent dire la même chose,
#: sinon le DOCX et le HTML de la même donnée se contrediraient.
INTERRUPTED_RUN_STATUS = {
    "timeout": "budget dépassé (timeout)",
    "cancelled": "annulé par un opérateur",
    "canceled": "annulé par un opérateur",
    "failed": "échec du moteur",
    "running": "run ENCORE EN COURS — rapport pris à chaud",
}


def interrupted_runs(runs):
    """Runs de l'engagement qui ne sont PAS allés au bout : `[(run_id, statut, cause)]`.
    Purement DÉRIVÉ de `runs` (déjà dans le contrat d'entrée). Pur, ne lève jamais."""
    out = []
    for r in runs or []:
        why = INTERRUPTED_RUN_STATUS.get(str((r or {}).get("status") or "").strip().lower())
        if why:
            out.append((str((r or {}).get("run_id") or "?"), str((r or {}).get("status") or ""), why))
    return out


def partiality_sentence(runs):
    """Phrase de partialité d'un engagement, ou '' si tous les runs sont allés au bout.
    NOMME chaque run coupé (un compte seul ne permet pas de retrouver ce qui manque)."""
    runs = runs or []
    cut = interrupted_runs(runs)
    if not cut:
        return ""
    detail = ", ".join(f"{rid} ({why})" for rid, _st, why in cut)
    return (f"ENGAGEMENT PARTIEL : {len(cut)} run(s) sur {len(runs)} ne sont pas allés au bout : "
            f"{detail}. Ce rapport n'agrège que ce qui a effectivement tourné : une absence de constat "
            f"n'y vaut PAS une absence de vulnérabilité, et aucun verdict n'a été émis pour ce qui n'a jamais été tenté.")


# --- helpers d'affichage ---------------------------------------------------------------------

def _brand_name(branding):
    return (branding.get("customer_name") or "").strip() or "Commanditaire"


def _cvss_display(f):
    try:
        score = float(f.get("cvss_score") or 0)
    except (TypeError, ValueError):
        score = 0.0
    vec = (f.get("cvss_vector") or "").strip()
    if score <= 0 and not vec:
        return ""
    if not vec:
        return f"{score:.1f}"
    return f"{score:.1f} ({vec})"


# =============================================================================================
#  CSV
# =============================================================================================
_CSV_COLS = ["severity", "vuln_class", "cwe", "cvss_score", "cvss_vector", "mitre", "status",
             "target", "title", "tool", "campaign", "evidence", "poc", "fix", "ts"]


#: Préfixes qu'un tableur interprète comme le début d'une FORMULE (CWE-1236). TAB et CR en font partie :
#: Excel/LibreOffice les sautent avant d'interpréter le caractère suivant. Jeu VOLONTAIREMENT identique à
#: `console/src/common.rs::csv_field` — les vecteurs partagés vivent dans
#: `console/testdata/csv_injection_vectors.json`, lu par les DEUX suites (Rust et Python).
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
#: Déclencheurs proprement dits (le caractère qui fait interpréter le reste comme une formule).
_CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@")


def _swallowed(ch):
    """Vrai si un tableur AVALE ce caractère avant d'interpréter la cellule. CLASSE, pas liste de cas :
    tout caractère de CONTRÔLE (catégorie Unicode Cc = C0 0x00-0x1F, DEL, C1 — l'exact équivalent de
    `char::is_control()` côté Rust), tout ESPACE Unicode (`str.isspace()` <-> `char::is_whitespace()`),
    et le BOM U+FEFF."""
    return ch == "﻿" or ch.isspace() or unicodedata.category(ch) == "Cc"


def _starts_spreadsheet_formula(s):
    """Vrai si la cellule serait interprétée comme une FORMULE. MÊME règle en deux temps que
    `console/src/common.rs::starts_spreadsheet_formula` : (1) premier caractère déclencheur (ou TAB/CR,
    conservés du jeu historique) ; (2) sinon on avale le préfixe de caractères ignorés par le tableur et
    on reteste le premier caractère RESTANT.
    POURQUOI (mesuré) : la règle « premier caractère ∈ jeu dangereux » laissait passer un OCTET NUL en
    tête. Chemin prouvé de bout en bout sur le binaire réel (`POST /api/ingest` d'un titre
    `"\\u0000=cmd|' /C calc'!A0"` -> export CSV du livrable -> LibreOffice Calc 26.2.4.2) : la cellule
    ressortait en `table:formula="of:=cmd|' /c calc'!a0"`, formule VIVANTE."""
    if not s:
        return False
    if s[0] in _CSV_FORMULA_PREFIXES:
        return True
    if not _swallowed(s[0]):
        return False
    for ch in s[1:]:
        if _swallowed(ch):
            continue
        return ch in _CSV_FORMULA_TRIGGERS
    return False


def _csv_field(v):
    """Neutralise l'injection de formule tableur (CWE-1236) sur UNE cellule : un champ qui déclencherait
    une formule est préfixé d'une apostrophe -> le tableur affiche du TEXTE. Le guillemetage
    RFC-4180 reste délégué à `csv.writer` (il double les guillemets et quote ce qui doit l'être).
    Les cellules exportées portent du texte issu des scanners, donc influençable par la cible : la
    neutralisation n'est jamais optionnelle. PURE."""
    s = "" if v is None else str(v)
    return "'" + s if _starts_spreadsheet_formula(s) else s


def build_csv(data_or_findings):
    """Export CSV des findings (déjà rédigés). Accepte soit le dict complet, soit la liste findings.
    En-tête stable (_CSV_COLS) — round-trip par `csv.reader`. Échappement standard (guillemets) et
    NEUTRALISATION de l'injection de formule tableur par cellule (`_csv_field`, CWE-1236)."""
    if isinstance(data_or_findings, dict):
        findings = data_or_findings.get("findings") or []
        # si on reçoit un dict brut non normalisé, on rédige à la volée (idempotent).
        findings = [redact_finding(f) for f in findings]
    else:
        findings = [redact_finding(f) for f in (data_or_findings or [])]
    buf = io.StringIO()
    # Guillemetage laissé à `csv.writer` (QUOTE_MINIMAL) : mesuré, il quote déjà les cellules contenant
    # un CR/LF, donc une cellule neutralisée reste UNE cellule au round-trip. Les lignes légitimes sortent
    # donc INCHANGÉES octet pour octet — seul le préfixe des cellules dangereuses est ajouté.
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(_CSV_COLS)
    for f in findings:
        row = []
        for c in _CSV_COLS:
            v = f.get("vuln_class") or f.get("category") if c == "vuln_class" else f.get(c, "")
            row.append(_csv_field(v))
        w.writerow(row)
    return buf.getvalue()


# =============================================================================================
#  JSON
# =============================================================================================

def build_json(data):
    """Export JSON du rapport agrégé (findings/runs rédigés + summary + attack + custody). Stable
    (clefs triées, indenté)."""
    norm = data if data.get("summary") else normalize(data)
    return json.dumps(norm, ensure_ascii=False, indent=2, sort_keys=True)


# =============================================================================================
#  HTML (primaire) — document AUTONOME brandé
# =============================================================================================
#: Dossier des feuilles du rapport (style, polices embarquées). MÊMES fichiers que
#: `console/assets/report/` : les deux moteurs rendent le même document.
_ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "report_assets")


@functools.lru_cache(maxsize=1)
def _html_css():
    """`<style>` du rapport, polices comprises : le document reste AUTONOME (aucune ressource externe)."""
    parts = []
    for name in ("polices.css", "rapport.css"):
        with open(os.path.join(_ASSETS, name), encoding="utf-8") as fh:
            parts.append(fh.read())
    return "<style>\n" + "".join(parts) + "</style>"


def _e(s):
    """Échappe le HTML d'une valeur quelconque (coercée en str)."""
    s = "" if s is None else str(s)
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


def http_block(ex):
    """Rend UN échange sous la forme brute d'un échange HTTP — la forme qu'un triager lit et qu'on
    colle dans un rapport. `ex` est le dict relu de `evidence.load`.

    Pas de reconstruction créative : on n'affiche que ce qui a été capturé, et une troncature est
    DITE à l'endroit où elle a eu lieu. Les secrets sont déjà rédigés (à la capture) ; ce rendu
    n'ajoute AUCUNE rédaction et n'en retire aucune."""
    cut = set(ex.get("truncated") or ())

    def _dit(prefixe):
        """Les marqueurs de `evidence.build` sont QUALIFIÉS (`req_headers:count`, `resp_body_raw`) :
        chaque plafond a le sien, pour qu'on sache LEQUEL a joué. Un test d'appartenance exacte ne
        les voit donc plus — défaut introduit en corrigeant les bornes, et attrapé par mutation :
        le rapport avait cessé de déclarer la moindre troncature d'en-têtes. On compare par PRÉFIXE,
        et on rend les qualificatifs pour les afficher."""
        marks = sorted({m.split(":", 1)[1] if ":" in m else "brut" if m.endswith("_raw")
                        else "plafond"
                        for m in cut
                        if m == prefixe or m.startswith(prefixe + ":") or m == prefixe + "_raw"})
        return "+".join(marks)

    url_mark = _dit("url")
    out = [f"> {ex.get('method', '?')} {ex.get('url', '?')}"
           + (f"   [URL TRONQUÉE: {url_mark}]" if url_mark else "")]
    for k, v in (ex.get("req_headers") or ()):
        out.append(f"> {k}: {v}")
    if _dit("req_headers"):
        out.append(f"> [EN-TÊTES DE REQUÊTE TRONQUÉS: {_dit('req_headers')}]")
    if ex.get("req_body"):
        out.append(">")
        out.append("> " + ex["req_body"].replace("\n", "\n> "))
        if _dit("req_body"):
            out.append(f"> [CORPS DE REQUÊTE TRONQUÉ: {_dit('req_body')}]")
    st = ex.get("status")
    out.append("")
    out.append(f"< HTTP {st if st is not None else '(aucune réponse)'}")
    for k, v in (ex.get("resp_headers") or ()):
        out.append(f"< {k}: {v}")
    if _dit("resp_headers"):
        out.append(f"< [EN-TÊTES DE RÉPONSE TRONQUÉS: {_dit('resp_headers')}]")
    if ex.get("resp_body"):
        out.append("<")
        out.append("< " + ex["resp_body"].replace("\n", "\n< "))
        if _dit("resp_body"):
            out.append(f"< [CORPS DE RÉPONSE TRONQUÉ: {_dit('resp_body')}]")
    return "\n".join(out)


# =============================================================================================
#  CONTENU DU RAPPORT — une seule description, rendue en HTML ET en DOCX
# =============================================================================================
# Le HTML et le DOCX écrivaient chacun leur propre texte : ils avaient dérivé (l'échange de preuve
# manquait au DOCX, la bannière de partialité aussi pendant un temps). `_document` décrit donc le
# rapport UNE fois, en blocs neutres ; `build_html` et `_docx_document_xml` ne font que les poser.
#
# Blocs : ("h2", ancre, texte) · ("h3", texte) · ("h4", texte) · ("p", texte) · ("avis", texte)
#         ("reserve", texte) · ("pre", texte) · ("puces", [texte]) · ("sommaire",)
#         ("table", [en-têtes], [[cellule]]) · ("fiche", [(clé, cellule)]) · ("constat", numéro, titre)
# Une cellule est un texte, ou `(texte, classe)` avec classe ∈ {n, code} ∪ classes de gravité.

#: Gravités : classe CSS, libellé, et ce que le commanditaire doit en comprendre.
GRAVITES = OrderedDict((
    ("CRITICAL", ("critique", "Critique",
                  "Prise de contrôle ou accès massif aux données. À corriger immédiatement.")),
    ("HIGH", ("elevee", "Élevée",
              "Atteinte directe aux données ou aux comptes. À corriger en priorité.")),
    ("MEDIUM", ("moyenne", "Moyenne",
                "Exploitation sous conditions, ou effet limité. À corriger dans le cycle courant.")),
    ("LOW", ("faible", "Faible",
             "Effet réduit. À corriger à l'occasion d'une évolution.")),
    ("INFO", ("info", "Information",
              "Observation sans effet démontré. Aucune correction exigée.")),
))

#: Statuts qui valent PREUVE (miroir de `report_view.PROVEN_STATUSES`, plus la saisie manuelle).
_PROUVES = frozenset({"vulnerable", "submitted", "accepted", "confirmé", "confirmed"})

_ETATS = {
    "vulnerable": "Confirmé par une preuve", "submitted": "Confirmé par une preuve",
    "accepted": "Confirmé par une preuve", "confirmé": "Confirmé", "confirmed": "Confirmé",
    "tested": "Testé, exploitation non démontrée",
    "reported_by_tool": "Signalé par un outil, non vérifié à la main",
    "informative": "Informatif", "invalid": "Écarté",
}

_MODES = {"grey": "Boîte grise", "gray": "Boîte grise", "black": "Boîte noire", "white": "Boîte blanche",
          "propose": "Actions soumises à l'accord d'un opérateur",
          "auto": "Exécution automatique dans les règles d'engagement"}

_MOIS = ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre",
         "octobre", "novembre", "décembre")


def _pl(n, un, plusieurs=None):
    """« 1 constat », « 3 constats » (accord au nombre)."""
    return f"{n} {un if n < 2 else (plusieurs or un + 's')}"


def _date(ts):
    """« 3 juillet 2026 » depuis un horodatage ISO ; le texte d'origine s'il n'en est pas un."""
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})(?!\d)", str(ts or ""))
    if not m or not 1 <= int(m.group(2)) <= 12:
        return str(ts or "")
    jour = int(m.group(3))
    return f"{'1er' if jour == 1 else jour} {_MOIS[int(m.group(2)) - 1]} {m.group(1)}"


def _moment(ts):
    """« 2026-07-03 14:05 » depuis un horodatage ISO ; le texte d'origine s'il n'en est pas un."""
    m = re.match(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})", str(ts or ""))
    return f"{m.group(1)} {m.group(2)}" if m else str(ts or "")


def _statut(f):
    return str(f.get("status") or "tested").strip().lower() or "tested"


def _partage(findings):
    """`(constats, sans_faille, non_verifies)`. Un `skipped` n'est PAS un constat : il dit qu'une
    vérification n'a pas eu lieu. Le ranger parmi les constats gonflait le compte et cachait la limite."""
    constats, tenus, manques = [], [], []
    for f in findings or []:
        st = _statut(f)
        (manques if st == "skipped" else tenus if st == "not_vulnerable" else constats).append(f)
    return constats, tenus, manques


def _avis(by_sev, partiel, non_verifies, essais):
    """Avis d'audit, DÉDUIT des seules données. Un audit incomplet ne rend jamais un avis favorable."""
    suite = " L'audit est de plus incomplet." if partiel else ""
    crit, high, med = (by_sev.get(s) or 0 for s in ("CRITICAL", "HIGH", "MEDIUM"))
    if crit:
        return ("Avis : défavorable. " + _pl(crit, "constat critique appelle", "constats critiques appellent")
                + " une correction immédiate." + suite)
    if high:
        return ("Avis : défavorable en l'état. "
                + _pl(high, "constat de gravité élevée est", "constats de gravité élevée sont")
                + " à corriger en priorité." + suite)
    if med:
        return ("Avis : favorable sous réserve de corriger "
                + _pl(med, "constat de gravité moyenne", "constats de gravité moyenne") + "." + suite)
    if partiel:
        return ("Avis : réservé. Une partie des essais n'est pas allée au bout, l'absence de constat grave "
                "ne vaut donc pas un bon résultat.")
    if not essais:
        return "Avis : non rendu. Aucun essai n'a été enregistré."
    if non_verifies:
        return ("Avis : réservé. Aucun constat grave, mais "
                + _pl(non_verifies, "vérification n'a pas abouti", "vérifications n'ont pas abouti") + ".")
    return "Avis : favorable sur le périmètre testé. Aucun constat de gravité moyenne ou supérieure."


def _prose_counts(summ):
    total = summ.get("total", 0)
    if total == 0:
        return "Aucun constat n'a été retenu."
    labels = {"CRITICAL": ("critique", "critiques"), "HIGH": ("de gravité élevée",) * 2,
              "MEDIUM": ("de gravité moyenne",) * 2, "LOW": ("de gravité faible",) * 2,
              "INFO": ("d'information",) * 2}
    parts = []
    for s in reversed(SEVERITIES):
        n = summ["by_severity"].get(s, 0)
        if n:
            parts.append(f"{n} {labels[s][n > 1]}")
    return f"L'audit retient {_pl(total, 'constat')} : {', '.join(parts)}."


def _gravite(sev):
    cls, lib, _ = GRAVITES[sev]
    return (lib, cls)


def _document(norm):
    """Décrit le rapport : `{"garde": {...}, "blocs": [...]}`. Pur. N'écrit que ce que les données
    portent ; un champ absent n'est pas affiché, il n'est jamais inventé."""
    b, eng = norm["branding"], norm["engagement"]
    runs = [r or {} for r in (norm.get("runs") or [])]
    constats, tenus, manques = _partage(norm["findings"])
    summ = summarize(constats)
    by_sev = summ["by_severity"]
    partiel = partiality_sentence(runs)
    numerotes = []
    for _sev, classes in group_findings(constats):
        for _vc, items in classes:
            for f in items:
                numerotes.append((f"C-{len(numerotes) + 1:02d}", f))
    vendor = (b.get("vendor") or "GuatX Forge").strip()
    conf = (b.get("confidentiality")
            or "Document confidentiel, diffusion restreinte au commanditaire").strip()
    scope_in, scope_out = eng.get("scope_in") or [], eng.get("scope_out") or []

    garde = {
        "logo": (b.get("logo") or "").strip(),
        "titre": "Audit de sécurité",
        "objet": str(eng.get("name") or "") or ", ".join(scope_in) or "Périmètre non nommé",
        "reserve": partiel,
        "fiche": [(k, v) for k, v in (
            ("Commanditaire", _brand_name(b)),
            ("Réalisé par", vendor),
            ("Référence", f"Engagement n° {eng.get('id')}" if eng.get("id") not in (None, "") else ""),
            ("Établi le", _date(norm.get("generated"))),
            ("Classification", eng.get("classification")),
            ("Diffusion", conf)) if v],
    }

    d = [("h2", "synthese", "Résumé exécutif"),
         ("avis", _avis(by_sev, bool(partiel), len(manques), bool(runs or norm["findings"])))]
    intro = (f"L'audit a porté sur {', '.join(scope_in)}. " if scope_in else "") + _prose_counts(summ)
    prouves = sum(1 for f in constats if _statut(f) in _PROUVES)
    if constats:
        intro += (" Aucun n'est confirmé par une preuve d'exploitation." if not prouves
                  else " Tous sont confirmés par une preuve." if prouves == len(constats)
                  else f" {_pl(prouves, 'est confirmé', 'sont confirmés')} par une preuve.")
    d.append(("p", intro))
    graves = [(n, f) for n, f in numerotes if _norm_sev(f) in ("CRITICAL", "HIGH")]
    if graves:
        d.append(("p", "À traiter en premier :"))
        d.append(("puces", [f"{n}, {f.get('title') or 'Sans titre'} ({f.get('target') or 'cible non précisée'})"
                            for n, f in graves[:3]]))
    if manques:
        d.append(("p", _pl(len(manques), "vérification n'a pas abouti", "vérifications n'ont pas abouti")
                  + ". Voir la partie « Limites de cet audit »."))
    d.append(("table", ["Gravité", ("Constats", "n"), "Ce que cela veut dire"],
              [[_gravite(s), (str(by_sev.get(s, 0)), "n"), GRAVITES[s][2]] for s in GRAVITES]))
    d.append(("sommaire",))

    # ---- périmètre ----
    d.append(("h2", "perimetre", "Périmètre et conditions"))
    mode = str(eng.get("mode") or "")
    d.append(("fiche", [(k, v) for k, v in (
        ("Cibles", ", ".join(scope_in) or "Non précisées"),
        ("Exclusions", ", ".join(scope_out)),
        ("Conditions", _MODES.get(mode.lower(), mode))) if v]))
    if runs:
        d.append(("p", "Chaque essai est gouverné par des règles d'engagement : une action peut être "
                       "exécutée, seulement simulée, ou refusée."))
        rows = []
        for r in runs:
            st = str(r.get("status") or "")
            etat = INTERRUPTED_RUN_STATUS.get(st.strip().lower()) or ("terminé" if st == "done" else st)
            rows.append([(str(r.get("run_id") or "?"), "code"), _moment(r.get("started")), etat]
                        + [(str(r.get(k) or 0), "n") for k in ("fired", "dry_run", "vetoed", "errors")])
        d.append(("table", ["Essai", "Début", "État", ("Exécutées", "n"), ("Simulées", "n"),
                            ("Refusées", "n"), ("Erreurs", "n")], rows))

    # ---- constats ----
    d.append(("h2", "constats", "Constats"))
    if not numerotes:
        d.append(("p", "Aucun constat n'a été retenu."))
    recap = [(n, f) for n, f in numerotes if _norm_sev(f) != "INFO"]
    if len(recap) > 1:
        d.append(("table", ["Réf.", "Constat", "Cible", "Gravité"],
                  [[(n, "cle"), str(f.get("title") or "Sans titre"), str(f.get("target") or ""),
                    _gravite(_norm_sev(f))] for n, f in recap]))
        infos = len(numerotes) - len(recap)
        if infos:
            d.append(("p", _pl(infos, "constat d'information figure", "constats d'information figurent")
                      + " à la suite, sans être repris dans ce tableau."))
    for n, f in numerotes:
        _bloc_constat(d, n, f, norm.get("evidence") or {})

    # ---- ce qui a tenu / limites ----
    if tenus:
        d.append(("h2", "resiste", "Ce qui a résisté"))
        d.append(("p", "Ces attaques ont été menées sans succès."))
        d.append(("table", ["Attaque", "Cible", "Outil"],
                  [[str(f.get("title") or "Sans titre"), str(f.get("target") or ""),
                    (str(f.get("tool") or ""), "code")] for f in tenus]))
    d.append(("h2", "limites", "Limites de cet audit"))
    d.append(("p", "L'audit décrit l'état des cibles pendant les essais. Une classe de faille absente de "
                   "ce rapport n'est pas pour autant écartée : seules les vérifications citées ont été faites."))
    if manques:
        d.append(("p", "Les vérifications suivantes n'ont pas pu être menées à bien. Elles ne permettent "
                       "aucune conclusion, dans un sens ni dans l'autre."))
        d.append(("table", ["Vérification", "Cible", "Raison"],
                  [[str(f.get("title") or f.get("tool") or "Sans titre"), str(f.get("target") or ""),
                    str(f.get("evidence") or "Non précisée")] for f in manques]))

    d.append(("h2", "attack", "Couverture ATT&CK"))
    _blocs_attack(d, norm.get("attack") or {})
    d.append(("h2", "custody", "Annexe : intégrité du journal des essais"))
    _blocs_custody(d, norm.get("custody") or {})
    return {"garde": garde, "blocs": d}


def _bloc_constat(d, numero, f, evidence):
    sev = _norm_sev(f)
    cvss = _cvss_display(f)
    vc, cwe = _vuln_class(f), str(f.get("cwe") or "")
    d.append(("constat", numero, str(f.get("title") or "Sans titre")))
    d.append(("fiche", [(k, v) for k, v in (
        ("Gravité", (_gravite(sev)[0], _gravite(sev)[1], f", CVSS {cvss}" if cvss else "")),
        ("Type", ", ".join(x for x in (vc, cwe if cwe.lower() != vc.lower() else "") if x)),
        ("Cible", (str(f.get("target") or ""), "code") if f.get("target") else ""),
        ("État", "" if sev == "INFO" and _statut(f) == "tested"
         else _ETATS.get(_statut(f), str(f.get("status") or ""))),
        ("Technique", f"ATT&CK {f.get('mitre')}" if f.get("mitre") else ""),
        ("Outil", (str(f.get("tool")), "code") if f.get("tool") else "")) if v]))
    if f.get("evidence"):
        d += [("h4", "Preuve"), ("pre", str(f["evidence"]))]
    if f.get("poc"):
        d += [("h4", "Reproduction"), ("pre", str(f["poc"]))]
    # ÉCHANGES DE PREUVE — seulement si le rapport a reçu le magasin (cf. `normalize`). Jamais
    # repliés : un bloc `<details>` fermé DISPARAÎT à l'impression, donc du PDF remis au client.
    exs = evidence.get(f.get("evidence_ref") or "") or []
    if exs:
        d.append(("h4", f"Échanges de preuve ({len(exs)}), référence {str(f.get('evidence_ref'))[:12]}"))
        d += [("pre", http_block(ex)) for ex in exs]
    if not (f.get("evidence") or f.get("poc") or exs) and sev != "INFO":
        d.append(("p", "Aucune preuve n'est enregistrée pour ce constat : il reste à confirmer."))
    if f.get("fix"):
        d += [("h4", "Correction"), ("p", str(f["fix"]))]


def _blocs_attack(d, attack):
    techs = attack.get("techniques") or []
    if techs:
        d.append(("p", "Techniques du référentiel MITRE ATT&CK exercées pendant l'audit."))
        d.append(("table", ["Technique", "Module", "Cible", ("Essais", "n")],
                  [[(str(t.get("mitre") or ""), "cle"), (", ".join(t.get("kinds") or []) or "—", "code"),
                    ", ".join(t.get("targets") or []) or "—", (str(t.get("fires") or 0), "n")]
                   for t in techs]))
    else:
        d.append(("p", "Aucune technique ATT&CK n'a été exercée sur cet engagement."))
    if not attack.get("detection_source_configured"):
        d.append(("p", "Aucune source de détection n'était configurée, Forge a fonctionné en autonome. Ce "
                       "rapport ne dit donc pas si ces attaques auraient été détectées."))
        return
    # TROIS ÉTATS rendus séparément — le rapport client ne doit pas dire autre chose que l'API.
    d.append(("h3", "Détection par la supervision"))
    d.append(("table", ["Résultat", ("Techniques", "n")], [
        ["Exercées", (str(attack.get("techniques_fired", 0)), "n")],
        ["Détectées exactement", (str(attack.get("techniques_detected", 0)), "n")],
        ["Seule la technique parente alerte (non compté comme détecté)",
         (str(attack.get("techniques_parent_approx", 0)), "n")],
        ["Non détectées", (str(attack.get("techniques_missed", 0)), "n")]]))
    if attack.get("missed"):
        d.append(("h3", "Techniques non détectées"))
        d.append(("puces", [f"{m.get('mitre')}, exercée {m.get('fires', 0)} fois" for m in attack["missed"]]))
    # ANGLE MORT NOMMÉ : sous-technique tirée, seule la parente est couverte. JAMAIS compté comme
    # détecté — une règle parente générique ne prouve pas la couverture de ce vecteur.
    if attack.get("parent_approx"):
        d.append(("h3", "Angles morts : seule la technique parente alerte"))
        d.append(("puces", [
            f"{a.get('mitre')}, exercée {a.get('fires', 0)} fois. Aucune règle ne vise cette sous-technique, "
            f"seule {a.get('parent')} alerte ({_pl(int(a.get('parent_alert_count') or 0), 'alerte')})."
            for a in attack["parent_approx"]]))
    if attack.get("detected"):
        d.append(("h3", "Techniques détectées"))
        d.append(("puces", [
            f"{x.get('mitre')}, {_pl(int(x.get('alert_count') or 0), 'alerte')}, délai de détection "
            + (f"{x['mttd_secs']} s" if x.get("mttd_secs") is not None else "non mesuré")
            for x in attack["detected"]]))


def _blocs_custody(d, c):
    if not c:
        d.append(("p", "Le journal des essais n'a pas été joint à ce rapport."))
        return
    d.append(("p", "Chaque action de l'audit est inscrite dans un journal dont chaque ligne scelle la "
                   "précédente (SHA-256). Cette chaîne de custody permet à un tiers de vérifier que rien "
                   "n'a été retiré ni modifié, sans détenir aucun secret."))
    integrite = ("Valide, chaîne recalculée" if c.get("chain_ok")
                 else f"ROMPUE : {c.get('why') or 'intégrité non vérifiée'}")
    d.append(("fiche", [(k, v) for k, v in (
        ("Intégrité", integrite),
        ("Journal", (str(c.get("ledger_path") or ""), "code") if c.get("ledger_path") else ""),
        ("Entrées", str(c.get("entries") if c.get("entries") is not None else "")),
        ("Algorithme", str(c.get("alg") or "")),
        ("Dernière empreinte", (str(c.get("head")), "code") if c.get("head") else ""),
        ("Clé publique", (str(c.get("pubkey")), "code") if c.get("pubkey") else "")) if v]))
    if c.get("pubkey") and c.get("ledger_path"):
        d += [("p", "Commande de vérification :"),
              ("pre", f"forge ledger verify --ledger {c['ledger_path']} --pubkey {c['pubkey']}")]


# --- rendu HTML des blocs ---------------------------------------------------------------------

def _cell(c):
    """Contenu HTML d'une cellule, échappé : `texte`, `(texte, classe)` ou `(texte, classe, suite)`."""
    if not isinstance(c, tuple):
        return _e(c)
    if c[1] == "code":
        return f"<code>{_e(c[0])}</code>"
    if c[1] in ("n", "cle"):
        return _e(c[0])
    return f'<span class="{c[1]}">{_e(c[0])}</span>' + (_e(c[2]) if len(c) > 2 else "")


def _cell_attr(c):
    return f' class="{c[1]}"' if isinstance(c, tuple) and c[1] in ("n", "cle") else ""


def _html_fiche(rows):
    return ('<table class="fiche"><tbody>'
            + "".join(f'<tr><th scope="row">{_e(k)}</th><td>{_cell(v)}</td></tr>' for k, v in rows)
            + "</tbody></table>")


def build_html(data):
    """Rapport d'audit HTML, document autonome (style et polices embarqués, imprimable) : page de garde,
    résumé exécutif avec avis, sommaire, périmètre, constats numérotés (preuve, reproduction,
    correction), limites, couverture ATT&CK, annexe d'intégrité. Tout texte dynamique est échappé,
    les secrets sont rédigés en amont par `normalize`."""
    norm = data if data.get("summary") else normalize(data)
    doc = _document(norm)
    g = doc["garde"]
    h = ['<!doctype html><html lang="fr"><head><meta charset="utf-8">',
         '<meta name="viewport" content="width=device-width,initial-scale=1">',
         f'<title>Audit de sécurité, {_e(_brand_name(norm["branding"]))}</title>', _html_css(),
         '</head><body><section class="garde">']
    if g["logo"]:
        h.append(f'<img class="qz" src="{_e(g["logo"])}" alt="Logo du commanditaire">')
    h.append(f'<h1 class="cover-title">{_e(g["titre"])}</h1><p class="objet">{_e(g["objet"])}</p>')
    # La partialité BORNE le résumé exécutif, donc elle le PRÉCÈDE : dès la page de garde.
    if g["reserve"]:
        h.append(f'<p class="reserve">{_e(g["reserve"])}</p>')
    h.append(_html_fiche(g["fiche"]) + "</section>")
    ouvert, section = False, False
    for bloc in doc["blocs"]:
        k = bloc[0]
        if k in ("constat", "h2") and ouvert:
            h.append("</article>")
            ouvert = False
        if k == "h2":
            if section:
                h.append("</section>")
            cls = ' class="page"' if bloc[1] == "perimetre" else ""
            h.append(f'<section id="{bloc[1]}"{cls}><h2>{_e(bloc[2])}</h2>')
            section = True
        elif k == "constat":
            h.append(f'<article class="constat"><h3>{bloc[1]}&ensp;{_e(bloc[2])}</h3>')
            ouvert = True
        elif k in ("h3", "h4", "p", "pre"):
            h.append(f"<{k}>{_e(bloc[1])}</{k}>")
        elif k == "avis":
            h.append(f'<p class="avis">{_e(bloc[1])}</p>')
        elif k == "puces":
            h.append("<ul>" + "".join(f"<li>{_e(x)}</li>" for x in bloc[1]) + "</ul>")
        elif k == "fiche":
            h.append(_html_fiche(bloc[1]))
        elif k == "table":
            h.append("<table><thead><tr>" + "".join(
                f"<th{_cell_attr(c)}>{_cell(c)}</th>" for c in bloc[1]) + "</tr></thead><tbody>")
            for row in bloc[2]:
                h.append("<tr>" + "".join(f"<td{_cell_attr(c)}>{_cell(c)}</td>" for c in row) + "</tr>")
            h.append("</tbody></table>")
        elif k == "sommaire":
            h.append('<nav class="toc"><h3>Sommaire</h3><ol>' + "".join(
                f'<li><a href="#{x[1]}">{_e(x[2])}</a></li>' for x in doc["blocs"]
                if x[0] == "h2") + "</ol></nav>")
    if ouvert:
        h.append("</article>")
    h.append("</section></body></html>")
    return "".join(h)


# =============================================================================================
#  DOCX — OOXML minimal VALIDE via zipfile stdlib (aucune dépendance lourde)
# =============================================================================================
_CONTENT_TYPES = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                  '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                  '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                  '<Default Extension="xml" ContentType="application/xml"/>'
                  '<Override PartName="/word/document.xml" '
                  'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                  "</Types>")
_RELS = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
         '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         '<Relationship Id="rId1" '
         'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
         'Target="word/document.xml"/></Relationships>')


def _xml_escape(s):
    """Échappe pour XML et retire les caractères que XML 1.0 INTERDIT (un seul NUL venu d'une réponse
    de la cible suffisait à rendre le .docx illisible par Word)."""
    s = "" if s is None else str(s)
    s = re.sub("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "", s)
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


#: Couleurs de gravité, identiques à celles de `rapport.css`.
_DOCX_COULEURS = {"critique": "8C0D14", "elevee": "A8321A", "moyenne": "8F4A00", "faible": "23568C",
                  "info": "444444"}

#: Largeur relative des colonnes de texte (1,8 par défaut ; 1,4 pour une colonne de nombres).
_DOCX_POIDS = {"Réf.": 1, "Gravité": 1.4, "Constat": 3, "Cible": 3, "Ce que cela veut dire": 7,
               "Vérification": 2.6, "Raison": 3, "Attaque": 2.6, "Résultat": 7}


def _run(text, bold=False, size=20, mono=False, color=None):
    font = "Courier New" if mono else "Arial"
    rpr = (f'<w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>' + ("<w:b/>" if bold else "")
           + (f'<w:color w:val="{color}"/>' if color else "")
           + f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/>')
    # `xml:space=preserve` conserve les espaces ; retours à la ligne -> <w:br/>.
    segs = _xml_escape(text).replace("\r\n", "\n").split("\n")
    body = "<w:br/>".join(f'<w:t xml:space="preserve">{x}</w:t>' for x in segs)
    return f"<w:r><w:rPr>{rpr}</w:rPr>{body}</w:r>"


def _para(runs, before=0, after=120, level=None, page=False, box=False, right=False):
    """Un paragraphe OOXML. `level` = niveau de plan (Word en tire son volet de navigation)."""
    ppr = ("<w:keepNext/>" if level is not None else "") + ("<w:pageBreakBefore/>" if page else "")
    if box:
        ppr += ("<w:pBdr>" + "".join(f'<w:{c} w:val="single" w:sz="4" w:space="4" w:color="999999"/>'
                                     for c in ("top", "left", "bottom", "right")) + "</w:pBdr>")
    ppr += f'<w:spacing w:before="{before}" w:after="{after}"/>'
    ppr += '<w:jc w:val="right"/>' if right else ""
    ppr += f'<w:outlineLvl w:val="{level}"/>' if level is not None else ""
    return f"<w:p><w:pPr>{ppr}</w:pPr>{runs}</w:p>"


def _docx_cell(c, width, bold=False, color=None, filet="BBBBBB"):
    text, cls, suite = (c + ("",))[:3] if isinstance(c, tuple) else (c, "", "")
    runs = _run(text, bold=bold or cls in _DOCX_COULEURS, size=18 if cls != "code" else 16,
                mono=cls == "code", color=_DOCX_COULEURS.get(cls, color))
    if suite:
        runs += _run(suite, size=18)
    bord = f'<w:tcBorders><w:bottom w:val="single" w:sz="4" w:color="{filet}"/></w:tcBorders>' if filet else ""
    return (f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{bord}</w:tcPr>'
            f'{_para(runs, before=50, after=50, right=cls == "n")}</w:tc>')


def _docx_table(widths, rows_xml):
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    return ('<w:tbl><w:tblPr><w:tblW w:w="9300" w:type="dxa"/><w:tblLayout w:type="fixed"/></w:tblPr>'
            f"<w:tblGrid>{grid}</w:tblGrid>{''.join(rows_xml)}</w:tbl>" + _para("", after=60))


def _docx_fiche(rows):
    return _docx_table((2000, 7300), [
        f'<w:tr><w:trPr><w:cantSplit/></w:trPr>{_docx_cell(k, 2000, color="555555", filet=None)}'
        f"{_docx_cell(v, 7300, filet=None)}</w:tr>" for k, v in rows])


def _docx_document_xml(norm):
    """Les MÊMES blocs que le HTML, posés en OOXML. Pas de sommaire paginé (Word ne le calcule qu'à la
    main) : les titres portent leur niveau de plan, le volet de navigation les liste."""
    doc = _document(norm)
    g = doc["garde"]
    body = [_para(_run(g["titre"], bold=True, size=72), before=3200, after=240),
            _para(_run(g["objet"], size=28), after=360)]
    if g["reserve"]:
        body.append(_para(_run(g["reserve"], bold=True), after=360))
    body.append(_docx_fiche(g["fiche"]))
    premier = True
    for bloc in doc["blocs"]:
        k = bloc[0]
        if k == "h2":
            body.append(_para(_run(bloc[2], bold=True, size=36), before=480, after=200, level=0,
                              page=premier or bloc[1] == "perimetre"))
            premier = False
        elif k == "constat":
            body.append(_para(_run(f"{bloc[1]}  {bloc[2]}", bold=True, size=26), before=360, after=120, level=1))
        elif k == "h3":
            body.append(_para(_run(bloc[1], bold=True, size=24), before=280, level=1))
        elif k == "h4":
            body.append(_para(_run(bloc[1], bold=True), before=160, after=60, level=2))
        elif k == "avis":
            body.append(_para(_run(bloc[1], bold=True, size=24), after=200))
        elif k == "p":
            body.append(_para(_run(bloc[1])))
        elif k == "pre":
            body.append(_para(_run(bloc[1], mono=True, size=16), box=True, after=160))
        elif k == "puces":
            body += [_para(_run("– " + x), after=60) for x in bloc[1]]
        elif k == "fiche":
            body.append(_docx_fiche(bloc[1]))
        elif k == "table":
            poids = [_DOCX_POIDS.get(c, 1.8) if isinstance(c, str) else 1.4 for c in bloc[1]]
            w = [int(9300 * p / sum(poids)) for p in poids]
            head = "".join(_docx_cell(c, x, bold=True, filet="000000") for c, x in zip(bloc[1], w))
            body.append(_docx_table(w, [f"<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>{head}</w:tr>"] + [
                "<w:tr><w:trPr><w:cantSplit/></w:trPr>"
                + "".join(_docx_cell(c, x) for c, x in zip(row, w)) + "</w:tr>" for row in bloc[2]]))
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            f'<w:body>{"".join(body)}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
            '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1361" w:header="567" '
            'w:footer="567" w:gutter="0"/></w:sectPr></w:body></w:document>')


def build_docx(data):
    """Génère un .docx OOXML minimal mais VALIDE (ZIP : [Content_Types].xml + _rels/.rels +
    word/document.xml) via `zipfile` stdlib. Renvoie les octets. Secrets déjà rédigés (via normalize)."""
    import zipfile
    norm = data if data.get("summary") else normalize(data)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", _CONTENT_TYPES)
        z.writestr("_rels/.rels", _RELS)
        z.writestr("word/document.xml", _docx_document_xml(norm))
    return buf.getvalue()


def build_docx_or_pandoc(data):
    """DOCX : chemin primaire = `build_docx` (zipfile stdlib, toujours disponible). Le repli documenté
    « DOCX via pandoc » n'est utile que si l'on préfère un rendu riche depuis le HTML — tenté seulement
    si `pandoc` est présent (shutil.which) ET que le chemin stdlib est explicitement désactivé. Ici on
    renvoie toujours le DOCX stdlib (valide, sans dépendance). Fonction fournie pour la parité de contrat."""
    return build_docx(data)


# =============================================================================================
#  PDF — réutilise le chemin HTML->PDF via weasyprint/wkhtmltopdf (shutil.which). Dégrade proprement.
# =============================================================================================
_PRINT_NOTE = ("Aucun moteur PDF (weasyprint/wkhtmltopdf) détecté — ouvrez le HTML puis « Imprimer » "
               "→ « Enregistrer au format PDF » (CSS @media print fourni).")


def build_pdf(html):
    """Rend un PDF depuis le HTML brandé via un outil SYSTÈME résolu par `shutil.which` :
    wkhtmltopdf (stdin->stdout) ou weasyprint (fichier temp->stdout). AUCUNE dépendance lourde.
    Renvoie `(bytes, "")` si produit, sinon `(None, note d'impression)` (dégradation gracieuse)."""
    wk = shutil.which("wkhtmltopdf")
    if wk:
        try:
            out = subprocess.run([wk, "--quiet", "--print-media-type", "-", "-"],
                                 input=html.encode("utf-8"), stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, check=False)
            if out.returncode == 0 and out.stdout:
                return out.stdout, ""
        except OSError:
            pass
    wp = shutil.which("weasyprint")
    if wp:
        import tempfile
        d = tempfile.mkdtemp(prefix="forge-report-")
        try:
            p = os.path.join(d, "report.html")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(html)
            out = subprocess.run([wp, p, "-"], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, check=False)
            if out.returncode == 0 and out.stdout:
                return out.stdout, ""
        except OSError:
            pass
        finally:
            shutil.rmtree(d, ignore_errors=True)
    return None, _PRINT_NOTE


# =============================================================================================
#  Dispatch + CLI (stdin JSON -> stdout octets/texte). Sert la délégation DOCX depuis la console Rust.
# =============================================================================================

def render(data, fmt):
    """Rend `data` dans `fmt` ∈ {html,pdf,docx,csv,json}. Renvoie `(content, content_type, note)` où
    `content` est `str` (html/csv/json) ou `bytes` (pdf/docx), `note` non-vide en cas de dégradation."""
    fmt = (fmt or "html").lower()
    norm = normalize(data)
    if fmt == "json":
        return build_json(norm), "application/json; charset=utf-8", ""
    if fmt == "csv":
        return build_csv(norm), "text/csv; charset=utf-8", ""
    if fmt == "html":
        return build_html(norm), "text/html; charset=utf-8", ""
    if fmt == "docx":
        return (build_docx(norm),
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "")
    if fmt == "pdf":
        html = build_html(norm)
        pdf, note = build_pdf(html)
        if pdf is not None:
            return pdf, "application/pdf", ""
        return html, "text/html; charset=utf-8", note  # dégradé : HTML imprimable + note
    raise ValueError(f"format inconnu '{fmt}' (html|pdf|docx|csv|json)")


def _main(argv=None):
    """CLI : `python -m forge.report_engagement --format docx [--stdin] [--in F] [--out F]`.
    Lit le dict JSON du rapport (stdin par défaut) et écrit le rendu (stdout par défaut). C'est ce
    point d'entrée que la console Rust invoque pour la délégation DOCX (JSON via stdin -> octets stdout)."""
    import argparse
    import sys
    ap = argparse.ArgumentParser(description="Rapport d'engagement agrégé (livrable client).")
    ap.add_argument("--format", default="html", choices=["html", "pdf", "docx", "csv", "json"])
    ap.add_argument("--stdin", action="store_true", help="lire le JSON du rapport sur stdin (défaut)")
    ap.add_argument("--in", dest="infile", help="fichier JSON d'entrée (au lieu de stdin)")
    ap.add_argument("--out", dest="outfile", help="fichier de sortie (au lieu de stdout)")
    args = ap.parse_args(argv)
    raw = open(args.infile, "r", encoding="utf-8").read() if args.infile else sys.stdin.read()
    data = json.loads(raw or "{}")
    content, _ctype, note = render(data, args.format)
    if note:
        sys.stderr.write(note + "\n")
    payload = content.encode("utf-8") if isinstance(content, str) else content
    if args.outfile:
        with open(args.outfile, "wb") as fh:
            fh.write(payload)
    else:
        out = sys.stdout.buffer if hasattr(sys.stdout, "buffer") else sys.stdout
        out.write(payload)
        out.flush()
    # code de sortie 3 = dégradation PDF (HTML renvoyé au lieu du PDF) — l'appelant peut le détecter.
    return 3 if (args.format == "pdf" and note) else 0


if __name__ == "__main__":
    import sys
    sys.exit(_main())
