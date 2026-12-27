// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rendu des rapports d'engagement (run-report) — extrait de main.rs (PURE MOVE, Wave 2).
//! Purs constructeurs de chaînes : markdown (`render_run_report_md`) + HTML brandé autonome
//! (`render_run_report_html`, CSS `REPORT_CSS`), génération PDF via outil système présent
//! (`render_pdf_from_html`/`which_in_path`), helpers de prose du résumé exécutif (`prose_*`,
//! `sev_word`), et lecture read-only des lignes findings/verdicts nécessaires au rendu
//! (`read_finding_rows`, `campaign_notes`, `read_nonfire_verdicts`, `build_ledger_custody`).
//! AUCUNE mutation d'état App. Re-exporté `pub(crate)` à la racine de crate (main.rs) pour que
//! le module de tests inline (`super::*`) ET les appelants inter-modules (reports.rs →
//! `crate::render_pdf_from_html`, `crate::REPORT_CSS`) résolvent
//! INCHANGÉS. Le handler /api/runs/:id/report (`run_report`) reste dans main.rs et appelle ces
//! fonctions re-exportées.

/// Couche de VUE du rapport (verdict / actionnables / trous de couverture / plan d'annexe) — MIROIR
/// RUST de `forge/report_view.py`. Sous-module de CE fichier : le rendu et sa vue vivent ensemble, et
/// aucune déclaration de module racine n'a eu à bouger. Voir son en-tête pour la voie retenue (porter
/// plutôt que déléguer) et le garde-fou de parité qui empêche la re-dérive.
pub(crate) mod view;
/// Mise en page commune des livrables HTML (rapport d'essai et rapport d'engagement).
pub(crate) mod page;
pub(crate) use page::REPORT_CSS;

/// Garde-fou de la COMPTABILITÉ DES FINDINGS NON STOCKÉS — le rapport ne peut plus faire passer un
/// total STOCKÉ pour un total ÉMIS (cf. l'en-tête du fichier pour la mesure : 499/5318 sur la
/// campagne réelle).
#[cfg(test)]
mod tests_not_stored;

use std::collections::HashMap;

use axum::response::IntoResponse;
use serde_json::Value;

use crate::{
    canon_json, cell_string, cvss_base_for_severity, extract_cwe, gen_token, html_escape,
    read_ledger_lines, sha_hex, App,
};

/// Échec de rendu PDF. DEUX causes qui ne doivent JAMAIS être confondues : aucun moteur installé
/// (`NoEngine` — la dégradation documentée : impression navigateur), ou une BORNE franchie sur un moteur
/// bien présent (`Bound` — saturation/budget/octets). Les confondre annonçait une installation cassée à
/// un exploitant qui subissait en fait une saturation (mesuré sur le chemin DOCX, même travers).
pub(crate) enum PdfErr {
    NoEngine,
    Bound(crate::EngineBoundErr),
}

/// Traduit une borne franchie en réponse HTTP qui NOMME sa cause — un seul endroit pour les deux
/// livrables délégués (DOCX et PDF), pour qu'aucun des deux ne puisse re-dériver vers une cause inventée.
/// `kind` = "docx" | "pdf" (préfixe des codes d'erreur historiques), `hint` = la sortie de secours.
///
/// `install_hint` = conseil d'INSTALLATION, ajouté UNIQUEMENT sur la branche « le générateur a
/// réellement manqué » (`Io` -> 501). Mesuré avant ce correctif : le même `hint` était rendu sur TOUS
/// les chemins, si bien qu'un `429` de saturation conseillait quand même « installez python3 » — la
/// cause était juste (le `why` nommait la variable) mais le conseil, lui, envoyait toujours
/// l'exploitant vérifier son installation. Le test de saturation, qui n'assertait qu'un PRÉFIXE, ne
/// voyait pas la phrase : les deux ont été alignés.
pub(crate) fn delegated_render_error(kind: &str, hint: &str, install_hint: Option<&str>, e: &crate::EngineBoundErr) -> axum::response::Response {
    let (status, code) = match e {
        crate::EngineBoundErr::Busy { .. } => (axum::http::StatusCode::TOO_MANY_REQUESTS, "engine_busy"),
        crate::EngineBoundErr::Timeout(_) => (axum::http::StatusCode::GATEWAY_TIMEOUT, "engine_timeout"),
        crate::EngineBoundErr::TooLarge(_) => (axum::http::StatusCode::BAD_GATEWAY, "engine_output_too_large"),
        crate::EngineBoundErr::Abandoned => (axum::http::StatusCode::GATEWAY_TIMEOUT, "engine_aborted"),
        // seule branche « indisponible » : le spawn ou le générateur lui-même a échoué.
        crate::EngineBoundErr::Io(_) => (axum::http::StatusCode::NOT_IMPLEMENTED, "unavailable"),
    };
    // Le conseil d'installation n'accompagne QUE la vraie absence (`Io` -> 501). Une borne franchie
    // (429/504/502) rend la sortie de secours, et rien qui parle d'installer quoi que ce soit.
    let hint = match (install_hint, e) {
        (Some(install), crate::EngineBoundErr::Io(_)) => format!("{hint} ; {install}"),
        _ => hint.to_string(),
    };
    (
        status,
        axum::response::Json(serde_json::json!({
            "error": format!("{kind}_{code}"),
            "why": e.why(),
            "hint": hint,
        })),
    )
        .into_response()
}

/// Génère un PDF depuis le HTML brandé en s'appuyant sur un outil SYSTÈME s'il est présent
/// (wkhtmltopdf ou weasyprint) — AUCUNE dépendance lourde n'est ajoutée au binaire. `Err(NoEngine)` si
/// aucun moteur n'est installé (l'appelant documente alors l'impression navigateur). Le HTML est passé
/// par STDIN (wkhtmltopdf `- -`) ou par un fichier temporaire (weasyprint) ; sortie sur stdout/fichier.
/// S5-bis — CE SPAWN EST UN COÛT MACHINE sur une route de LECTURE (viewer+) : il est BORNÉ par le SEUL
/// helper qui prend un slot (`bounded_engine_output` : plafond `ENGINE_GATE`, budget
/// `FORGE_ENGINE_TIMEOUT` avec kill du GROUPE, plafond d'octets sur le PDF collecté, mort du groupe si la
/// requête est abandonnée). Une borne franchie remonte TYPÉE (`Err(Bound)`), jamais fondue dans « pas de
/// moteur PDF ».
pub(crate) async fn render_pdf_from_html(html: &str) -> Result<Vec<u8>, PdfErr> {
    // 1) wkhtmltopdf : lit le HTML sur stdin (`-`), écrit le PDF sur stdout (`-`). Préféré (rendu CSS).
    if which_in_path("wkhtmltopdf") {
        let mut cmd = tokio::process::Command::new("wkhtmltopdf");
        cmd.args(["--quiet", "--print-media-type", "-", "-"]);
        let out = crate::bounded_engine_output(
            &crate::ENGINE_GATE,
            cmd,
            std::time::Duration::from_secs(crate::engine_timeout_secs()),
            crate::ENGINE_BINARY_MAX_BYTES,
            Some(html.as_bytes().to_vec()),
        )
        .await
        .map_err(PdfErr::Bound)?;
        return pdf_or_failure(out, "wkhtmltopdf");
    }
    // 2) weasyprint : HTML d'entrée par fichier temp, PDF en sortie sur stdout (`-`).
    if which_in_path("weasyprint") {
        let dir = std::env::temp_dir().join(format!("forge-report-{}", gen_token()));
        let _ = std::fs::create_dir_all(&dir);
        let in_path = dir.join("report.html");
        if std::fs::write(&in_path, html).is_err() {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(PdfErr::Bound(crate::EngineBoundErr::Io("écriture du HTML temporaire impossible".into())));
        }
        let mut cmd = tokio::process::Command::new("weasyprint");
        cmd.arg(&in_path).arg("-"); // stdout
        let out = crate::bounded_engine_output(
            &crate::ENGINE_GATE,
            cmd,
            std::time::Duration::from_secs(crate::engine_timeout_secs()),
            crate::ENGINE_BINARY_MAX_BYTES,
            None,
        )
        .await;
        let _ = std::fs::remove_dir_all(&dir);
        return pdf_or_failure(out.map_err(PdfErr::Bound)?, "weasyprint");
    }
    Err(PdfErr::NoEngine)
}

/// Le moteur a tourné : soit il rend des octets, soit on remonte SA cause (code de sortie + stderr),
/// jamais « aucun moteur détecté » — il y en avait un.
fn pdf_or_failure(out: crate::EngineOutput, bin: &str) -> Result<Vec<u8>, PdfErr> {
    if out.status.success() && !out.stdout.is_empty() {
        return Ok(out.stdout);
    }
    let err: String = String::from_utf8_lossy(&out.stderr).trim().chars().take(240).collect();
    Err(PdfErr::Bound(crate::EngineBoundErr::Io(format!(
        "{bin} rc={:?}{}",
        out.status.code(),
        if err.is_empty() { String::new() } else { format!(": {err}") }
    ))))
}

/// Vrai si `bin` est trouvable dans le PATH (lookup pur, sans shell). Sert à n'exposer ?format=pdf
/// que lorsqu'un moteur PDF est réellement installé (sinon on documente l'impression navigateur).
pub(crate) fn which_in_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let p = dir.join(bin);
                std::fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

/// Un finding tel que rendu dans le rapport (md ou html). CWE / CVSS sont des champs DÉDIÉS,
/// séparés de `category` (fourre-tout) et `mitre` (ATT&CK).
pub(crate) struct FindingRow {
    // `pub(crate)` depuis le lot PARITÉ-VUE : le sous-module `view` (couche de vue miroir du Python)
    // dérive les seaux/gabarits DE CES CHAMPS. Ils restent en LECTURE SEULE pour lui — aucune
    // mutation, aucune sévérité recalculée : la sévérité vient du finding, jamais du rendu.
    pub(crate) title: String,
    pub(crate) target: String,
    pub(crate) severity: String,
    pub(crate) category: String,
    pub(crate) cwe: String,
    pub(crate) cvss_vector: String,
    pub(crate) cvss_score: f64,
    pub(crate) mitre: String,
    pub(crate) status: String,
    pub(crate) tool: String,
    pub(crate) evidence: String,
    pub(crate) poc: String,
    pub(crate) fix: String,
}

impl FindingRow {
    /// Affichage CVSS compact « score (vecteur) ». Vide si ni score ni vecteur (ex INFO).
    pub(crate) fn cvss_display(&self) -> String {
        if self.cvss_score <= 0.0 && self.cvss_vector.is_empty() {
            return String::new();
        }
        if self.cvss_vector.is_empty() {
            return format!("{:.1}", self.cvss_score);
        }
        format!("{:.1} ({})", self.cvss_score, self.cvss_vector)
    }
}

/// Lit les findings d'un run dans l'ordre d'affichage (récents d'abord), avec CWE/CVSS séparés.
/// Rétro-compat : si la colonne `cwe` est vide (base ancienne / finding ingéré avant ce lot), on
/// dérive le CWE depuis `category` ; idem CVSS dérivé de la sévérité si absent. Lecture only.
pub(crate) fn read_finding_rows(store: &crate::store::Store, run_id: &str) -> Vec<FindingRow> {
    // LENIENT (query_lax) : miroir de `query_map(..).filter_map(ok).collect()` — prepare échoué ou ligne
    // malformée -> unwrap_or_default -> vec vide / ligne ignorée (parité stricte avec l'ancien idiom).
    store.query_lax(
        "SELECT title,target,severity,category,mitre,status,tool,evidence,poc,fix,cwe,cvss_vector,cvss_score \
         FROM finding WHERE run_id=? ORDER BY id DESC",
        &crate::sql_params![run_id],
        |r| {
            let category = r.get_opt_str(3)?.unwrap_or_default();
            let severity = r.get_opt_str(2)?.unwrap_or_default();
            let mut cwe = r.get_opt_str(10)?.unwrap_or_default();
            if cwe.is_empty() {
                cwe = extract_cwe(&category);
            }
            let mut cvss_vector = r.get_opt_str(11)?.unwrap_or_default();
            let mut cvss_score = r.get_opt_f64(12)?.unwrap_or(0.0);
            if cvss_vector.is_empty() && cvss_score <= 0.0 {
                let (v, s) = cvss_base_for_severity(&severity);
                cvss_vector = v.to_string();
                cvss_score = s;
            }
            Ok(FindingRow {
                title: r.get_opt_str(0)?.unwrap_or_default(),
                target: r.get_opt_str(1)?.unwrap_or_default(),
                severity,
                category,
                cwe,
                cvss_vector,
                cvss_score,
                mitre: r.get_opt_str(4)?.unwrap_or_default(),
                status: r.get_opt_str(5)?.unwrap_or_default(),
                tool: r.get_opt_str(6)?.unwrap_or_default(),
                evidence: r.get_opt_str(7)?.unwrap_or_default(),
                poc: r.get_opt_str(8)?.unwrap_or_default(),
                fix: r.get_opt_str(9)?.unwrap_or_default(),
            })
        },
    )
    .unwrap_or_default()
}

/// Lit la comptabilité des findings NON STOCKÉS sur la ligne `run_job` du rapport. `null`/absent =>
/// [`view::NotStored::Unknown`] (run ANTÉRIEUR au comptage — la part refusée est INCONNUE), ce qui
/// n'est PAS la même affirmation que « rien n'a été refusé ». Aucune valeur inventée : c'est la
/// distinction NULL/0 portée par le schéma (`DEFAULT NULL`) qui remonte jusqu'au rapport.
pub(crate) fn read_not_stored(job: &Value) -> view::NotStored {
    let get = |k: &str| job.get(k).and_then(|v| v.as_i64());
    match (get("findings_dropped"), get("findings_write_errors")) {
        // Les deux colonnes sont écrites par le MÊME statement d'ingest : si l'une est connue,
        // l'autre l'est aussi. Un `None` résiduel (base bricolée à la main) est lu 0 — jamais inventé
        // au-delà de ce que la colonne connue affirme.
        (None, None) => view::NotStored::Unknown,
        (d, e) => view::NotStored::Counted { dropped: d.unwrap_or(0).max(0), write_errors: e.unwrap_or(0).max(0) },
    }
}

/// Déshabille une puce markdown de son décor (`- ` de tête, `**`, `` ` ``) pour la réinjecter dans le
/// HTML. Le TEXTE reste écrit à UN SEUL endroit (la vue markdown) : md et HTML ne peuvent pas dériver.
/// L'échappement HTML est fait par l'appelant, APRÈS ce nettoyage.
fn strip_md(line: &str) -> String {
    line.trim_start_matches("- ").replace("**", "").replace('`', "").replace("⚠️ ", "")
}

/// Notes d'engagement d'une campagne (table `campaign.notes`) — contexte client (cadre, ROE, objet
/// de la mission) à brancher dans l'executive summary. '' si la campagne n'a pas de métadonnées.
pub(crate) fn campaign_notes(store: &crate::store::Store, name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    // single-row query_row : NoRows -> Err -> .ok()==None (idem rusqlite) ; `notes` nullable -> get_opt_str.
    store.query_row(
        "SELECT notes FROM campaign WHERE name=? ORDER BY id DESC LIMIT 1",
        &crate::sql_params![name],
        |r| r.get_opt_str(0),
    )
    .ok()
    .flatten()
    .unwrap_or_default()
}

/// Annexe chaîne-de-custody : recalcule la chaîne SHA-256 du ledger (sans la clé) et retourne les
/// métadonnées d'audit (head, nb entrées, algo, validité, attribution actor du lot comptes). NE
/// vérifie PAS la signature (la console n'a pas la clé) — la vérif externe se fait via
/// `forge ledger verify --pubkey`. La clé publique éventuelle est lue via FORGE_CONSOLE_LEDGER_PUBKEY
/// (informative, jamais un secret).
pub(crate) struct LedgerCustody {
    path: String,
    entries: usize,
    head: String,
    alg: String,
    chain_ok: bool,
    why: String,
    pubkey: String,           // clé publique Ed25519 (hex) si exposée par l'opérateur, sinon ''
    actor: String,            // attribution = login source de vérité (started_by résolu) du run
    high_impact: bool,        // run armé haut-impact (opt-in honoré)
}

/// Re-vérifie la chaîne du ledger console (même algo que /api/ledger/verify) et assemble l'annexe
/// chaîne-de-custody pour le rapport. `started_by` = attribution du lot comptes (login résolu).
pub(crate) fn build_ledger_custody(app: &App, started_by: &str) -> LedgerCustody {
    const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    let path = app.ledger_path.as_str().to_string();
    let pubkey = std::env::var("FORGE_CONSOLE_LEDGER_PUBKEY").unwrap_or_default();
    // attribution : `<login>` ou `<login>+high_impact` -> on sépare le login et le flag.
    let (actor, high_impact) = match started_by.strip_suffix("+high_impact") {
        Some(login) => (login.to_string(), true),
        None => (started_by.to_string(), false),
    };
    let entries = read_ledger_lines(&path);
    if entries.is_empty() {
        let exists = std::path::Path::new(&path).exists();
        return LedgerCustody {
            path, entries: 0, head: String::new(), alg: String::new(),
            chain_ok: exists, why: if exists { String::new() } else { "ledger absent".into() },
            pubkey, actor, high_impact,
        };
    }
    let mut prev = GENESIS.to_string();
    let mut head = GENESIS.to_string();
    let mut alg = String::new();
    let mut chain_ok = true;
    let mut why = String::new();
    for rec in &entries {
        let seq = rec.get("seq").cloned().unwrap_or(Value::Null);
        let ts = rec.get("ts").and_then(|v| v.as_str()).unwrap_or("");
        let kind = rec.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let detail = rec.get("detail").cloned().unwrap_or(Value::Null);
        let stored_prev = rec.get("prev").and_then(|v| v.as_str()).unwrap_or("");
        let stored_hash = rec.get("hash").and_then(|v| v.as_str()).unwrap_or("");
        alg = rec.get("alg").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if stored_prev != prev {
            chain_ok = false;
            why = "chaînage rompu (prev)".into();
            break;
        }
        let seq_str = match &seq { Value::Number(num) => num.to_string(), Value::Null => String::new(), other => other.to_string() };
        let preimage = format!("{prev}|{seq_str}|{ts}|{kind}|{}", canon_json(&detail));
        if sha_hex(&preimage) != stored_hash {
            chain_ok = false;
            why = "hash recalculé != hash stocké (entrée altérée)".into();
            break;
        }
        prev = stored_hash.to_string();
        head = stored_hash.to_string();
    }
    LedgerCustody {
        path, entries: entries.len(), head, alg, chain_ok, why, pubkey, actor, high_impact,
    }
}

pub(crate) const REPORT_SEVERITIES: &[&str] = &["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

/// Phrase EN PROSE des comptes par sévérité (résumé exécutif). « Aucun finding » si rien.
pub(crate) fn prose_counts(by_sev: &HashMap<String, i64>) -> String {
    let total: i64 = by_sev.values().sum();
    if total == 0 {
        return "Aucun finding n'a été retenu sur cet engagement.".into();
    }
    // ordre décroissant de gravité, en ne citant que les sévérités présentes.
    let parts: Vec<String> = REPORT_SEVERITIES.iter().rev()
        .filter_map(|s| {
            let n = by_sev.get(*s).copied().unwrap_or(0);
            if n > 0 { Some(format!("{n} {}", sev_word(s, n))) } else { None }
        })
        .collect();
    format!(
        "L'évaluation a retenu {total} finding{} : {}.",
        if total > 1 { "s" } else { "" },
        parts.join(", "),
    )
}

/// Libellé de sévérité en français accordé au nombre (pour la prose).
pub(crate) fn sev_word(sev: &str, n: i64) -> String {
    let base = match sev {
        "CRITICAL" => "critique",
        "HIGH" => "élevé",
        "MEDIUM" => "moyen",
        "LOW" => "faible",
        _ => "informatif",
    };
    if n > 1 { format!("{base}s") } else { base.to_string() }
}

/// Phrase top-risques : cite les titres des findings les plus graves (CRITICAL puis HIGH), max 3.
pub(crate) fn prose_top_risks(rows: &[FindingRow]) -> String {
    let mut ranked: Vec<&FindingRow> = rows.iter()
        .filter(|f| matches!(f.severity.to_ascii_uppercase().as_str(), "CRITICAL" | "HIGH"))
        .collect();
    ranked.sort_by_key(|f| match f.severity.to_ascii_uppercase().as_str() { "CRITICAL" => 0, _ => 1 });
    if ranked.is_empty() {
        return "Aucun risque haut ou critique n'a été identifié sur le périmètre testé.".into();
    }
    let top: Vec<String> = ranked.iter().take(3)
        .map(|f| format!("« {} » sur `{}`", f.title, f.target))
        .collect();
    format!("Les risques prioritaires à traiter sont : {}.", top.join(" ; "))
}

/// Phrase posture : lecture synthétique du niveau de risque résiduel.
pub(crate) fn prose_posture(by_sev: &HashMap<String, i64>) -> String {
    let crit = by_sev.get("CRITICAL").copied().unwrap_or(0);
    let high = by_sev.get("HIGH").copied().unwrap_or(0);
    let med = by_sev.get("MEDIUM").copied().unwrap_or(0);
    if crit > 0 {
        "Posture : EXPOSÉE — au moins une vulnérabilité critique permet un impact direct ; remédiation immédiate recommandée.".into()
    } else if high > 0 {
        "Posture : À RENFORCER — des vulnérabilités élevées sont exploitables ; planifier une remédiation rapide.".into()
    } else if med > 0 {
        "Posture : ACCEPTABLE SOUS RÉSERVE — risques modérés à corriger dans le cycle de durcissement courant.".into()
    } else {
        "Posture : SOLIDE — aucun risque élevé ou critique sur le périmètre testé ; maintenir la surveillance.".into()
    }
}

/// Rend le markdown du rapport d'un run depuis les données console. MIROIR de `forge.report.build_report`
/// — et il l'est désormais POUR DE BON : le rapport MÈNE par le **Verdict**, puis « Actionnable — à
/// reporter », « Signal à qualifier », « Couverture NON vérifiée (trous de couverture) », et ne relègue
/// la liste complète en **annexe** qu'APRÈS une ligne de COMPTABILITÉ (rendus + repliés = émis).
///
/// CE QUI A ÉTÉ CORRIGÉ ICI. Le moteur Python a été refondu (une campagne réelle : **5318 findings,
/// 5306 INFO, 12 LOW, 479 `skipped`**) et cette fonction ne l'avait pas suivi : elle rendait encore
/// « Résumé exécutif → Synthèse → 5318 findings à la file », c'est-à-dire un JOURNAL — le lecteur ne
/// pouvait conclure « rien d'exploitable » qu'au terme d'un défilement, et les 479 trous de couverture
/// (l'information la PLUS précieuse sur une cible protégée) étaient noyés au milieu du bruit INFO.
/// Le test censé garder cette parité n'assertait que cinq sous-chaînes : il est resté vert pendant
/// toute la dérive. Il MORD maintenant (cf. `tests_reports_purple`).
///
/// INVARIANTS (identiques au moteur, cf. `view`) : rien n'est masqué en silence (tout repli est compté,
/// nommé, et on dit où le récupérer) · les `skipped` REMONTENT · la sévérité vient du finding, jamais
/// du rendu · un rapport partiel s'ANNONCE partiel (dérivé de `run_job.status`).
///
/// Conservé tel quel : synthèse par sévérité, transparence ROE (FIRE/DRY_RUN/VETO/erreurs), section
/// PURPLE quand `purple` est fourni, annexe chaîne-de-custody quand `custody` est fourni — ces trois
/// blocs sont du contenu que le rapport CLI ne PEUT pas produire (jointure Plume, ledger console).
pub(crate) fn render_run_report_md(store: &crate::store::Store, run_id: &str, job: &Value, purple: Option<&Value>, custody: Option<&LedgerCustody>) -> String {
    const SEVERITIES: &[&str] = &["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
    let campaign = job.get("campaign").and_then(|v| v.as_str()).unwrap_or("");
    let mut out: Vec<String> = vec![
        format!("# Forge — rapport d'engagement (`{run_id}`)"),
        String::new(),
        format!(
            "- **Campagne** : {}  ·  **Mode** : {}  ·  **Statut** : {}",
            campaign,
            job.get("mode").and_then(|v| v.as_str()).unwrap_or("—"),
            job.get("status").and_then(|v| v.as_str()).unwrap_or("—"),
        ),
        format!(
            "- **Démarré** : {}  ·  **Terminé** : {}  ·  **Par** : {}",
            job.get("started").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("—"),
            job.get("finished").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("—"),
            job.get("started_by").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("—"),
        ),
        String::new(),
    ];

    // --- RAPPORT PARTIEL ? le dire AVANT tout le reste. La console ne reçoit pas les compteurs de plan
    //     du moteur, mais elle SAIT que le run n'est pas allé au bout (`run_job.status`) — et une
    //     absence de finding sur un plan tronqué ne vaut pas « cible saine ». Aucune ligne sur un run
    //     terminé normalement (rapport byte-identique au précédent sur ce chemin).
    let partial = view::partial_cause(job.get("status").and_then(|v| v.as_str()).unwrap_or(""));
    if let Some(cause) = partial {
        view::render_partial_banner(&mut out, cause);
    }

    // --- synthèse findings par sévérité (sur les findings de CE run) ---
    let mut by_sev: HashMap<String, i64> = HashMap::new();
    let finding_rows = read_finding_rows(store, run_id);
    for f in &finding_rows {
        *by_sev.entry(f.severity.clone()).or_insert(0) += 1;
    }

    // --- Executive summary (prose) : scope, fenêtre temporelle, comptes par sévérité, top risques,
    //     posture. Contexte d'engagement = Campaign.notes si renseigné. ---
    out.push("## Résumé exécutif".into());
    out.push(String::new());
    let notes = campaign_notes(store, campaign);
    if !notes.is_empty() {
        out.push(format!("**Contexte d'engagement.** {notes}"));
        out.push(String::new());
    }
    let targets_list: Vec<String> = job.get("targets").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let scope_phrase = if targets_list.is_empty() { "le périmètre planifié".to_string() } else { format!("le périmètre {}", targets_list.join(", ")) };
    let started = job.get("started").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
        .or_else(|| job.get("ts").and_then(|v| v.as_str())).unwrap_or("(début non daté)");
    let finished = job.get("finished").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("(en cours / non daté)");
    out.push(format!(
        "Cet engagement a couvert {scope_phrase}, sur la fenêtre du {started} au {finished}, \
         en mode `{}`.",
        job.get("mode").and_then(|v| v.as_str()).unwrap_or("propose"),
    ));
    out.push(prose_counts(&by_sev));
    out.push(prose_top_risks(&finding_rows));
    out.push(prose_posture(&by_sev));
    out.push(String::new());

    // ============================================================================================
    //  EN-TÊTE ACTIONNABLE (miroir de `report._lead_sections`) — verdict, puis ce qu'un opérateur
    //  doit lire EN PREMIER. Le bruit de reconnaissance vient APRÈS (annexe), jamais avant.
    //  Les seaux sont DÉRIVÉS du finding (sévérité + statut), jamais d'un score de rendu.
    // ============================================================================================
    let render_view = view::resolve_view(None);
    let buckets = view::bucket_findings(&finding_rows);
    let items_expl = view::group_items(&finding_rows, &buckets.exploitable);
    let items_qual = view::group_items(&finding_rows, &buckets.qualify);
    // Périmètre autorisé : les cibles du run (étape 1 des reproductions). '' si le run n'en porte pas.
    let scope_line = {
        let shown: Vec<String> = targets_list.iter().take(6).map(|t| format!("`{t}`")).collect();
        let mut s = shown.join(", ");
        if targets_list.len() > 6 {
            s.push_str(" …");
        }
        s
    };
    view::render_verdict(&mut out, &finding_rows, &buckets, &items_expl, &items_qual, render_view, partial, read_not_stored(job));
    let next = view::render_actionable(
        &mut out, &finding_rows, &items_expl,
        "## Actionnable — à reporter",
        "_Aucun finding de sévérité ≥ MEDIUM et aucune exploitabilité prouvée. **Rien d'actionnable à \
         reporter.** Aucun item n'est relevé en sévérité pour combler la section._",
        &scope_line, 1,
    );
    view::render_actionable(
        &mut out, &finding_rows, &items_qual,
        "## Signal à qualifier (exploitabilité NON démontrée)",
        "_Aucun finding LOW ni hit d'outil tiers._",
        &scope_line, next,
    );
    // Les `skipped` REMONTENT ICI, avant toute annexe : « je n'ai pas pu vérifier » BORNE ce que
    // l'absence de finding permet de conclure. Ce sont des trous de couverture, pas du bruit.
    view::render_unverified(&mut out, &finding_rows, &buckets.unverified);

    out.push("## Synthèse".into());
    out.push(String::new());
    out.push("| Sévérité | # |".into());
    out.push("|---|---|".into());
    for s in SEVERITIES.iter().rev() {
        out.push(format!("| {s} | {} |", by_sev.get(*s).copied().unwrap_or(0)));
    }
    out.push(String::new());

    // --- ANNEXE : findings détaillés. DERRIÈRE une ligne de COMPTABILITÉ (`render_annex_accounting`)
    //     qui dit ce qui est rendu, ce qui est replié, et où récupérer le replié — l'invariant
    //     « aucune lacune silencieuse » n'est pas une promesse de docstring, il est IMPRIMÉ et
    //     fail-loud (si la partition tombe, le rapport le dit au lieu de rattraper en douce).
    //     Vue `pentest` (défaut, exhaustif) sauf `FORGE_REPORT_VIEW=bounty` — MÊME variable que le
    //     moteur, pour que replier côté CLI et côté console soit la MÊME décision.
    let keep: Vec<usize> = buckets.exploitable.iter()
        .chain(buckets.qualify.iter())
        .chain(buckets.unverified.iter())
        .copied()
        .collect();
    let plan = view::annex_plan(&finding_rows, render_view, &keep);
    out.push(format!("## Findings — annexe complète ({} émis, vue `{render_view}`)", finding_rows.len()));
    out.push(String::new());
    view::render_annex_accounting(&mut out, &plan);
    view::render_annex_not_stored_bound(&mut out, read_not_stored(job), plan.total);
    if finding_rows.is_empty() {
        out.push("_Aucun finding._".into());
        out.push(String::new());
    }
    fn dash(s: &str) -> &str {
        if s.is_empty() { "—" } else { s }
    }
    for f in plan.rendered.iter().map(|i| &finding_rows[*i]) {
        // RÉDACTION (défense en profondeur, miroir de `report_view._txt`) : ce rendu lisait les
        // colonnes BRUTES. Mesuré par le garde-fou de parité sur un corpus portant un
        // `Authorization: Bearer <jwt>` dans son PoC : le markdown de la console SORTAIT le jeton en
        // clair (le moteur, lui, rédige depuis toujours). Tout champ texte passe désormais par la
        // surface UNIQUE `crate::redact` — idempotent, jamais moins masquant.
        out.push(format!("### [{}] {} — `{}`", f.severity, view::txt(&f.title), view::txt(&f.target)));
        // CWE et CVSS SÉPARÉS (distincts de la catégorie/ATT&CK).
        out.push(format!(
            "- **CWE** : {}  ·  **CVSS** : {}  ·  **ATT&CK** : {}",
            dash(&f.cwe), dash(&f.cvss_display()), dash(&f.mitre),
        ));
        out.push(format!("- **Catégorie** : {}  ·  **Statut** : {}  ·  **Outil** : {}", dash(&f.category), dash(&f.status), dash(&view::txt(&f.tool))));
        if !f.evidence.is_empty() {
            out.push(format!("- **Evidence** : {}", view::txt(&f.evidence)));
        }
        if !f.poc.is_empty() {
            out.push(format!("- **PoC** : {}", view::txt(&f.poc)));
        }
        if !f.fix.is_empty() {
            out.push(format!("- **Remediation** : {}", view::txt(&f.fix)));
        }
        out.push(String::new());
    }

    // --- transparence ROE (anti-masquage) : compteurs run_job + détail roe_decision ---
    out.push("## Couverture & transparence (ROE / anti-masquage)".into());
    out.push(String::new());
    let geti = |k: &str| job.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
    out.push(format!("- **Tirées (FIRE)** : {}", geti("fired")));
    out.push(format!("- **Simulées (DRY_RUN)** : {}", geti("dry_run")));
    out.push(format!("- **Refusées (VETO — hors scope / capacité non autorisée)** : {}", geti("vetoed")));
    out.push(format!("- **Erreurs / skips** : {}", geti("errors")));
    out.push(String::new());

    // détail des verdicts non-FIRE (DRY_RUN/VETO) — réutilise la table roe_decision de l'ingest.
    // LENIENT + early-return sur prepare échoué (parité stricte : l'ancien `db.prepare(..) Err => return
    // out.join("\n")` interrompait la fonction ENTIÈRE ; query_lax renvoie Err au même moment). Les lignes
    // malformées sont ignorées (query_lax = filter_map(ok)).
    let verdict_rows: Vec<(String, String, String, String)> = match store.query_lax(
        "SELECT verdict,kind,target,reasons FROM roe_decision WHERE run_id=? AND verdict<>'FIRE' ORDER BY id",
        &crate::sql_params![run_id],
        |r| {
            Ok((
                r.get_opt_str(0)?.unwrap_or_default(),
                r.get_opt_str(1)?.unwrap_or_default(),
                r.get_opt_str(2)?.unwrap_or_default(),
                r.get_opt_str(3)?.unwrap_or_default(),
            ))
        },
    ) {
        Ok(v) => v,
        Err(_) => return out.join("\n"),
    };
    if !verdict_rows.is_empty() {
        for (verdict, kind, target, reasons_raw) in &verdict_rows {
            // reasons stocké en JSON (array de chaînes) — on les joint, repli sur le brut.
            let reasons = serde_json::from_str::<Value>(reasons_raw)
                .ok()
                .and_then(|v| v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>().join(" ; ")))
                .unwrap_or_else(|| reasons_raw.clone());
            out.push(format!("- `{verdict}` `{kind}` → `{target}` : {reasons}"));
        }
        out.push(String::new());
    }

    // --- coverage gaps + déférées par budget (depuis run_job, comme build_report) ---
    if let Some(gaps) = job.get("coverage_gaps").and_then(|g| g.as_object()) {
        if !gaps.is_empty() {
            out.push("**Classes jamais tentées**".into());
            for (tgt, miss) in gaps {
                let list = miss.as_array()
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
                    .unwrap_or_else(|| miss.to_string());
                out.push(format!("- `{tgt}` : {list}"));
            }
            out.push(String::new());
        }
    }
    if let Some(skipped) = job.get("skipped_budget").and_then(|s| s.as_array()) {
        if !skipped.is_empty() {
            out.push("**Déférées (budget)**".into());
            for a in skipped {
                out.push(format!("- {}", cell_string(a)));
            }
            out.push(String::new());
        }
    }

    // --- PURPLE : couverture de DÉTECTION (red tiré vs blue détecté). Optionnelle : présente
    // seulement si l'appelant a fourni la mesure (le rapport API la joint ; le test la passe None).
    if let Some(p) = purple {
        render_purple_section(&mut out, p);
    }

    // --- ANNEXE chaîne-de-custody : preuve d'intégrité de l'audit (ledger SHA-256) + attribution. ---
    if let Some(c) = custody {
        out.push("## Annexe — chaîne de custody".into());
        out.push(String::new());
        out.push(format!("- **Ledger** : `{}`", c.path));
        out.push(format!("- **Entrées** : {}", c.entries));
        out.push(format!("- **Algorithme** : {}", if c.alg.is_empty() { "—" } else { &c.alg }));
        out.push(format!("- **Head (dernier hash)** : `{}`", if c.head.is_empty() { "—" } else { &c.head }));
        let integrity = if c.chain_ok { "VALIDE (chaîne SHA-256 recalculée, chaînage cohérent)".to_string() }
            else { format!("ROMPUE — {}", if c.why.is_empty() { "intégrité non vérifiée".into() } else { c.why.clone() }) };
        out.push(format!("- **Intégrité** : {integrity}"));
        if !c.pubkey.is_empty() {
            out.push(format!("- **Clé publique (Ed25519)** : `{}`", c.pubkey));
        }
        // attribution du lot comptes : login source de vérité (started_by résolu).
        out.push(format!(
            "- **Attribution (acteur)** : `{}`{}",
            if c.actor.is_empty() { "—" } else { &c.actor },
            if c.high_impact { "  ·  opt-in HAUT-IMPACT honoré (run armé)" } else { "" },
        ));
        out.push(String::new());
        out.push("Vérification externe par un tiers, sans aucun secret (clé publique seule) :".into());
        out.push(String::new());
        let pk = if c.pubkey.is_empty() { "<clé_publique_hex>" } else { &c.pubkey };
        out.push(format!("```\nforge ledger verify --ledger {} --pubkey {pk}\n```", c.path));
        out.push(String::new());
    }

    out.join("\n")
}

/// LIVRABLE CLIENT — rapport d'audit d'UN essai, HTML AUTONOME (style et polices embarqués, imprimable) :
/// page de garde, résumé exécutif avec avis, sommaire, verdict, limites, constats numérotés, ce qui a
/// été exécuté ou refusé, couverture purple, annexe d'intégrité. Mise en page : [`page`]. Tout texte
/// dynamique est échappé HTML.
pub(crate) fn render_run_report_html(store: &crate::store::Store, run_id: &str, job: &Value, purple: Option<&Value>, custody: &LedgerCustody) -> String {
    let e = html_escape; // alias court
    let js = |k: &str| job.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let campaign = js("campaign");
    let status = js("status");
    let started = if js("started").is_empty() { js("ts") } else { js("started") };
    let finished = js("finished");
    let targets: Vec<String> = job.get("targets").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let finding_rows = read_finding_rows(store, run_id);
    // RÉDACTION AVANT ÉCHAPPEMENT (`view::txt`) : `html_escape` neutralise le HTML, il ne masque AUCUN
    // secret. Ce livrable CLIENT sortait les `Authorization: Bearer …` des PoC en clair.
    let p = page::partage(finding_rows.iter().map(|f| page::Constat {
        title: view::txt(&f.title), target: view::txt(&f.target), severity: f.severity.clone(),
        classe: view::txt(&f.category), cwe: f.cwe.clone(), cvss: f.cvss_display(), mitre: f.mitre.clone(),
        status: f.status.clone(), tool: f.tool.clone(), evidence: view::txt(&f.evidence),
        poc: view::txt(&f.poc), fix: view::txt(&f.fix),
    }).collect());
    let partial = view::partial_cause(&status);
    let reserve = partial.map(|c| format!(
        "RAPPORT PARTIEL : essai interrompu ({c}). Ce rapport ne couvre que ce qui a été exécuté, et la part \
         du plan réellement menée n'est pas connue de la console. Une absence de constat n'y vaut pas une \
         absence de vulnérabilité.")).unwrap_or_default();

    let mut h = String::with_capacity(128 * 1024);
    page::tete(&mut h, "fr", &format!("Audit de sécurité, essai {run_id}"));
    // ----- barre d'actions (écran seulement) : impression / PDF -----
    h.push_str("<div class=\"toolbar noprint\">\
<button type=\"button\" onclick=\"window.print()\">Imprimer ou enregistrer en PDF</button>\
<a href=\"?format=pdf\">Télécharger le PDF</a><a href=\"?format=md\">Télécharger en Markdown</a></div>");
    let periode = if finished.is_empty() { format!("Depuis le {}", page::moment(&started)) }
        else { format!("Du {} au {}", page::moment(&started), page::moment(&finished)) };
    page::garde(&mut h, &page::QUETZAL.replacen("<svg ", "<svg class=\"qz\" aria-hidden=\"true\" ", 1),
        if campaign.is_empty() { "Campagne sans nom" } else { &campaign }, &reserve, &[
        ("Réalisé par", "GuatX Forge".into(), false),
        ("Référence", format!("Essai {run_id}"), false),
        ("Période", if started.is_empty() { String::new() } else { periode }, false),
        ("Opérateur", if custody.actor.is_empty() { js("started_by") } else { custody.actor.clone() }, false),
        ("État", if status == "done" { "Terminé".into() } else { partial.map(String::from).unwrap_or_else(|| status.clone()) }, false),
        ("Diffusion", "Document confidentiel, diffusion restreinte au commanditaire".into(), false),
    ]);

    // ----- RÉSUMÉ EXÉCUTIF -----
    h.push_str("<section id=\"exec\"><h2>Résumé exécutif</h2>");
    let intro = if targets.is_empty() { String::new() } else { format!("L'audit a porté sur {}.", targets.join(", ")) };
    page::synthese(&mut h, &p, partial.is_some(), true, &intro);
    let purple_dit = purple.map(|p| p.get("plume_reachable").and_then(|v| v.as_bool()).unwrap_or(false) || p.get("error").is_some()).unwrap_or(false);
    let mut toc = vec![("exec", "Résumé exécutif"), ("perimetre", "Périmètre et conditions"), ("verdict", "Portée des résultats"),
        ("findings", "Constats")];
    if !p.tenus.is_empty() {
        toc.push(("resiste", "Ce qui a résisté"));
    }
    toc.push(("gaps", "Limites de cet audit"));
    toc.push(("roe", "Actions exécutées, simulées ou refusées"));
    if purple_dit {
        toc.push(("purple", "Détection par la supervision"));
    }
    toc.push(("custody", page::TITRE_ANNEXE));
    page::sommaire(&mut h, &toc);
    h.push_str("</section>");

    // ----- PÉRIMÈTRE -----
    h.push_str("<section id=\"perimetre\" class=\"page\"><h2>Périmètre et conditions</h2>");
    page::fiche(&mut h, &[
        ("Cibles", if targets.is_empty() { "Non précisées".into() } else { targets.join(", ") }, false),
        ("Conditions", page::mode(&js("mode")), false),
    ]);
    let notes = campaign_notes(store, &campaign);
    if !notes.is_empty() {
        h.push_str(&format!("<p>{}</p>", e(&notes)));
    }
    h.push_str("</section>");

    // ----- PORTÉE : verdict chiffré, mêmes seaux que le markdown -----
    let buckets = view::bucket_findings(&finding_rows);
    h.push_str("<section id=\"verdict\"><h2>Portée des résultats</h2>");
    h.push_str(&if buckets.exploitable.is_empty() {
        "<p>Aucun constat n'est de gravité moyenne ou supérieure, et aucune exploitation n'a été prouvée.</p>".to_string()
    } else {
        format!("<p>{} : gravité moyenne ou supérieure, ou exploitation prouvée.</p>",
            page::pl(buckets.exploitable.len(), "constat appelle une action", "constats appellent une action"))
    });
    page::table(&mut h, &["Nature", "#Nombre"], &[
        vec!["Appelle une action".into(), buckets.exploitable.len().to_string()],
        vec!["À qualifier, exploitation non démontrée".into(), buckets.qualify.len().to_string()],
        vec!["Vérification non aboutie".into(), buckets.unverified.len().to_string()],
        vec!["Information de reconnaissance".into(), buckets.recon.len().to_string()],
        vec!["Total enregistré".into(), finding_rows.len().to_string()],
    ]);
    // Ce que le moteur a émis et que la console n'a PAS stocké — le livrable CLIENT le dit aussi. Les
    // puces markdown sont réutilisées (source unique de la formulation), débarrassées de leur décor.
    for line in view::not_stored_lines(read_not_stored(job), finding_rows.len()) {
        h.push_str(&format!("<p class=\"reserve\">{}</p>", e(&strip_md(&line))));
    }
    h.push_str("</section>");

    // ----- CONSTATS -----
    h.push_str("<section id=\"findings\"><h2>Constats</h2>");
    page::constats(&mut h, &p);
    // COMPTABILITÉ, imprimée : ce livrable rend TOUT (constats ici, attaques vaines et vérifications non
    // abouties dans les deux parties suivantes) — et il le DIT.
    {
        let keep: Vec<usize> = buckets.exploitable.iter()
            .chain(buckets.qualify.iter())
            .chain(buckets.unverified.iter())
            .copied()
            .collect();
        let plan = view::annex_plan(&finding_rows, view::resolve_view(None), &keep);
        let mut acct: Vec<String> = Vec::new();
        view::render_annex_accounting(&mut acct, &plan);
        view::render_annex_not_stored_bound(&mut acct, read_not_stored(job), plan.total);
        let text = strip_md(acct.join(" ").trim_start_matches("> ")).replace("> ", " ");
        h.push_str(&format!("<p class=\"petit\">{}</p>", e(text.trim())));
    }
    h.push_str("</section>");
    page::resiste(&mut h, &p);

    // ----- LIMITES (trous de couverture) : d'abord par module, puis une par une -----
    h.push_str("<section id=\"gaps\"><h2>Limites de cet audit</h2>");
    h.push_str(page::PORTEE);
    if buckets.unverified.is_empty() {
        h.push_str("<p>Aucun module n'a échoué à s'exécuter : la couverture annoncée par le plan a été effectivement tentée.</p>");
    } else {
        let mut lines: Vec<String> = Vec::new();
        view::render_unverified(&mut lines, &finding_rows, &buckets.unverified);
        let rows: Vec<Vec<String>> = lines.iter().filter(|l| l.starts_with("| `"))
            .map(|l| l.trim_matches('|').split('|').map(|c| c.trim().to_string()).collect::<Vec<_>>())
            .filter(|c| c.len() == 4)
            .map(|c| vec![page::code(c[0].trim_matches('`')), e(&c[1]), e(&strip_md(&c[2])), e(&strip_md(&c[3]))])
            .collect();
        page::table(&mut h, &["Module", "#Occurrences", "Cibles", "Raison"], &rows);
        page::manques(&mut h, &p);
    }
    h.push_str("</section>");

    // ----- TRANSPARENCE ROE (anti-masquage) -----
    h.push_str("<section id=\"roe\"><h2>Actions exécutées, simulées ou refusées</h2>\
<p>Chaque action est soumise à des règles d'engagement avant d'être lancée.</p>");
    let geti = |k: &str| job.get(k).and_then(|v| v.as_i64()).unwrap_or(0).to_string();
    page::table(&mut h, &["Décision", "#Actions"], &[
        vec!["Exécutées".into(), geti("fired")],
        vec!["Simulées, sans envoi".into(), geti("dry_run")],
        vec!["Refusées par les règles d'engagement".into(), geti("vetoed")],
        vec!["En erreur ou ignorées".into(), geti("errors")],
    ]);
    let verdicts = read_nonfire_verdicts(store, run_id);
    if !verdicts.is_empty() {
        let rows: Vec<Vec<String>> = verdicts.iter().map(|(verdict, kind, target, reasons)| vec![
            e(match verdict.as_str() { "DRY_RUN" => "Simulée", "VETO" => "Refusée", v => v }),
            page::code(kind), e(target), e(reasons),
        ]).collect();
        page::table(&mut h, &["Décision", "Module", "Cible", "Raison"], &rows);
    }
    if let Some(gaps) = job.get("coverage_gaps").and_then(|g| g.as_object()).filter(|g| !g.is_empty()) {
        h.push_str("<h3>Classes de faille jamais tentées</h3><ul>");
        for (tgt, miss) in gaps {
            let list = miss.as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_else(|| miss.to_string());
            h.push_str(&format!("<li>{} : {}</li>", page::code(tgt), e(&list)));
        }
        h.push_str("</ul>");
    }
    if let Some(skipped) = job.get("skipped_budget").and_then(|s| s.as_array()).filter(|s| !s.is_empty()) {
        h.push_str("<h3>Reportées faute de budget</h3><ul>");
        for a in skipped {
            h.push_str(&format!("<li>{}</li>", e(&cell_string(a))));
        }
        h.push_str("</ul>");
    }
    h.push_str("</section>");

    // ----- COUVERTURE PURPLE (si mesurée / fail-open lisible) -----
    if let Some(p) = purple {
        render_purple_section_html(&mut h, p);
    }

    // ----- ANNEXE chaîne de custody -----
    page::journal(&mut h, &page::Journal {
        path: &custody.path, entries: custody.entries as i64, alg: &custody.alg, head: &custody.head,
        chain_ok: custody.chain_ok, why: &custody.why, pubkey: &custody.pubkey,
        acteur: if custody.high_impact { format!("{} (actions à fort impact autorisées pour cet essai)", custody.actor) }
            else { custody.actor.clone() },
    });
    h.push_str("</body></html>");
    h
}

/// '—' si vide, sinon la chaîne telle quelle (pour l'affichage des champs taxonomie).
pub(crate) fn dash_or(s: &str) -> &str {
    if s.is_empty() { "—" } else { s }
}

/// Lit les verdicts non-FIRE (DRY_RUN/VETO) d'un run, raisons aplaties en une chaîne lisible.
pub(crate) fn read_nonfire_verdicts(store: &crate::store::Store, run_id: &str) -> Vec<(String, String, String, String)> {
    // LENIENT (query_lax) : prepare échoué -> vec vide, ligne malformée ignorée (idem query_map+filter_map).
    store.query_lax(
        "SELECT verdict,kind,target,reasons FROM roe_decision WHERE run_id=? AND verdict<>'FIRE' ORDER BY id",
        &crate::sql_params![run_id],
        |r| {
            let reasons_raw = r.get_opt_str(3)?.unwrap_or_default();
            let reasons = serde_json::from_str::<Value>(&reasons_raw).ok()
                .and_then(|v| v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>().join(" ; ")))
                .unwrap_or(reasons_raw);
            Ok((
                r.get_opt_str(0)?.unwrap_or_default(),
                r.get_opt_str(1)?.unwrap_or_default(),
                r.get_opt_str(2)?.unwrap_or_default(),
                reasons,
            ))
        },
    )
    .unwrap_or_default()
}

/// Section HTML « Détection par la supervision » — miroir HTML de render_purple_section.
/// FAIL-OPEN LISIBLE : si Plume injoignable, on l'indique et on n'invente aucune couverture.
pub(crate) fn render_purple_section_html(h: &mut String, p: &Value) {
    h.push_str("<section id=\"purple\"><h2>Détection par la supervision</h2>");
    if !p.get("plume_reachable").and_then(|v| v.as_bool()).unwrap_or(false) {
        // AUTONOME (standalone) : aucune source configurée -> état NORMAL (Forge n'en DÉPEND pas), pas une panne.
        if p.get("source_configured").and_then(|v| v.as_bool()) == Some(false) {
            h.push_str("<p>Aucune source de détection n'était configurée, Forge a fonctionné en autonome. Ce rapport \
ne dit donc pas si ces attaques auraient été détectées.</p></section>");
            return;
        }
        let why = p.get("error").and_then(|v| v.as_str()).unwrap_or("source de détection injoignable");
        h.push_str(&format!("<p>La détection n'a pas pu être mesurée : {}. Aucune couverture n'est supposée.</p></section>", html_escape(why)));
        return;
    }
    page::detection(h, p);
    let rate = p.get("detection_rate").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let secs = |v: Option<String>| v.unwrap_or_else(|| "non mesuré".into());
    page::fiche(h, &[
        ("Taux de détection", format!("{:.0} %, détections exactes uniquement", rate * 100.0), false),
        ("Délai moyen", secs(p.get("mttd_avg_secs").and_then(|v| v.as_f64()).map(|m| format!("{m:.0} s"))), false),
        ("Délai maximal", secs(p.get("mttd_max_secs").and_then(|v| v.as_i64()).map(|m| format!("{m} s"))), false),
    ]);
    h.push_str("</section>");
}

/// Section markdown « Couverture détection (purple) » du rapport : detected / missed / MTTD.
/// FAIL-OPEN LISIBLE : si `plume_reachable=false`, on l'indique explicitement et on n'affiche
/// AUCUN détecté/parent-approx/raté (cohérent avec l'endpoint — un SOC muet n'est jamais « tout détecté »).
pub(crate) fn render_purple_section(out: &mut Vec<String>, p: &Value) {
    out.push("## Couverture détection (purple)".into());
    out.push(String::new());
    let reachable = p.get("plume_reachable").and_then(|v| v.as_bool()).unwrap_or(false);
    if !reachable {
        // AUTONOME (standalone) : aucune source de détection configurée -> état NORMAL et attendu (Forge
        // ne DÉPEND d'aucune source ; Plume/SIEM/IDS ne sont qu'un enrichissement optionnel), PAS une anomalie.
        if p.get("source_configured").and_then(|v| v.as_bool()) == Some(false) {
            out.push("_Aucune source de détection configurée — Forge fonctionne en autonome (standalone). \
Connectez une source (Plume / CrowdSec / FortiGate / Elastic / fichier…) pour activer la boucle purple. \
Aucune couverture n'est inventée._".into());
            out.push(String::new());
            return;
        }
        let why = p.get("error").and_then(|v| v.as_str()).unwrap_or("source de détection injoignable");
        out.push(format!("_Mesure indisponible (fail-open) : {why}. Aucune couverture inventée._"));
        out.push(String::new());
        return;
    }
    let fired = p.get("techniques_fired").and_then(|v| v.as_i64()).unwrap_or(0);
    let detected = p.get("techniques_detected").and_then(|v| v.as_i64()).unwrap_or(0);
    let approx = p.get("techniques_parent_approx").and_then(|v| v.as_i64()).unwrap_or(0);
    let missed = p.get("techniques_missed").and_then(|v| v.as_i64()).unwrap_or(0);
    let rate = p.get("detection_rate").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let mttd_avg = p.get("mttd_avg_secs").and_then(|v| v.as_f64());
    let mttd_max = p.get("mttd_max_secs").and_then(|v| v.as_i64());
    out.push(format!("- **Techniques tirées (red)** : {fired}"));
    out.push(format!("- **Détectées EXACTEMENT par le SOC (blue)** : {detected}  ·  **Taux de détection** : {:.0}%", rate * 100.0));
    // Le parent-approx est rendu SÉPARÉMENT et JAMAIS fondu dans le taux : une règle parente
    // générique ne prouve pas la détection de la sous-technique tirée.
    out.push(format!("- **Couverture parente approximative (non comptée dans le taux)** : {approx}"));
    out.push(format!("- **Trous de détection (missed)** : {missed}"));
    out.push(format!(
        "- **MTTD moyen** : {}  ·  **MTTD max** : {}  _(échantillonné sur les détections EXACTES uniquement)_",
        mttd_avg.map(|m| format!("{m:.0}s")).unwrap_or_else(|| "—".into()),
        mttd_max.map(|m| format!("{m}s")).unwrap_or_else(|| "—".into()),
    ));
    out.push(String::new());
    // détail des trous de détection (priorité blue-team : ce que le SOC n'a PAS vu).
    if let Some(arr) = p.get("missed").and_then(|v| v.as_array()) {
        if !arr.is_empty() {
            out.push("**Techniques NON détectées (trous SOC)**".into());
            for m in arr {
                let mitre = m.get("mitre").and_then(|v| v.as_str()).unwrap_or("?");
                let fires = m.get("fires").and_then(|v| v.as_i64()).unwrap_or(0);
                out.push(format!("- `{mitre}` (tirée {fires}×) — aucune alerte SOC"));
            }
            out.push(String::new());
        }
    }
    // ANGLES MORTS NOMMÉS — sous-technique tirée, seule la parente est couverte. C'est le livrable :
    // « tu as tiré T1110.001, tu n'as que des règles T1110 génériques ». Rendu AVANT les détections
    // pour rester une section d'ACTION blue-team, pas une note de bas de page.
    if let Some(arr) = p.get("parent_approx").and_then(|v| v.as_array()) {
        if !arr.is_empty() {
            out.push("**Couverture parente approximative (angle mort — NON comptée comme détectée)**".into());
            for a in arr {
                let mitre = a.get("mitre").and_then(|v| v.as_str()).unwrap_or("?");
                let parent = a.get("parent").and_then(|v| v.as_str()).unwrap_or("?");
                let fires = a.get("fires").and_then(|v| v.as_i64()).unwrap_or(0);
                let pc = a.get("parent_alert_count").and_then(|v| v.as_i64()).unwrap_or(0);
                out.push(format!(
                    "- `{mitre}` (tirée {fires}×) — aucune règle sur CETTE sous-technique ; seule la parente `{parent}` alerte ({pc} alerte(s)). Une règle parente générique ne prouve pas la couverture de ce vecteur : à confirmer ou à combler."
                ));
            }
            out.push(String::new());
        }
    }
    // détail des détections EXACTES (avec MTTD par technique).
    if let Some(arr) = p.get("detected").and_then(|v| v.as_array()) {
        if !arr.is_empty() {
            out.push("**Techniques détectées EXACTEMENT (avec MTTD)**".into());
            for d in arr {
                let mitre = d.get("mitre").and_then(|v| v.as_str()).unwrap_or("?");
                let alert_count = d.get("alert_count").and_then(|v| v.as_i64()).unwrap_or(0);
                let mttd = d.get("mttd_secs").and_then(|v| v.as_i64());
                out.push(format!(
                    "- `{mitre}` — {alert_count} alerte(s), MTTD {}",
                    mttd.map(|m| format!("{m}s")).unwrap_or_else(|| "—".into()),
                ));
            }
            out.push(String::new());
        }
    }
}
