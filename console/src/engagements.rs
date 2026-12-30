// SPDX-License-Identifier: AGPL-3.0-or-later
//! Forge console — SOUS-SYSTÈME ENGAGEMENT (objet de 1re classe) extrait de main.rs (PURE MOVE). Regroupe
//! le CRUD gouverné + audité des engagements et la RÉSOLUTION de scope/engagement partagée par le run flow
//! et les vues : le pré-filtre de scope serveur (`host_in_server_scope`/`host_in_scope_list`, fonction PURE
//! fail-closed), la résolution de l'engagement CIBLE d'un run (`resolve_engagement`), de la LECTURE
//! (`resolve_view_engagement_id`) et d'une MUTATION par-engagement (`resolve_mutation_engagement_id`), la
//! dérivation SERVEUR du ledger dédié (`derive_engagement_ledger_path`, anti write-anywhere), la validation
//! PURE du scope (`validate_engagement_scope`), la sérialisation de la liste (`engagement_list_json`) et les
//! handlers HTTP `engagements_list` (GET /api/engagements), `engagements_create` (POST /api/engagements) et
//! `engagements_update` (POST /api/engagements/:id) avec leurs cœurs `engagement_do_update`/
//! `engagement_do_delete`.
//!
//! Les structs d'ÉTAT (App / Engagement) RESTENT à la racine de crate (stage `state`) et sont référencées
//! via `crate::*`. Réutilise App + les helpers de la racine (`load_engagement`/`attribution_login`/
//! `check_operator`/`operator_denied`/`check_admin`/`admin_denied`/`append_console_ledger`/
//! `append_run_ledger_path`/`ledger_append_standalone`/`valid_engagement_name`/`valid_scope_entry`/
//! `technique_selection_key`/`workflows_key`/`tenancy`/`compliance` …) via `use crate::*`, et est re-exporté
//! à la racine par `pub(crate) use crate::engagements::*` — les routes de build_router
//! (`get(engagements_list).post(engagements_create)`, `post(engagements_update)`), les appelants
//! inter-modules (`crate::resolve_view_engagement_id`, `crate::resolve_mutation_engagement_id`,
//! `crate::resolve_engagement`, `crate::host_in_server_scope`, `crate::host_in_scope_list` …) ET les tests
//! inline de main.rs (`super::*`) résolvent donc ces handlers/helpers INCHANGÉS.
use crate::*;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

/// Vrai si l'hôte appartient au scope serveur GLOBAL (App.scope_in, figé au boot). Match littéral exact
/// ou suffixe de domaine (sous-domaine d'une entrée listée). Conservé pour la rétro-compat lecture des
/// App globals (et sa couverture de test dédiée) : le scope-check / dry-plan / run flow utilisent
/// désormais TOUS le scope de l'ENGAGEMENT résolu (host_in_scope_list), jamais ces globals figés.
#[allow(dead_code)] // n'est plus consommé par un handler (scope désormais par-engagement) — gardé pour la parité de test.
pub(crate) fn host_in_server_scope(app: &App, host: &str) -> bool {
    host_in_scope_list(&app.scope_in, host)
}

/// Appartenance d'un host à une liste in_scope ARBITRAIRE (match exact, suffixe de domaine, wildcard
/// `*.`). Fail-closed : liste VIDE => faux (rien n'est lançable). C'est la règle unique partagée par le
/// pré-filtre /api/run (scope de l'ENGAGEMENT résolu — jamais les App globals) et host_in_server_scope
/// (rétro-compat lecture). Fonction PURE (testable sans App).
pub(crate) fn host_in_scope_list(scope_in: &[String], host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if scope_in.is_empty() {
        return false; // fail-closed : scope vide => rien n'est lançable
    }
    scope_in.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        let p = p.strip_prefix("*.").unwrap_or(&p);
        h == p || h.ends_with(&format!(".{p}"))
    })
}

/// Résout l'engagement CIBLE d'un run. `requested` (corps/query `engagement_id`) => cet engagement
/// précis (erreur si introuvable). Absent => l'engagement ACTIF le plus ancien (status='active'),
/// sinon le plus ancien tout court (rétro-compat : engagement #1). C'est CET engagement (son scope,
/// son mode, son ledger) que le run flow consomme — JAMAIS les App globals (qui restent seulement les
/// défauts de l'engagement #1 pour la rétro-compat). Verrouille et libère son propre lock DB.
pub(crate) fn resolve_engagement(app: &App, headers: &HeaderMap, requested: Option<i64>) -> Result<Engagement, String> {
    // ADVANCED (flag-gated) : un run ne peut cibler QUE un engagement d'un tenant accordé (fail-closed —
    // resolve avant tout spawn). Les checks tenant verrouillent/relâchent leur propre lock DB, on ne les
    // appelle donc PAS en tenant `app.db()`. Community => branche historique EXACTE (byte-identique).
    if tenancy::enabled(app) {
        let id = tenancy::run_engagement_id(app, headers, requested)?;
        let store = app.store();
        return load_engagement(&store, id).ok_or_else(|| format!("engagement {id} introuvable"));
    }
    let store = app.store();
    let id = match requested {
        Some(id) => id,
        None => store
            .query_row(
                "SELECT id FROM engagement WHERE status='active' ORDER BY id LIMIT 1",
                &[],
                |r| r.get_i64(0),
            )
            .or_else(|_| {
                store.query_row("SELECT id FROM engagement ORDER BY id LIMIT 1", &[], |r| r.get_i64(0))
            })
            .map_err(|_| "aucun engagement provisionné".to_string())?,
    };
    let engagement = load_engagement(&store, id);
    drop(store); // release DB lock after the last read; only response shaping (ok_or_else) remains
    engagement.ok_or_else(|| format!("engagement {id} introuvable"))
}

// =====================================================================================
// ENGAGEMENT — sélecteur d'engagement ACTIF (lecture) + CRUD gouverné (objet de 1re classe).
//
// « Engagement actif » : mécanisme le plus simple et sans état serveur — les endpoints LECTURE/écriture
// acceptent `?engagement=<id>` ; à défaut, l'engagement ACTIF le plus récent. Le SPA persiste l'id côté
// client (localStorage) et l'ajoute à CHAQUE requête. Les vues (findings/runrecords/roe/ledger/coverage/
// runs) FILTRENT strictement sur cet id -> un engagement ne voit JAMAIS les données d'un autre.
//
// CRUD : create/edit = OPÉRATEUR (fail-closed) ; archive/delete = ADMIN (fail-closed). Chaque mutation
// est ATTRIBUÉE + LEDGERISÉE (`console.engagement.*`). Chaque engagement reçoit SON ledger_path DÉDIÉ
// (dérivé côté serveur — jamais un chemin fourni par le client : anti write-anywhere). GARDE-FOU
// fail-closed : on ne peut ni archiver ni supprimer le DERNIER engagement actif (il faut toujours un
// espace de travail actif) ; l'engagement par défaut #1 (ancre rétro-compat) n'est jamais supprimable.
// =====================================================================================

/// Résout l'engagement CIBLE d'une LECTURE (vue/liste) depuis le query `?engagement=<id>`. Présent et
/// entier => cet id TEL QUEL (même s'il n'existe pas : la vue filtre dessus et renvoie du VIDE —
/// fail-closed, un id inconnu ne montre JAMAIS les données d'un autre engagement). Absent/malformé =>
/// engagement ACTIF le plus récent (status='active', ORDER BY id DESC), sinon le plus récent tout court,
/// sinon 1 (rétro-compat mono-engagement). Verrouille et libère son propre lock DB (ne pas appeler en
/// tenant déjà `app.db()`).
pub(crate) fn resolve_view_engagement_id(app: &App, headers: &HeaderMap, q: &HashMap<String, String>) -> i64 {
    // ADVANCED (flag-gated) : résolution TENANT-AWARE fail-closed — un engagement d'un tenant non
    // accordé résout vers NO_ENGAGEMENT (zéro ligne). Community => branche historique EXACTE (byte-identique).
    if tenancy::enabled(app) {
        let requested = q.get("engagement").and_then(|s| s.trim().parse::<i64>().ok());
        return tenancy::view_engagement_id(app, headers, requested);
    }
    if let Some(id) = q.get("engagement").and_then(|s| s.trim().parse::<i64>().ok()) {
        return id;
    }
    let store = app.store();
    store.query_row("SELECT id FROM engagement WHERE status='active' ORDER BY id DESC LIMIT 1", &[], |r| r.get_i64(0))
        .or_else(|_| store.query_row("SELECT id FROM engagement ORDER BY id DESC LIMIT 1", &[], |r| r.get_i64(0)))
        .unwrap_or(1)
}

/// Résout l'engagement d'une MUTATION par-engagement (sélection de techniques / workflows). Priorité :
/// query `?engagement=` > body `engagement_id` > défaut (resolve_view_engagement_id). Un id EXPLICITE
/// doit EXISTER (fail-closed : on n'écrit jamais une config pour un engagement fantôme). Sans id explicite
/// on retombe sur le défaut (jamais d'erreur) — rétro-compat mono-engagement.
pub(crate) fn resolve_mutation_engagement_id(app: &App, headers: &HeaderMap, q: &HashMap<String, String>, body: &Value) -> Result<i64, String> {
    match q.get("engagement").and_then(|s| s.trim().parse::<i64>().ok())
        .or_else(|| body.get("engagement_id").and_then(|v| v.as_i64())) {
        Some(id) => {
            let exists = { let store = app.store(); store.query_row("SELECT 1 FROM engagement WHERE id=?", &crate::sql_params![id], |_| Ok(())).is_ok() };
            if !exists {
                return Err(format!("engagement {id} introuvable"));
            }
            // ADVANCED (flag-gated) fail-closed : on n'écrit JAMAIS une config par-engagement pour un
            // engagement d'un tenant NON accordé — message identique à « introuvable » (pas de fuite
            // d'existence). No-op en community (engagement_visible => true).
            if tenancy::enabled(app) && !tenancy::engagement_visible(app, headers, id) {
                return Err(format!("engagement {id} introuvable"));
            }
            Ok(id)
        }
        None => {
            let eid = resolve_view_engagement_id(app, headers, q);
            // ADVANCED : aucun engagement accordé => refus (fail-closed) plutôt que d'écrire sur #1.
            if tenancy::enabled(app) && eid == tenancy::NO_ENGAGEMENT {
                return Err("aucun engagement accessible (aucun tenant accordé)".into());
            }
            Ok(eid)
        }
    }
}

/// Dérive le ledger_path DÉDIÉ d'un NOUVEL engagement (jamais fourni par le client — anti write-anywhere) :
/// fichier `engagement-<id>.jsonl` FRÈRE du ledger console (App.ledger_path). Ledger console au chemin nu
/// ou vide => chemin relatif `engagement-<id>.jsonl`.
///
/// ADVANCED (flag-gated) : le ledger est GROUPÉ par tenant (`tenant-<tid>/engagement-<id>.jsonl`) via
/// tenancy::scoped_engagement_ledger_path. Community (flag OFF) => tenancy renvoie None et on garde le
/// chemin PLAT historique (byte-identique). La signature Ed25519 par-ledger (.ed25519 frère) est inchangée.
pub(crate) fn derive_engagement_ledger_path(app: &App, id: i64, tenant_id: i64) -> String {
    if let Some(scoped) = tenancy::scoped_engagement_ledger_path(app, app.ledger_path.as_str(), id, tenant_id) {
        return scoped;
    }
    let base = app.ledger_path.as_str();
    if base.is_empty() {
        return format!("engagement-{id}.jsonl");
    }
    match std::path::Path::new(base).parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => dir.join(format!("engagement-{id}.jsonl")).to_string_lossy().into_owned(),
        None => format!("engagement-{id}.jsonl"),
    }
}

/// Plus grand id d'engagement déjà porté par un ledger, supprimé ou non (réglage interne).
const ENGAGEMENT_ID_FLOOR: &str = "engagement.id_floor";

fn engagement_id_floor(store: &crate::store::Store) -> i64 {
    crate::settings_get_store(store, ENGAGEMENT_ID_FLOOR).and_then(|v| v.parse().ok()).unwrap_or(0)
}

/// Au démarrage : retient les ids des ledgers dédiés présents sur disque, pour les engagements supprimés
/// avant que `ENGAGEMENT_ID_FLOOR` n'existe.
pub(crate) fn seed_engagement_id_floor(app: &App) {
    let dir = match std::path::Path::new(app.ledger_path.as_str()).parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    let names = |d: &std::path::Path| -> Vec<std::path::PathBuf> {
        std::fs::read_dir(d).map(|es| es.flatten().map(|e| e.path()).collect()).unwrap_or_default()
    };
    let file_name = |p: &std::path::Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut files = names(&dir);
    for sub in files.clone() {
        if file_name(&sub).starts_with("tenant-") {
            files.extend(names(&sub));
        }
    }
    let seen = files.iter()
        .filter_map(|p| file_name(p).strip_prefix("engagement-")?.strip_suffix(".jsonl")?.parse::<i64>().ok())
        .max()
        .unwrap_or(0);
    let store = app.store();
    if seen > engagement_id_floor(&store) {
        let _ = crate::settings_set_store(&store, ENGAGEMENT_ID_FLOOR, &seen.to_string());
    }
}

/// Id définitif d'un engagement tout juste inséré. SQLite redonne l'id d'un engagement supprimé, or le
/// ledger de celui-ci RESTE sur disque : le nouvel engagement écrirait dans la piste d'audit d'un autre
/// client et la relirait. Un id sous `ENGAGEMENT_ID_FLOOR` est donc remplacé par le suivant.
fn never_reused_id(store: &crate::store::Store, id: i64) -> crate::store::StoreResult<i64> {
    let floor = engagement_id_floor(store);
    if id > floor {
        return Ok(id);
    }
    store.execute("UPDATE engagement SET id=? WHERE id=?", &crate::sql_params![floor + 1, id])?;
    crate::schema::advance_pg_identity_sequences(store);
    Ok(floor + 1)
}

/// Valide/canonicalise le scope d'un engagement depuis un objet `{mode?, in_scope?, out_scope?}`.
/// mode ∈ {white,grey,black} (défaut grey). in_scope/out_scope = tableaux (≤256) de motifs bornés.
/// Renvoie (scope_json canonique, mode). Fonction PURE (aucune I/O).
///
/// `field_key` = passphrase de CHIFFREMENT DE CHAMP (cf. `field_crypto`), passée EXPLICITEMENT plutôt
/// que lue de l'environnement ici : c'est CETTE fonction qui produit la chaîne `scope_json` PERSISTÉE,
/// donc le seul goulot par lequel du matériel d'authentification peut atteindre le disque. Sceller ICI
/// rend structurellement IMPOSSIBLE d'écrire un credential en clair par un chemin oublié — et le
/// paramètre explicite fait qu'un nouvel appelant ne peut pas « oublier » la question.
/// FAIL-CLOSED : matériel en clair + `field_key = None` => `Err(field_crypto::ERR_KEY_MISSING)` (les
/// handlers le traduisent en 503, pas en 400 : c'est un défaut de configuration SERVEUR).
pub(crate) fn validate_engagement_scope(v: &Value, field_key: Option<&str>) -> Result<(String, String), String> {
    if !v.is_object() {
        return Err("scope_json attendu : objet {mode?, in_scope?, out_scope?}".into());
    }
    let mode = match v.get("mode") {
        None | Some(Value::Null) => "grey".to_string(),
        Some(Value::String(s)) => {
            if !matches!(s.as_str(), "white" | "grey" | "black") {
                return Err(format!("mode '{s}' invalide (white|grey|black)"));
            }
            s.clone()
        }
        Some(_) => return Err("mode doit être une chaîne".into()),
    };
    fn arr(v: &Value, key: &str) -> Result<Vec<String>, String> {
        match v.get(key) {
            None | Some(Value::Null) => Ok(vec![]),
            Some(Value::Array(a)) => {
                if a.len() > 256 {
                    return Err(format!("{key} trop volumineux (>256 entrées)"));
                }
                let mut out = Vec::new();
                for (i, e) in a.iter().enumerate() {
                    let s = e.as_str().ok_or_else(|| format!("{key}[{i}] : chaîne attendue"))?;
                    let s = s.trim();
                    if !valid_scope_entry(s) {
                        return Err(format!("{key}[{i}] : entrée '{s}' mal formée (host/CIDR/wildcard)"));
                    }
                    out.push(s.to_string());
                }
                Ok(out)
            }
            Some(_) => Err(format!("{key} doit être un tableau de chaînes")),
        }
    }
    let in_scope = arr(v, "in_scope")?;
    let out_scope = arr(v, "out_scope")?;
    // CONTEXTE D'AUTHENTIFICATION PAR-ENGAGEMENT (R5b) — bloc OPTIONNEL `auth` {accounts, idor_targets}
    // VALIDÉ + canonicalisé puis PRÉSERVÉ dans le scope_json (sans quoi il serait silencieusement écrasé
    // par cette canonicalisation, et l'éditeur structuré n'aurait aucun effet). ABSENT/VIDE => `None` =>
    // on retombe EXACTEMENT sur l'expression historique (BYTE-IDENTIQUE : aucun champ `auth` ajouté),
    // pour qu'un engagement sans auth reste un no-op strict. `Session.from_scope` côté moteur lit ce bloc.
    let auth = validate_auth_block(v.get("auth"))?;
    // CHIFFREMENT AU REPOS — le matériel d'auth (bearer/cookies/valeurs d'en-tête) est SCELLÉ ici, juste
    // avant de devenir la chaîne persistée. Idempotent : le matériel repris d'un bloc STOCKÉ (fusion
    // anti-effacement) est déjà enveloppé et n'est pas re-chiffré. Un bloc sans matériel (cibles seules)
    // n'exige AUCUNE clé -> no-op strict pour qui n'arme pas de contexte auth.
    let auth = match auth {
        None => None,
        Some(a) => Some(crate::field_crypto::seal_auth_block(&a, field_key)?),
    };
    let canonical = match auth {
        None => json!({"mode": mode, "in_scope": in_scope, "out_scope": out_scope}).to_string(),
        Some(a) => json!({"mode": mode, "in_scope": in_scope, "out_scope": out_scope, "auth": a}).to_string(),
    };
    Ok((canonical, mode))
}

/// Valide + canonicalise le bloc OPTIONNEL `auth` d'un scope_json (R5b). Forme acceptée :
///   auth: { accounts: [ {label, headers?{k:v}, cookies?{k:v}|"a=b; c=d", bearer?} … ],
///           idor_targets: [ {url, owner?, marker?} … ] }
/// PUR (aucune I/O). Renvoie :
///   - `Ok(None)`               : absent/null OU ne porte NI compte exploitable NI cible (=> omis du
///                                scope_json => no-op byte-identique) ;
///   - `Ok(Some(canonical))`    : objet `{accounts:[…], idor_targets:[…]}` canonique, les VALEURS
///                                (label/headers/cookies/bearer/url/owner/marker) préservées VERBATIM
///                                (round-trip lossless) — bornées mais jamais altérées ;
///   - `Err(why)`               : forme invalide (400 en amont).
/// Un compte SANS matériel d'auth (ni headers, ni cookies, ni bearer) est DROPPÉ (miroir de
/// `AuthAccount.is_empty` côté moteur : il n'aide en rien). Fail-closed : aucune valeur secrète n'est
/// journalisée ici (fonction pure) ; la rédaction des secrets dans les findings/ledger vit dans le moteur.
pub(crate) fn validate_auth_block(v: Option<&Value>) -> Result<Option<Value>, String> {
    let v = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(x) => x,
    };
    if !v.is_object() {
        return Err("auth doit être un objet {accounts?, idor_targets?}".into());
    }
    // borne de chaîne partagée : rejette les valeurs déraisonnables (anti-abus), sans altérer le contenu.
    fn bounded_str(v: &Value, ctx: &str, max: usize) -> Result<String, String> {
        let s = v.as_str().ok_or_else(|| format!("{ctx} : chaîne attendue"))?;
        if s.len() > max {
            return Err(format!("{ctx} : trop long (>{max} octets)"));
        }
        Ok(s.to_string())
    }
    // dict {clef:chaîne} borné (headers / cookies objet) — préservé verbatim.
    fn str_map(v: &Value, ctx: &str) -> Result<serde_json::Map<String, Value>, String> {
        let o = v.as_object().ok_or_else(|| format!("{ctx} : objet {{clef:valeur}} attendu"))?;
        if o.len() > 64 {
            return Err(format!("{ctx} : trop d'entrées (>64)"));
        }
        let mut out = serde_json::Map::new();
        for (k, val) in o {
            if k.is_empty() || k.len() > 256 {
                return Err(format!("{ctx} : clef invalide (1..256)"));
            }
            out.insert(k.clone(), json!(bounded_str(val, &format!("{ctx}[{k}]"), 8192)?));
        }
        Ok(out)
    }
    // --- accounts ---
    let mut accounts: Vec<Value> = Vec::new();
    match v.get("accounts") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) => {
            if a.len() > 64 {
                return Err("accounts : trop d'entrées (>64)".into());
            }
            for (i, e) in a.iter().enumerate() {
                let o = e.as_object().ok_or_else(|| format!("accounts[{i}] : objet attendu"))?;
                let label = match o.get("label") {
                    None | Some(Value::Null) => String::new(),
                    Some(x) => bounded_str(x, &format!("accounts[{i}].label"), 256)?,
                };
                let mut acc = serde_json::Map::new();
                acc.insert("label".into(), json!(label));
                // ÉCHÉANCE (`exp`, epoch s) — champ NON SECRET posé par le SCELLEMENT
                // (`field_crypto::stamp_auth_expiry`), préservé ici pour que la forme canonique
                // fasse un aller-retour SANS PERTE : sans cette ligne, le tampon d'un compte dont le
                // matériel est resté scellé (édition « garder l'existant ») serait effacé à chaque
                // sauvegarde et l'avertissement de péremption disparaîtrait en silence. Une valeur
                // fournie par un client n'a AUCUNE autorité : dès qu'un matériel EN CLAIR accompagne
                // le compte, le scellement RECALCULE (ou retire) ce champ. N'entre PAS dans
                // `has_material` : un compte réduit à un `exp` reste un compte vide, donc droppé.
                if let Some(e) = o.get("exp").and_then(Value::as_i64) {
                    acc.insert("exp".into(), json!(e));
                }
                let mut has_material = false;
                if let Some(h) = o.get("headers").filter(|x| !x.is_null()) {
                    let m = str_map(h, &format!("accounts[{i}].headers"))?;
                    if !m.is_empty() { acc.insert("headers".into(), Value::Object(m)); has_material = true; }
                }
                if let Some(c) = o.get("cookies").filter(|x| !x.is_null()) {
                    // cookies : objet {k:v} OU chaîne 'a=b; c=d' (les deux acceptés par le moteur) — préservé tel quel.
                    let cv = if c.is_string() {
                        let s = bounded_str(c, &format!("accounts[{i}].cookies"), 8192)?;
                        if s.trim().is_empty() { None } else { Some(json!(s)) }
                    } else {
                        let m = str_map(c, &format!("accounts[{i}].cookies"))?;
                        if m.is_empty() { None } else { Some(Value::Object(m)) }
                    };
                    if let Some(cv) = cv { acc.insert("cookies".into(), cv); has_material = true; }
                }
                if let Some(b) = o.get("bearer").filter(|x| !x.is_null()) {
                    let s = bounded_str(b, &format!("accounts[{i}].bearer"), 8192)?;
                    if !s.trim().is_empty() { acc.insert("bearer".into(), json!(s)); has_material = true; }
                }
                // un compte SANS matériel d'auth est DROPPÉ (il n'aide en rien — miroir moteur).
                if has_material {
                    accounts.push(Value::Object(acc));
                }
            }
        }
        Some(_) => return Err("accounts : tableau attendu".into()),
    }
    // --- idor_targets ---
    let mut targets: Vec<Value> = Vec::new();
    match v.get("idor_targets") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) => {
            if a.len() > 256 {
                return Err("idor_targets : trop d'entrées (>256)".into());
            }
            for (i, e) in a.iter().enumerate() {
                let o = e.as_object().ok_or_else(|| format!("idor_targets[{i}] : objet attendu"))?;
                let url = match o.get("url") {
                    Some(x) if !x.is_null() => bounded_str(x, &format!("idor_targets[{i}].url"), 2048)?,
                    _ => return Err(format!("idor_targets[{i}] : `url` requis")),
                };
                if url.trim().is_empty() {
                    return Err(format!("idor_targets[{i}] : `url` vide"));
                }
                let owner = match o.get("owner") {
                    None | Some(Value::Null) => String::new(),
                    Some(x) => bounded_str(x, &format!("idor_targets[{i}].owner"), 256)?,
                };
                let marker = match o.get("marker") {
                    None | Some(Value::Null) => String::new(),
                    Some(x) => bounded_str(x, &format!("idor_targets[{i}].marker"), 1024)?,
                };
                targets.push(json!({"url": url, "owner": owner, "marker": marker}));
            }
        }
        Some(_) => return Err("idor_targets : tableau attendu".into()),
    }
    // rien d'exploitable (aucun compte, aucune cible) => OMIS => no-op byte-identique (comme le moteur INERTE).
    if accounts.is_empty() && targets.is_empty() {
        return Ok(None);
    }
    Ok(Some(json!({"accounts": accounts, "idor_targets": targets})))
}

/// Vrai si un champ de MATÉRIEL d'auth (`headers`/`cookies`/`bearer`) est ABSENT au sens de la fusion :
/// clé absente, `null`, chaîne vide/blanche, ou objet vide. C'est CE prédicat qui décide si la valeur
/// STOCKÉE doit être reprise (l'opérateur n'a rien ressaisi) ou si la nouvelle valeur prime. PUR.
fn auth_material_missing(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(Value::Object(m)) => m.is_empty(),
        Some(_) => true, // type inattendu -> traité comme absent (validate_auth_block tranchera)
    }
}

/// FUSION du bloc `auth` lors d'une ÉDITION d'engagement (R5b) — ANTI-EFFACEMENT SILENCIEUX.
///
/// Le matériel d'auth n'est JAMAIS re-servi en lecture (cf. `auth_summary_json`) : un client qui fait
/// read-modify-write sur `scope_json` ne PEUT PAS renvoyer les secrets qu'il n'a jamais reçus. Sans
/// fusion, deux gestes ordinaires DÉTRUISAIENT donc le contexte d'authentification en silence :
///   (1) « redéfinir le périmètre » (l'éditeur de scope n'envoie pas de bloc `auth`) effaçait comptes
///       ET cibles -> les oracles de contrôle d'accès retombaient sur « config manquante » ;
///   (2) « corriger un marqueur » (l'éditeur auth renvoie les comptes SANS leurs secrets) supprimait
///       tous les comptes (un compte sans matériel est droppé) -> même effet.
/// Règles (PUR, aucune I/O) :
///   - clé `auth` ABSENTE du scope entrant  => le bloc STOCKÉ est PRÉSERVÉ tel quel (l'appelant ne
///     parle pas d'auth : on ne touche à rien) ;
///   - `auth: null`                          => EFFACEMENT explicite ;
///   - `auth: {…}`                           => autorité de l'appelant, avec reprise par-compte du
///     matériel NON ressaisi quand le compte porte `keep_existing: true` (appariement par `label`,
///     insensible à la casse ; seuls `headers`/`cookies`/`bearer` manquants sont repris). Un bloc
///     vide (`{accounts:[], idor_targets:[]}`) vaut EFFACEMENT (validate_auth_block -> None).
/// `keep_existing` est un marqueur de PROTOCOLE : il n'est jamais persisté (validate_auth_block
/// reconstruit chaque compte à partir des seules clés connues).
pub(crate) fn merge_auth_for_update(stored_scope: &Value, incoming_scope: &Value) -> Result<Option<Value>, String> {
    let stored_auth = stored_scope.get("auth");
    let incoming = match incoming_scope.get("auth") {
        None => return validate_auth_block(stored_auth), // ABSENT => on PRÉSERVE le bloc stocké
        Some(Value::Null) => return Ok(None),            // null explicite => EFFACEMENT
        Some(x) => x,
    };
    let mut merged = incoming.clone();
    if let Some(accs) = merged.get_mut("accounts").and_then(|a| a.as_array_mut()) {
        for acc in accs.iter_mut() {
            let keep = acc.get("keep_existing").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(o) = acc.as_object_mut() {
                o.remove("keep_existing"); // marqueur de protocole — jamais persisté
            }
            if !keep {
                continue;
            }
            let label = acc.get("label").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
            if label.is_empty() {
                continue; // sans label, aucun appariement sûr -> jamais d'héritage croisé de matériel
            }
            let src = stored_auth
                .and_then(|a| a.get("accounts"))
                .and_then(|a| a.as_array())
                .and_then(|a| a.iter().find(|s| {
                    s.get("label").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase() == label
                }));
            let (Some(src), Some(o)) = (src, acc.as_object_mut()) else { continue };
            for k in ["headers", "cookies", "bearer"] {
                if auth_material_missing(o.get(k)) {
                    if let Some(v) = src.get(k).filter(|v| !auth_material_missing(Some(v))) {
                        o.insert(k.to_string(), v.clone());
                    }
                }
            }
            // ÉCHÉANCE : le matériel repris est celui du STOCKÉ, donc son tampon `exp` l'est aussi —
            // il PRIME sur toute valeur envoyée par le client (qui ne peut pas l'avoir recalculée,
            // n'ayant jamais reçu le matériel). Absent côté stocké => on retire : mieux vaut
            // « inconnu » qu'une échéance héritée d'un autre jeton. Si l'appelant fournit en plus du
            // matériel EN CLAIR, le scellement RECALCULERA depuis ce clair et écrasera ce report.
            match src.get("exp").and_then(Value::as_i64) {
                Some(e) => { o.insert("exp".to_string(), json!(e)); }
                None => { o.remove("exp"); }
            }
        }
    }
    validate_auth_block(Some(&merged))
}

/// RÉSUMÉ SÛR du bloc `auth` pour le LEDGER (R5b) — miroir EXACT de `AuthContext.ledger_summary()` côté
/// moteur : QUE les LABELS des comptes + un COMPTEUR de cibles. Aucun secret (jamais un bearer, un
/// cookie ni une valeur d'en-tête) et aucune URL (une URL de cible porte souvent un identifiant de la
/// victime). Sert à attester QU'un contexte d'auth a été armé/lancé, jamais AVEC QUOI. Fonction PURE.
pub(crate) fn auth_ledger_summary(auth: &Value) -> Value {
    let accounts: Vec<Value> = auth
        .get("accounts")
        .and_then(|a| a.as_array())
        .map(|a| a.iter().map(|x| x.get("label").cloned().unwrap_or_else(|| json!(""))).collect())
        .unwrap_or_default();
    let targets = auth.get("idor_targets").and_then(|t| t.as_array()).map_or(0, |t| t.len());
    json!({"accounts": accounts, "idor_targets": targets})
}

/// RÉSUMÉ RÉDIGÉ du bloc `auth` d'un scope_json pour l'éditeur (R5b). Renvoie `None` si aucun bloc auth
/// (=> champ absent du payload, byte-identique à l'historique). Sinon un objet SANS AUCUN secret :
///   { accounts: [ {label, has_headers, header_keys:[…], has_cookies, has_bearer,
///                  expires_at, expired} ],
///     idor_targets: [ {url, owner, marker} ] }
/// Les VALEURS de bearer/cookies/headers ne sont JAMAIS incluses — seuls les NOMS d'en-têtes (non
/// secrets, utiles pour ré-afficher les lignes) + des booléens de présence. url/owner/marker sont de la
/// config non secrète (l'opérateur les a fournis), servis tels quels. Fonction PURE (aucune I/O).
///
/// `expires_at` / `expired` (`now` = horloge de l'appelant, injectée pour garder la fonction PURE et
/// le test DÉTERMINISTE) rendent VISIBLE, AVANT tout lancement, un matériel qui ne s'authentifiera
/// plus. `expires_at: null` = INCONNU (cookie opaque, ou base pas encore re-scellée) : l'absence
/// d'échéance n'est JAMAIS présentée comme une validité — `expired` reste alors `false` et c'est le
/// moteur qui tranchera au tir. Ni l'un ni l'autre n'est un secret (cf. `field_crypto`).
pub(crate) fn auth_summary_json(scope_v: &Value, now: i64) -> Option<Value> {
    let auth = scope_v.get("auth")?.as_object()?;
    let mut accounts: Vec<Value> = Vec::new();
    if let Some(arr) = auth.get("accounts").and_then(|x| x.as_array()) {
        for a in arr {
            let o = match a.as_object() { Some(o) => o, None => continue };
            let header_keys: Vec<Value> = o.get("headers").and_then(|h| h.as_object())
                .map(|m| m.keys().map(|k| json!(k)).collect())
                .unwrap_or_default();
            let has_cookies = o.get("cookies").map(|c| match c {
                Value::String(s) => !s.trim().is_empty(),
                Value::Object(m) => !m.is_empty(),
                _ => false,
            }).unwrap_or(false);
            let has_bearer = o.get("bearer").and_then(|b| b.as_str()).map(|s| !s.trim().is_empty()).unwrap_or(false);
            let expires_at = o.get("exp").and_then(Value::as_i64);
            accounts.push(json!({
                "label": o.get("label").and_then(|x| x.as_str()).unwrap_or(""),
                "has_headers": !header_keys.is_empty(),
                "header_keys": header_keys,
                "has_cookies": has_cookies,
                "has_bearer": has_bearer,
                "expires_at": expires_at,
                "expired": expires_at.is_some_and(|e| e + 60 <= now),
            }));
        }
    }
    let mut targets: Vec<Value> = Vec::new();
    if let Some(arr) = auth.get("idor_targets").and_then(|x| x.as_array()) {
        for t in arr {
            let o = match t.as_object() { Some(o) => o, None => continue };
            targets.push(json!({
                "url": o.get("url").and_then(|x| x.as_str()).unwrap_or(""),
                "owner": o.get("owner").and_then(|x| x.as_str()).unwrap_or(""),
                "marker": o.get("marker").and_then(|x| x.as_str()).unwrap_or(""),
            }));
        }
    }
    if accounts.is_empty() && targets.is_empty() {
        return None;
    }
    // ÉTAT AU REPOS (`sealed` | `plaintext` | `mixed` | `none`) — non secret, calculé SANS la clé. C'est
    // ce qui rend le chiffrement HONNÊTE dans le produit : une base pas encore migrée le DIT (`plaintext`)
    // au lieu de laisser croire que le matériel est protégé. Champ additif, présent UNIQUEMENT quand un
    // bloc auth existe (donc absent du payload d'un engagement sans contexte => byte-identique).
    Some(json!({
        "accounts": accounts,
        "idor_targets": targets,
        "at_rest": crate::field_crypto::at_rest_label(&Value::Object(auth.clone())),
    }))
}

/// Liste des engagements + compteurs agrégés (findings/runs) — aucune donnée d'un autre engagement n'est
/// exposée (juste id/nom/statut/mode/date + compteurs). Lecture pure. Ordre par id.
pub(crate) fn engagement_list_json(app: &App, headers: &HeaderMap) -> Vec<Value> {
    // ADVANCED (flag-gated) : la liste ne montre QUE les engagements des tenants accordés au caller.
    // Community => aucun filtre (WHERE vide) : SQL byte-identique à l'historique. Un grant vide => la
    // clause `e.tenant_id IN (-1)` ne matche rien (fail-closed).
    // ADVANCED : la clause de filtre porte des tenant_ids LIÉS (Params) — plus d'interpolation de valeur.
    let (where_clause, tparams): (String, Vec<crate::store::Param>) = match tenancy::list_filter_sql(app, headers, "e") {
        Some((cond, params)) => (format!(" WHERE {cond}"), params),
        None => (String::new(), Vec::new()),
    };
    // ADVANCED (flag-gated) : n'expose `tenant_id` par engagement QUE sous le flag — le SPA en a besoin
    // pour la hiérarchie tenant → engagement (filtrage du sélecteur par tenant actif). Community => champ
    // ABSENT : le payload reste BYTE-IDENTIQUE à l'historique (aucune fuite de la dimension tenant).
    let expose_tenant = tenancy::enabled(app);
    let store = app.store();
    store.query_lax(&format!(
        "SELECT e.id, e.name, e.status, e.mode, e.created,
                (SELECT COUNT(*) FROM finding f WHERE f.engagement_id=e.id),
                (SELECT COUNT(*) FROM run_job j WHERE j.engagement_id=e.id),
                e.tenant_id, e.classification, e.scope_json, e.allow_private
         FROM engagement e{where_clause} ORDER BY e.id",
    ), &tparams, |r| {
        let tenant_id = r.get_i64(7)?;
        // SCOPE (B4) : le scope réel de l'engagement, DÉCODÉ depuis scope_json, est exposé pour que
        // l'éditeur AFFICHE le scope courant (in/out) au lieu d'un simple placeholder — sans quoi
        // l'opérateur ne peut pas confirmer ce qui est persisté (« l'édition n'a rien enregistré »).
        // Le `mode` renvoyé est le mode EFFECTIF (scope_json.mode prime sur la colonne mode, cohérent
        // avec load_engagement / le run flow) : l'éditeur et le rapport reflètent le MÊME mode.
        let scope_v: Value = serde_json::from_str(&r.get_opt_str(9)?.unwrap_or_default()).unwrap_or_else(|_| json!({}));
        let col_mode = r.get_opt_str(3)?.unwrap_or_else(|| "grey".into());
        let eff_mode = scope_v.get("mode").and_then(|m| m.as_str()).map(String::from).unwrap_or(col_mode);
        let mut o = json!({
            "id": r.get_i64(0)?,
            "name": r.get_opt_str(1)?.unwrap_or_default(),
            "status": r.get_opt_str(2)?.unwrap_or_else(|| "active".into()),
            "mode": eff_mode,
            "created": r.get_opt_str(4)?.unwrap_or_default(),
            "counts": {"findings": r.get_i64(5)?, "runs": r.get_i64(6)?},
            // CLASSIFICATION TLP 2.0 (#15) : label de diffusion de l'engagement (vide = non classifié).
            "classification": r.get_opt_str(8)?.unwrap_or_default(),
            // SCOPE réel (in/out) — une entrée par host, servi tel quel à l'éditeur (B4 : « show the real scope »).
            "in_scope": scope_json_list(&scope_v, "in_scope"),
            "out_scope": scope_json_list(&scope_v, "out_scope"),
            // POLITIQUE RÉSEAU (privé/LAN/loopback) : opt-in PAR ENGAGEMENT (colonne allow_private). L'éditeur
            // affiche/édite la case. Effectif = ceci AND le master global (indiqué séparément côté UI).
            "allow_private": r.get_opt_i64(10)?.unwrap_or(0) != 0,
        });
        // CONTEXTE AUTH (R5b) — RÉSUMÉ RÉDIGÉ pour que l'éditeur structuré ré-affiche la STRUCTURE
        // (labels, quel matériel est défini, cibles idor) SANS jamais renvoyer un secret. Les VALEURS
        // secrètes (bearer/cookies/headers) ne sont JAMAIS exposées ; seuls les NOMS d'en-têtes (non
        // secrets) + des booléens de présence le sont. url/owner/marker (config non secrète) tels quels.
        // Champ ABSENT quand l'engagement n'a pas de bloc auth => payload BYTE-IDENTIQUE à l'historique.
        if let Some(summary) = auth_summary_json(&scope_v, crate::state::now_epoch()) {
            o["auth"] = summary;
        }
        if expose_tenant {
            o["tenant_id"] = json!(tenant_id);
        }
        Ok(o)
    })
    .unwrap_or_default()
}

/// GET /api/engagements — liste + compteurs (viewer). Sert le sélecteur d'engagement du SPA.
/// ADVANCED : restreinte aux tenants accordés (fail-closed) ; community => tous (no-op).
pub(crate) async fn engagements_list(State(app): State<App>, headers: HeaderMap) -> impl IntoResponse {
    Json(json!({"engagements": engagement_list_json(&app, &headers)}))
}

/// POST /api/engagements {name, mode?, scope_json?} — CRÉE un engagement (OPÉRATEUR, fail-closed 403).
/// Nouvel espace de travail ISOLÉ avec SON PROPRE ledger DÉDIÉ (dérivé serveur). Mutation ATTRIBUÉE +
/// LEDGERISÉE (`console.engagement.create` — dans le ledger dédié du nouvel engagement ET le ledger console).
pub(crate) async fn engagements_create(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !check_operator(&app, &headers, Some(peer.ip())) {
        let (s, j) = operator_denied(&app);
        return (s, j).into_response();
    }
    let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if !valid_engagement_name(&name) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad_name", "why": "nom d'engagement invalide (1..80, pas de '-' en tête)"}))).into_response();
    }
    // scope_json : {mode?, in_scope?, out_scope?}. Absent -> scope VIDE (fail-closed : rien lançable tant
    // qu'un in_scope n'est pas défini). mode explicite (body.mode) prime sur celui du scope si fourni.
    let scope_v = body.get("scope_json").cloned().unwrap_or_else(|| json!({}));
    let (scope_json, scope_mode) = match validate_engagement_scope(&scope_v, crate::field_crypto::key_from_env().as_deref()) {
        // FAIL-CLOSED LISIBLE : « clé de champ absente » n'est PAS une requête invalide — c'est une
        // install qui n'a pas de quoi chiffrer le credential qu'on lui demande de garder. 503 + un code
        // d'erreur dédié, pour que l'opérateur sache qu'il lui manque FORGE_FIELD_KEY et non un champ.
        Err(e) if crate::field_crypto::is_key_missing(&e) => {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "field_key_missing", "why": e}))).into_response()
        }
        Ok(x) => x,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad_scope", "why": e}))).into_response(),
    };
    let mode = match body.get("mode").and_then(|v| v.as_str()) {
        Some(m) if matches!(m, "white" | "grey" | "black") => m.to_string(),
        Some(m) => return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad_mode", "why": format!("mode '{m}' invalide (white|grey|black)")}))).into_response(),
        None => scope_mode,
    };
    // CLASSIFICATION TLP 2.0 (#15) : la colonne `engagement.classification` (jusqu'ici texte libre) est
    // désormais VALIDÉE au jeu TLP (tolérante : vide = non classifié autorisé ; non vide hors jeu -> 400).
    let classification = match body.get("classification").and_then(|v| v.as_str()) {
        None => String::new(),
        Some(s) => match norm_tlp(s) {
            Some(x) => x,
            None => return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad_classification", "why": format!("classification '{s}' invalide (TLP: {})", TLP_CLASSES.join("|"))}))).into_response(),
        },
    };
    // POLITIQUE RÉSEAU (privé/LAN/loopback) : opt-in PAR ENGAGEMENT, DÉFAUT FALSE (fail-closed). Booléen
    // strict (bool JSON) ; toute autre valeur/absence => false. N'ouvre RIEN à lui seul : l'effectif exige
    // AUSSI le master global (calculé dans run_create). Ledgerisé plus bas avec le reste de la création.
    let allow_private: i64 = if body.get("allow_private").and_then(|v| v.as_bool()).unwrap_or(false) { 1 } else { 0 };
    let actor = attribution_login(&app, &headers);
    // ADVANCED (flag-gated) : un engagement naît DANS un tenant accordé au créateur (fail-closed — on
    // ne crée jamais un espace dans un tenant qu'on ne possède pas). Community => None (tenant #1 par
    // défaut de la colonne, byte-identique). Résolu AVANT l'INSERT pour refuser (400) sans rien écrire.
    let target_tenant: Option<i64> = if tenancy::enabled(&app) {
        match tenancy::resolve_create_tenant(&app, &headers, &body) {
            Ok(t) => Some(t),
            Err(why) => return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad_tenant", "why": why}))).into_response(),
        }
    } else {
        None
    };
    // INSERT (ledger_path provisoire vide) -> last_insert_rowid -> rattache le tenant. Un engagement démarre
    // TOUJOURS actif. Le ledger_path DÉDIÉ est dérivé HORS du guard (derive_engagement_ledger_path consulte
    // tenancy::enabled qui reverrouille le mutex DB — ne JAMAIS l'appeler en tenant `app.db()`), puis posé
    // par un UPDATE. Le champ reste '' entre l'INSERT et l'UPDATE (id pas encore divulgué : microfenêtre sûre).
    let id = {
        let store = app.store();
        // execute_returning_id : id du nouvel engagement lu du MÊME INSERT (RETURNING id sur PG), sans
        // lastval() — session-indépendant, sûr sur backend poolé. L'UPDATE tenant/ledger vient APRÈS.
        let id = match store.execute_returning_id(
            "INSERT INTO engagement(name,status,mode,scope_json,ledger_path,classification,allow_private,created,updated)
             VALUES(?,?,?,?,'',?,?,datetime('now'),datetime('now'))",
            &crate::sql_params![&name, "active", &mode, scope_json, &classification, allow_private],
        ) {
            Ok(id) => id,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "create_failed", "why": e.to_string()}))).into_response(),
        };
        let id = match never_reused_id(&store, id) {
            Ok(id) => id,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "create_failed", "why": e.to_string()}))).into_response(),
        };
        // ADVANCED : rattache le nouvel engagement au tenant accordé résolu (community: pas d'UPDATE).
        // FAIL-CLOSED : un échec de ce rattachement laisserait l'engagement dans le tenant #1 par défaut (mauvais
        // tenant) tout en renvoyant `ok:true` + un ledger `console.engagement.create` (fausse attestation). On
        // MATCHE -> 500 AVANT tout ledger.
        if let Some(t) = target_tenant {
            if let Err(e) = store.execute("UPDATE engagement SET tenant_id=? WHERE id=?", &crate::sql_params![t, id]) {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "create_failed", "why": format!("rattachement du tenant échoué: {e}")}))).into_response();
            }
        }
        id
    };
    // Le ledger est GROUPÉ par tenant en advanced (tenant-<tid>/…) ; en community target_tenant=None
    // => tenant #1 et tenancy renvoie le chemin PLAT (byte-identique).
    let ledger_path = derive_engagement_ledger_path(&app, id, target_tenant.unwrap_or(tenancy::DEFAULT_TENANT));
    {
        let store = app.store();
        // FAIL-CLOSED : sans ce ledger_path posé, les appends ultérieurs de l'engagement divergeraient du chemin
        // dérivé. Un échec -> 500 AVANT la genèse du ledger dédié (pas de ledger écrit sur un état DB incohérent).
        if let Err(e) = store.execute("UPDATE engagement SET ledger_path=? WHERE id=?", &crate::sql_params![&ledger_path, id]) {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "create_failed", "why": format!("écriture du ledger_path échouée: {e}")}))).into_response();
        }
    }
    // genèse : 1re entrée dans le ledger DÉDIÉ du nouvel engagement (isolation) + trace console globale.
    let mut detail = json!({
        "actor": actor, "engagement_id": id, "name": name, "mode": mode, "allow_private": allow_private != 0,
    });
    // CONTEXTE AUTH (R5b) : résumé SÛR (labels + compteur de cibles) quand l'engagement naît déjà armé.
    // Aucun secret, aucune URL. Champ ABSENT sans bloc auth => entrée byte-identique à l'historique.
    if let Ok(Some(a)) = validate_auth_block(scope_v.get("auth")) {
        detail["auth"] = auth_ledger_summary(&a);
    }
    append_run_ledger_path(&app, &ledger_path, "console.engagement.create", detail.clone());
    if ledger_path != app.ledger_path.as_str() {
        append_console_ledger(&app, "console.engagement.create", detail);
    }
    (StatusCode::OK, Json(json!({"ok": true, "engagement": {"id": id, "name": name, "status": "active", "mode": mode, "allow_private": allow_private != 0}}))).into_response()
}

/// ÉDITE un engagement (name/mode/scope/status). GARDE-FOU fail-closed : on ne peut pas ARCHIVER le
/// DERNIER engagement actif. Check + mutations sous un seul guard DB (atomique). Ledgerise l'action
/// EFFECTIVE (edit|archive|activate). Retourne la vue ou (code, message).
/// `field_key` = passphrase de CHIFFREMENT DE CHAMP, passée explicitement (jamais lue de l'env ici) :
/// l'édition est le chemin qui FUSIONNE du matériel stocké (déjà scellé) avec du matériel ressaisi (en
/// clair), donc celui où l'oubli du scellement serait le plus discret.
pub(crate) fn engagement_do_update(app: &App, id: i64, actor: &str, body: &Value, field_key: Option<&str>) -> Result<Value, (StatusCode, String)> {
    // scope_json COURANT lu avec le statut (même aller-retour DB) : il porte le bloc `auth` STOCKÉ, dont la
    // fusion anti-effacement a besoin (les secrets ne sont jamais re-servis en lecture, donc jamais renvoyés
    // par un client faisant read-modify-write). Cf. merge_auth_for_update.
    let (cur_status, cur_scope): (String, String) = {
        let store = app.store();
        store.query_row("SELECT status, scope_json FROM engagement WHERE id=?", &crate::sql_params![id],
            |r| Ok((r.get_str(0)?, r.get_opt_str(1)?.unwrap_or_default())))
            .map_err(|_| (StatusCode::NOT_FOUND, format!("engagement {id} introuvable")))?
    };
    let new_name: Option<String> = match body.get("name") {
        None => None,
        Some(n) => {
            let n = n.as_str().unwrap_or("").trim().to_string();
            if !valid_engagement_name(&n) {
                return Err((StatusCode::BAD_REQUEST, "nom d'engagement invalide (1..80, pas de '-' en tête)".into()));
            }
            Some(n)
        }
    };
    let mut new_scope: Option<String> = None;
    let mut new_mode: Option<String> = None;
    // Bloc `auth` EFFECTIF après fusion — sert au résumé SÛR ledgerisé plus bas (labels + compteur).
    let mut new_auth: Option<Value> = None;
    if let Some(sv) = body.get("scope_json") {
        // ANTI-EFFACEMENT SILENCIEUX : le contexte d'authentification stocké est PRÉSERVÉ quand l'appelant
        // ne parle pas d'auth (édition du périmètre), et le matériel non ressaisi est REPRIS par compte
        // (`keep_existing`). Sans ça, redéfinir le scope désarmait les oracles de contrôle d'accès.
        let stored_v: Value = serde_json::from_str(&cur_scope).unwrap_or_else(|_| json!({}));
        let resolved = merge_auth_for_update(&stored_v, sv).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let mut sv = sv.clone();
        if let Some(o) = sv.as_object_mut() {
            match &resolved {
                Some(a) => { o.insert("auth".into(), a.clone()); }
                None => { o.remove("auth"); }
            }
        }
        // FAIL-CLOSED LISIBLE : 503 `field_key_missing` (défaut de configuration serveur) plutôt qu'un
        // 400 « scope invalide » — l'édition est correcte, c'est l'install qui ne peut pas la chiffrer.
        let (sj, m) = validate_engagement_scope(&sv, field_key)
            .map_err(|e| {
                let code = if crate::field_crypto::is_key_missing(&e) { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::BAD_REQUEST };
                (code, e)
            })?;
        new_scope = Some(sj);
        new_mode = Some(m);
        new_auth = resolved;
    }
    if let Some(m) = body.get("mode").and_then(|v| v.as_str()) {
        if !matches!(m, "white" | "grey" | "black") {
            return Err((StatusCode::BAD_REQUEST, format!("mode '{m}' invalide (white|grey|black)")));
        }
        new_mode = Some(m.to_string());
    }
    let new_status: Option<String> = match body.get("status").and_then(|v| v.as_str()) {
        None => None,
        Some(s) if matches!(s, "active" | "archived") => Some(s.to_string()),
        Some(s) => return Err((StatusCode::BAD_REQUEST, format!("status '{s}' invalide (active|archived)"))),
    };
    // CLASSIFICATION TLP 2.0 (#15) : validée au même vocabulaire (tolérante : vide = non classifié).
    let new_class: Option<String> = match body.get("classification") {
        None => None,
        Some(v) => {
            let s = v.as_str().unwrap_or("");
            match norm_tlp(s) {
                Some(x) => Some(x),
                None => return Err((StatusCode::BAD_REQUEST, format!("classification '{s}' invalide (TLP: {})", TLP_CLASSES.join("|")))),
            }
        }
    };
    // POLITIQUE RÉSEAU (privé/LAN/loopback) : opt-in PAR ENGAGEMENT éditable. Booléen strict (bool JSON) ;
    // absent => pas de changement ; toute autre valeur => 400. N'ouvre RIEN seul (effectif = ceci AND master global).
    let new_allow_private: Option<i64> = match body.get("allow_private") {
        None => None,
        Some(v) => match v.as_bool() {
            Some(b) => Some(if b { 1 } else { 0 }),
            None => return Err((StatusCode::BAD_REQUEST, "allow_private doit être un booléen (true|false)".into())),
        },
    };
    if new_name.is_none() && new_scope.is_none() && new_mode.is_none() && new_status.is_none()
        && new_class.is_none() && new_allow_private.is_none() {
        return Err((StatusCode::BAD_REQUEST, "aucun changement fourni (name|mode|scope_json|status|classification|allow_private)".into()));
    }
    let archiving = new_status.as_deref() == Some("archived") && cur_status == "active";
    {
        let store = app.store();
        if archiving {
            let active_count: i64 = store.query_row("SELECT COUNT(*) FROM engagement WHERE status='active'", &[], |r| r.get_i64(0)).unwrap_or(0);
            if active_count <= 1 {
                return Err((StatusCode::CONFLICT, "impossible : dernier engagement actif (archivage refusé, fail-closed)".into()));
            }
        }
        // ÉCRITURE ATOMIQUE + FAIL-CLOSED (même classe que finding_update) : un SEUL UPDATE porte toutes
        // les colonnes fournies -> aucun état partiel possible. On MATCHE le Result : un échec (lock/disque/
        // pg) -> 500 typé et on N'ÉCRIT PAS le ledger plus bas, sinon la piste tamper-evident attesterait
        // une mutation jamais appliquée (divergence ledger↔DB + faux `ok:true`). >=1 SET garanti (le
        // no-change est déjà rejeté 400 plus haut).
        let mut sets: Vec<&str> = Vec::new();
        let mut vals: Vec<String> = Vec::new();
        if let Some(n) = &new_name { sets.push("name=?"); vals.push(n.clone()); }
        if let Some(s) = &new_scope { sets.push("scope_json=?"); vals.push(s.clone()); }
        if let Some(m) = &new_mode { sets.push("mode=?"); vals.push(m.clone()); }
        if let Some(s) = &new_status { sets.push("status=?"); vals.push(s.clone()); }
        if let Some(c) = &new_class { sets.push("classification=?"); vals.push(c.clone()); }
        // allow_private est un ENTIER (0/1), pas du texte : on l'ajoute EN DERNIER dans la liste des SET,
        // et son Param::Int est poussé après les params texte (ordre des placeholders préservé), avant `id`.
        if new_allow_private.is_some() { sets.push("allow_private=?"); }
        let sql = format!("UPDATE engagement SET {}, updated=datetime('now') WHERE id=?", sets.join(", "));
        let mut params: Vec<crate::store::Param> = vals.iter().map(|s| crate::store::Param::Text(s.clone())).collect();
        if let Some(ap) = new_allow_private { params.push(crate::store::Param::Int(ap)); }
        params.push(crate::store::Param::Int(id));
        if let Err(e) = store.execute(&sql, &params) {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("écriture de l'engagement échouée: {e}")));
        }
    }
    let action = if new_status.as_deref() == Some("archived") { "archive" }
        else if new_status.as_deref() == Some("active") && cur_status == "archived" { "activate" }
        else { "edit" };
    let mut detail = json!({
        "actor": actor, "engagement_id": id,
        "name": new_name, "mode": new_mode, "status": new_status, "scope_changed": new_scope.is_some(),
        "classification": new_class,
        "allow_private": new_allow_private.map(|v| v != 0),
    });
    // CONTEXTE AUTH (R5b) : on atteste QU'un contexte est armé (labels + nombre de cibles), JAMAIS avec quoi
    // — miroir de `AuthContext.ledger_summary()` moteur. Champ ABSENT sans bloc auth => byte-identique.
    if let Some(a) = &new_auth {
        detail["auth"] = auth_ledger_summary(a);
    }
    append_console_ledger(app, &format!("console.engagement.{action}"), detail);
    Ok(json!({"ok": true, "engagement_id": id, "action": action}))
}

/// SUPPRIME un engagement + ses données possédées (findings/runrecords/roe/run_job) + sa config
/// par-engagement (technique_selection/workflows). GARDE-FOUS fail-closed : #1 (défaut) non supprimable ;
/// jamais le DERNIER engagement actif. Le fichier ledger DÉDIÉ RESTE sur disque (piste d'audit préservée),
/// avec une entrée finale `console.engagement.delete`. Ledgerise aussi dans le ledger console.
pub(crate) fn engagement_do_delete(app: &App, id: i64, actor: &str) -> Result<Value, (StatusCode, String)> {
    if id == 1 {
        return Err((StatusCode::CONFLICT, "engagement par défaut (#1) non supprimable — archivez-le".into()));
    }
    let (status, ledger, findings, runs): (String, String, i64, i64) = {
        let store = app.store();
        let (status, ledger): (String, String) = store
            .query_row("SELECT status, ledger_path FROM engagement WHERE id=?", &crate::sql_params![id], |r| Ok((r.get_str(0)?, r.get_str(1)?)))
            .map_err(|_| (StatusCode::NOT_FOUND, format!("engagement {id} introuvable")))?;
        let f: i64 = store.query_row("SELECT COUNT(*) FROM finding WHERE engagement_id=?", &crate::sql_params![id], |r| r.get_i64(0)).unwrap_or(0);
        let r: i64 = store.query_row("SELECT COUNT(*) FROM run_job WHERE engagement_id=?", &crate::sql_params![id], |r| r.get_i64(0)).unwrap_or(0);
        drop(store);
        (status, ledger, f, r)
    };
    // M1 FIX (TOCTOU fermé) — le garde « run VIVANT » NE vit plus dans un pré-check sur un handle relâché
    // (une fenêtre : un run basculant à `running` ENTRE ce read et la tx de suppression était détruit
    // inconditionnellement -> ses POSTs `/api/ingest` tardifs résolvaient l'engagement via une ligne run_job
    // DISPARUE -> `unwrap_or(1)` -> findings estampillés à #1, contamination cross-engagement). Il est
    // désormais RE-VÉRIFIÉ À L'INTÉRIEUR de la tx de cascade, AVANT les DELETE (voir plus bas) : check +
    // delete sérialisent sous le MÊME verrou d'écriture.
    if status == "active" {
        
        let active_count: i64 = app.store().query_row("SELECT COUNT(*) FROM engagement WHERE status='active'", &[], |r| r.get_i64(0)).unwrap_or(0);
        if active_count <= 1 {
            return Err((StatusCode::CONFLICT, "impossible : dernier engagement actif (suppression refusée, fail-closed)".into()));
        }
    }
    // L8 FIX — DELETE-THEN-ATTEST (parité avec tous les handlers voisins : compliance purge, run cancel…).
    // FAIL-CLOSED + ATOMIQUE (with_tx) : la cascade de suppression est tout-ou-rien et s'exécute EN PREMIER.
    // Un échec en cours -> ROLLBACK + 500 et on N'ÉCRIT AUCUNE attestation (ni ledger dédié, ni ledger
    // console) : le code ci-dessous n'est jamais atteint. On ne peut donc PLUS attester une suppression qui
    // n'a pas eu lieu (le défaut précédent : l'entrée `console.engagement.delete` était appendée AVANT la
    // transaction, donc un rollback laissait le ledger attestant un delete inexistant).
    {
        let store = app.store();
        // `live_in_tx` remonte le COUNT('running') vu SOUS le verrou de la tx : il distingue le refus 409
        // (run vivant détecté -> ROLLBACK volontaire) d'une vraie erreur DB (500).
        let mut live_in_tx: i64 = 0;
        let tx_res = store.with_tx(|tx| {
            // M1 — RE-CHECK ATOMIQUE : le COUNT des runs `running` est fait ICI, dans la MÊME tx que les
            // DELETE, AVANT toute suppression. SQLite (mono-connexion, verrou d'écriture) / PG (row-locks)
            // sérialisent check + delete : plus de fenêtre TOCTOU entre le read initial et la cascade. Un run
            // vivant vu ici -> on renvoie une erreur SENTINELLE -> ROLLBACK : AUCUNE ligne (ni run_job, ni
            // finding, ni engagement) n'est supprimée, donc aucune résolution `/api/ingest` vers #1.
            let lr: i64 = tx.query_row(
                "SELECT COUNT(*) FROM run_job WHERE engagement_id=? AND status='running'",
                &crate::sql_params![id],
                |r| r.get_i64(0),
            )?;
            if lr > 0 {
                live_in_tx = lr;
                return Err(crate::store::StoreError::Backend("M1: run vivant détecté — ROLLBACK".into()));
            }
            tx.execute("DELETE FROM finding WHERE engagement_id=?", &crate::sql_params![id])?;
            tx.execute("DELETE FROM runrecord WHERE engagement_id=?", &crate::sql_params![id])?;
            tx.execute("DELETE FROM roe_decision WHERE engagement_id=?", &crate::sql_params![id])?;
            tx.execute("DELETE FROM run_job WHERE engagement_id=?", &crate::sql_params![id])?;
            tx.execute("DELETE FROM settings WHERE key=?", &crate::sql_params![technique_selection_key(id)])?;
            tx.execute("DELETE FROM settings WHERE key=?", &crate::sql_params![workflows_key(id)])?;
            tx.execute("DELETE FROM settings WHERE key=?", &crate::sql_params![format!("branding.{id}")])?;
            if id > engagement_id_floor(tx.store()) {
                crate::settings_set_store(tx.store(), ENGAGEMENT_ID_FLOOR, &id.to_string()).map_err(crate::store::StoreError::Backend)?;
            }
            for table in ["engagement_grant", "saved_view", "notification"] {
                tx.execute(&format!("DELETE FROM {table} WHERE engagement_id=?"), &crate::sql_params![id])?;
            }
            tx.execute("DELETE FROM engagement WHERE id=?", &crate::sql_params![id])?;
            Ok(())
        });
        if let Err(e) = tx_res {
            if live_in_tx > 0 {
                // Même sémantique 409 que l'ancien pré-check, mais désormais serialisée avec la cascade.
                return Err((
                    StatusCode::CONFLICT,
                    format!("engagement {id} a {live_in_tx} run(s) en cours — annulez-les avant suppression (POST /api/runs/:id/cancel)"),
                ));
            }
            return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("suppression de l'engagement échouée: {e}")));
        }
    }
    // entrée FINALE dans le ledger DÉDIÉ — appendée SEULEMENT après le COMMIT de la cascade (delete-then-
    // attest). B5 (HA) : sous le verrou consultatif cross-instance keyed sur ce ledger (pas de fourche si un
    // pair appende encore). Si le lock est injoignable (FAIL-CLOSED), on surface 503 — les lignes sont déjà
    // supprimées (le ledger console ci-dessous enregistre malgré tout le delete ; un retry client verra 404).
    // Single-instance (!ha): always `Ok`, cette branche ne trébuche jamais.
    if !ledger.is_empty() && ledger != app.ledger_path.as_str() {
        crate::ha::with_ledger_lock(app, &ledger, || {
            let _ = ledger_append_standalone(&ledger, "console.engagement.delete",
                &json!({"actor": actor, "engagement_id": id, "findings": findings, "runs": runs}));
        })
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
    }
    append_console_ledger(app, "console.engagement.delete", json!({
        "actor": actor, "engagement_id": id, "findings": findings, "runs": runs,
    }));
    Ok(json!({"ok": true, "engagement_id": id, "deleted": {"findings": findings, "runs": runs}}))
}

/// POST /api/engagements/:id — ÉDITE (name/mode/scope/activate → OPÉRATEUR), ARCHIVE (status=archived →
/// ADMIN) ou SUPPRIME (`{"delete":true}` → ADMIN). Rôle GATÉ selon l'opération (fail-closed). Chaque
/// mutation attribuée + ledgerisée. Dernier engagement actif protégé (409).
pub(crate) async fn engagements_update(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<Value>,
) -> Response {
    let is_delete = body.get("delete").and_then(|v| v.as_bool()).unwrap_or(false);
    let archiving = body.get("status").and_then(|v| v.as_str()) == Some("archived");
    // GATE RÔLE : delete/archive => ADMIN (fail-closed) ; edit/activate => OPÉRATEUR (fail-closed).
    if is_delete || archiving {
        if !check_admin(&app, &headers) {
            return admin_denied().into_response();
        }
    } else if !check_operator(&app, &headers, Some(peer.ip())) {
        let (s, j) = operator_denied(&app);
        return (s, j).into_response();
    }
    // ADVANCED (flag-gated) fail-closed : on ne peut ÉDITER/ARCHIVER/SUPPRIMER QUE un engagement d'un
    // tenant accordé. Un engagement d'un AUTRE tenant -> 404 (jamais divulgué, pas d'action cross-tenant).
    // No-op en community (engagement_visible => true).
    if tenancy::enabled(&app) && !tenancy::engagement_visible(&app, &headers, id) {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "unknown_engagement", "id": id}))).into_response();
    }
    // ADVANCED PER-ENGAGEMENT RBAC (readiness #14) — checked AFTER the visibility 404 (cross-tenant stays a
    // 404, no existence leak). For a VISIBLE engagement the caller's EFFECTIVE per-engagement role (most-
    // specific-wins) must allow the operation: ADMIN (tenant_admin) for archive/delete, OPERATE (tenant_admin|
    // tenant_operator) for edit/activate. A tenant_viewer is DENIED 403 even though they can SEE the engagement
    // and passed the console-global gate. Community (flag OFF) => NO-OP (branch skipped, byte-identical).
    if tenancy::enabled(&app) {
        let need_admin = is_delete || archiving;
        let allowed = if need_admin {
            tenancy::can_admin_engagement(&app, &headers, id)
        } else {
            tenancy::can_operate_engagement(&app, &headers, id)
        };
        if !allowed {
            let (code, why) = if need_admin {
                ("engagement_admin_required", "rôle tenant_admin requis sur cet engagement (fail-closed)")
            } else {
                ("engagement_operator_required", "rôle operator requis sur cet engagement (fail-closed)")
            };
            return (StatusCode::FORBIDDEN, Json(json!({"error": code, "why": why}))).into_response();
        }
    }
    // ADVANCED (E3 COMPLIANCE, flag-gated) WORM : un LEGAL-HOLD bloque la suppression ET l'archivage,
    // quelle que soit la rétention (hold always wins, fail-closed). INERTE (None) tant que le flag compliance
    // est OFF => community byte-identique. Ne touche que delete/archive (édition/activation non concernées).
    if is_delete || archiving {
        if let Some(scope) = compliance::deletion_blocked(&app, id) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "legal_hold", "why": format!("legal hold ({scope}) en vigueur — suppression/archivage bloqué (WORM, fail-closed)")})),
            )
                .into_response();
        }
        // ADVANCED (E3 COMPLIANCE, flag-gated) WORM : la RÉTENTION gagne aussi sur delete/archive, exactement
        // comme sur purge — un enregistrement ledgerisé ENCORE dans la fenêtre de rétention ne peut être détruit.
        // INERTE (None) tant que le flag compliance est OFF => community byte-identique.
        if let Some(why) = compliance::retention_blocked(&app, id) {
            return (StatusCode::FORBIDDEN, Json(json!({"error": "retention", "why": why}))).into_response();
        }
    }
    let actor = attribution_login(&app, &headers);
    let res = if is_delete {
        engagement_do_delete(&app, id, &actor)
    } else {
        engagement_do_update(&app, id, &actor, &body, crate::field_crypto::key_from_env().as_deref())
    };
    match res {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err((s, why)) => (s, Json(json!({"error": "engagement_update_failed", "why": why}))).into_response(),
    }
}
