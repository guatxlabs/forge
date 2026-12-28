// SPDX-License-Identifier: AGPL-3.0-or-later
//! Contrat du `scope.json` écrit par la console et relu par le moteur ; fichiers et dossiers privés.
use super::*;

/// Spec minimal paramétré uniquement par high_impact + allow_private (le reste inerte).
fn spec(high_impact: bool, allow_private: bool) -> RunSpawnSpec {
    RunSpawnSpec {
        run_id: "run-x".into(), eng_id: 1, eng_mode: "white".into(),
        eng_scope_out: vec!["out.example".into()], eng_ledger_path: String::new(),
        campaign: "c".into(), targets: vec!["10.0.0.5".into()], requested_modules: vec![],
        module_params: json!({}), mode: "auto".into(), budget: None, exhaustive: false,
        auto_pentest: false, reason: String::new(), arm: false, high_impact,
        started_by: "op".into(), actor: "op".into(), selection: json!({}),
        disabled_modules: vec![], body_targets: json!(["10.0.0.5"]), rate: None,
        allow_private, resource: Default::default(), eng_auth: None,
    }
}

/// CONTRAT scope.json (linchpin) : le writer Rust émet `allow_private` = valeur EFFECTIVE du spec, et
/// n'y touche JAMAIS in_scope/out_scope (le périmètre reste dicté par l'engagement). Le reader Python
/// (roe.Scope) lit exactement cette clé (défaut False si absente).
#[test]
fn scope_doc_carries_effective_allow_private_and_preserves_scope() {
    // aucun bloc auth ici => aucune clé de champ requise (no-op strict, cf. field_crypto).
    let on = build_run_scope_doc("run-x", &spec(false, true), None).unwrap();
    assert_eq!(on["allow_private"], json!(true), "allow_private effectif=true écrit tel quel");
    let off = build_run_scope_doc("run-x", &spec(false, false), None).unwrap();
    assert_eq!(off["allow_private"], json!(false), "allow_private effectif=false écrit tel quel (fail-closed)");
    // in_scope/out_scope INTOUCHÉS par la politique réseau (seul allow_private varie).
    assert_eq!(off["in_scope"], json!(["10.0.0.5"]));
    assert_eq!(off["out_scope"], json!(["out.example"]));
    // orthogonal au haut-impact : allow_private ne dépend pas de allow_exploit/destructive.
    let hi = build_run_scope_doc("run-x", &spec(true, false), None).unwrap();
    assert_eq!(hi["allow_exploit"], json!(true));
    assert_eq!(hi["allow_private"], json!(false), "politique réseau indépendante du haut-impact");
}

/// CONTEXTE AUTH PAR-ENGAGEMENT (R5b) : le scope.json du run PORTE le bloc `auth` de l'engagement
/// UNIQUEMENT s'il existe -> le moteur (AuthContext.from_scope) alimente les oracles IDOR/ATO. ABSENT
/// (eng_auth=None) => AUCUN champ `auth` => scope.json byte-identique à l'historique (no-op strict).
///
/// CHIFFREMENT AU REPOS : le bloc arrive SCELLÉ (il vient de `engagement.scope_json`) et c'est ce
/// writer qui l'OUVRE, pour le seul fichier 0600 du run. Le clair n'existe qu'ici.
#[test]
fn scope_doc_emits_auth_block_only_when_present() {
    const KEY: &str = "cle-de-champ-du-test-scope-doc";
    // (1) sans auth (le défaut du helper) => aucun champ `auth` (no-op byte-identique), sans clé.
    let none = build_run_scope_doc("run-x", &spec(false, false), None).unwrap();
    assert!(none.get("auth").is_none(), "eng_auth=None => aucun champ auth dans le scope.json");

    // (2) avec auth SCELLÉ => le moteur reçoit le bloc EN CLAIR, valeurs verbatim.
    let mut s = spec(false, false);
    let auth = json!({
        "accounts": [{"label": "attacker", "bearer": "TOK"}, {"label": "victim", "cookies": {"sid": "v"}}],
        "idor_targets": [{"url": "https://app.test/api/me", "owner": "victim", "marker": "MK"}]
    });
    let sealed = crate::field_crypto::seal_auth_block(&auth, Some(KEY)).unwrap();
    assert_ne!(sealed, auth, "le spec transporte du CHIFFRÉ (pas le credential)");
    s.eng_auth = Some(sealed);
    let with = build_run_scope_doc("run-x", &s, Some(KEY)).unwrap();
    assert_eq!(with["auth"], auth, "le bloc auth est OUVERT pour le moteur (round-trip verbatim)");
}

/// [MATÉRIEL PÉRIMÉ — LE LANCEMENT LE DIT] Un run parti avec des comptes expirés ne casse pas : il
/// DÉSARME les oracles de contrôle d'accès et rend un rapport propre et vide. Le lanceur le NOMME
/// (ledger `console.run.start.auth_expired` + `warnings` de la réponse), SANS la clé de champ et
/// SANS bloquer le run (une campagne fait aussi du recon : bloquer serait une sur-portée).
/// MUTATION-PROVABLE : rendre `auth_expiry_warning` toujours vide -> ROUGE.
#[test]
fn auth_expiry_warning_names_dead_accounts_without_the_key() {
    use base64::Engine as _;
    let b = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.as_bytes());
    let jwt = |exp: i64| format!("{}.{}.sig", b(r#"{"alg":"HS256"}"#), b(&format!(r#"{{"exp":{exp}}}"#)));
    let auth = json!({"accounts": [{"label": "attacker", "bearer": jwt(1_600_000_000)},
                                   {"label": "victim", "bearer": jwt(1_900_000_000)},
                                   {"label": "opaque", "cookies": "sid=rien-de-lisible"}]});
    // SCELLÉ (l'état réel en base) : l'avertissement se lit SANS jamais ouvrir le matériel.
    let sealed = crate::field_crypto::seal_auth_block(&auth, Some("cle-de-champ-warning")).unwrap();
    assert_eq!(auth_expiry_warning(Some(&sealed), 1_700_000_000), vec!["attacker".to_string()],
               "seul le compte PROUVÉ périmé est nommé (ni le valide, ni l'opaque)");
    // Aucun bloc auth, ou rien de périmé => VIDE => run byte-identique à l'historique.
    assert!(auth_expiry_warning(None, 1_700_000_000).is_empty());
    assert!(auth_expiry_warning(Some(&sealed), 1_500_000_000).is_empty());
}

/// [FAIL-CLOSED — LE RUN NE PART PAS SANS SON CONTEXTE] Un bloc `auth` SCELLÉ que la console ne peut
/// pas ouvrir (clé absente, ou mauvaise clé) fait ÉCHOUER la construction du scope.json — le run est
/// refusé. Il ne part JAMAIS avec un `auth` vide/partiel : le moteur aurait alors l'air de tourner
/// tout en ne testant plus rien en cross-compte (le mode de panne silencieux qu'on refuse).
/// MUTATION-PROVABLE : remplacer le `?` de `unseal_auth_block` par un `unwrap_or_default()` ou par
/// l'omission du champ `auth` fait passer ce test AU ROUGE.
#[test]
fn scope_doc_refuses_rather_than_running_with_an_empty_auth_context() {
    const KEY: &str = "cle-de-champ-du-test-refus";
    let mut s = spec(false, false);
    let auth = json!({"accounts": [{"label": "attacker", "bearer": "TOK-SECRET"}], "idor_targets": []});
    s.eng_auth = Some(crate::field_crypto::seal_auth_block(&auth, Some(KEY)).unwrap());

    let e = build_run_scope_doc("run-x", &s, None).expect_err("scellé + pas de clé => run REFUSÉ");
    assert!(crate::field_crypto::is_key_missing(&e), "refus typé -> 503 field_key_missing");
    let e = build_run_scope_doc("run-x", &s, Some("mauvaise-cle")).expect_err("mauvaise clé => run REFUSÉ");
    assert_eq!(e, crate::field_crypto::ERR_UNSEAL);

    // Le contre-exemple qui prouve que le refus vient bien du scellé : AVEC la bonne clé, ça passe.
    let ok = build_run_scope_doc("run-x", &s, Some(KEY)).expect("bonne clé => run construit");
    assert_eq!(ok["auth"]["accounts"][0]["bearer"], json!("TOK-SECRET"));
}

/// [SECRET — R5b] Le dir temp d'un run et les fichiers d'entrée du moteur sont PRIVÉS au propriétaire.
/// `scope.json` peut porter le CONTEXTE D'AUTH de l'engagement (bearer/cookies/en-têtes des comptes de
/// test de l'opérateur) et vit dans un tempdir PARTAGÉ : au mode par défaut d'umask (0755/0644), TOUT
/// compte local du système pourrait le lire. La propriété gardée est « aucun bit groupe/autres » —
/// vraie quel que soit l'umask du process. MUTATION-PROVABLE : revenir à `create_dir_all`/`fs::write`
/// fait passer ce test AU ROUGE sur un umask usuel (0022).
#[cfg(unix)]
#[test]
fn run_temp_dir_and_engine_input_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::path::PathBuf::from(crate::testutil::tmp_path("forge-test-private-run"));
    create_private_dir(&dir).expect("création du dir temp privé");
    let dmode = std::fs::metadata(&dir).expect("stat dir").permissions().mode();
    assert_eq!(dmode & 0o077, 0, "dir temp de run : aucun accès groupe/autres (0700)");
    assert_eq!(dmode & 0o700, 0o700, "…tout en restant utilisable par le propriétaire");

    let f = dir.join("scope.json");
    write_private_file(&f, br#"{"auth":{"accounts":[{"label":"attacker","bearer":"TOK"}]}}"#)
        .expect("écriture du fichier privé");
    let fmode = std::fs::metadata(&f).expect("stat scope.json").permissions().mode();
    assert_eq!(fmode & 0o077, 0, "scope.json : aucun accès groupe/autres (il porte le matériel d'auth)");
    assert_eq!(fmode & 0o600, 0o600, "…lisible/écrivable par le propriétaire (la console et le moteur)");

    // TRUNCATE : un chemin réutilisé ne conserve aucune queue d'un contenu précédent (pas de secret résiduel).
    write_private_file(&f, b"{}").expect("réécriture");
    assert_eq!(std::fs::read_to_string(&f).expect("relecture"), "{}");
    let _ = std::fs::remove_dir_all(&dir);
}
