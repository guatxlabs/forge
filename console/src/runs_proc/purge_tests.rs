// SPDX-License-Identifier: AGPL-3.0-or-later
//! Purge des dossiers temporaires : ce qui est vivant est épargné, ce qui est abandonné est ramassé.
use super::*;

/// `purge_stale_run_dirs` n'avait AUCUN test — et le test le plus proche l'ÉVITAIT explicitement
/// (« on n'appelle pas reconcile_runs pour éviter killpg/purge »). La suite savait donc la fonction
/// dangereuse à exécuter, et contournait au lieu de garder. Ce test la garde.
///
/// La propriété qui compte n'est pas « ça supprime » mais **« ça ne supprime PAS ce qui est vivant »**.
#[test]
fn purge_epargne_les_dirs_recents_et_ramasse_les_abandonnes() {
    let tmp = std::env::temp_dir();
    let uniq = std::process::id();
    let vivants = [
        tmp.join(format!("forge-run-vivant-{uniq}")),
        tmp.join(format!("forge-plan-vivant-{uniq}")),
    ];
    let abandonnes = [
        tmp.join(format!("forge-run-abandonne-{uniq}")),
        tmp.join(format!("forge-plan-abandonne-{uniq}")),
    ];
    for d in vivants.iter().chain(abandonnes.iter()) {
        std::fs::create_dir_all(d).expect("mkdir fixture");
        std::fs::write(d.join("scope.json"), b"{}").expect("write fixture");
    }
    let vieux = std::time::SystemTime::now()
        - std::time::Duration::from_secs(RUN_DIR_STALE_SECS + 600);
    for d in &abandonnes {
        std::fs::File::open(d).expect("open dir").set_modified(vieux).expect("set mtime");
    }

    purge_stale_run_dirs();

    for d in &vivants {
        assert!(d.is_dir(), "un dir RÉCENT ne doit jamais être purgé : {}", d.display());
        let _ = std::fs::remove_dir_all(d);
    }
    for d in &abandonnes {
        assert!(!d.exists(), "un dir ABANDONNÉ doit être purgé : {}", d.display());
    }
}

/// Le préfixe des dry-plans doit rester DISTINCT de celui des runs (la collision d'origine), tout
/// en restant couvert par la purge — sinon on échange une collision contre une fuite.
#[test]
fn les_prefixes_sont_distincts_et_couverts() {
    assert_eq!(RUN_DIR_PREFIXES.len(), 3);
    assert!(!RUN_DIR_PREFIXES[1].starts_with(RUN_DIR_PREFIXES[0]),
            "le préfixe de plan ne doit pas être un sous-préfixe de celui des runs");
    for name in ["forge-run-42", "forge-plan-abc", "forge-import-20260101-ab"] {
        assert!(RUN_DIR_PREFIXES.iter().any(|p| name.starts_with(p)),
                "{name} doit rester couvert par la purge");
    }
}
