// SPDX-License-Identifier: AGPL-3.0-or-later
//! LE DESCENDANT QUI QUITTE LE GROUPE — les deux héritages, exercés SÉPARÉMENT puis de bout en bout.
//!
//! Le symptôme fermé ici a été mesuré sur le binaire, gate de LECTURE à 4 : 40 requêtes abandonnées
//! laissaient 40 descendants `setsid` vivants et la borne n'avait JAMAIS refusé. Le kill de groupe ne
//! pouvait pas les voir : ils n'étaient plus dans le groupe. Ces tests portent sur ce que le descendant
//! NE CHOISIT PAS — l'environnement dont il hérite, et le parent auquel il est rattaché.
use super::*;

fn process_gone(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == -1 && *libc::__errno_location() == libc::ESRCH }
}

/// Chemin temporaire SANS métacaractère shell (le bouchon « environ vide » l'écrit depuis `sh`).
fn tmpfile(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("forge-esc-{tag}-{}-{}.pid", std::process::id(), crate::gen_token()))
}

/// Attend (borné) qu'un fichier contienne un PID, puis le rend. -1 si rien n'arrive.
async fn wait_pid(path: &std::path::Path) -> i32 {
    for _ in 0..200 {
        if let Ok(s) = std::fs::read_to_string(path) {
            if let Ok(v) = s.trim().parse::<i32>() {
                return v;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    -1
}

/// Moteur bouchon : DOUBLE-FORK + `setsid`. Le petit-fils quitte le groupe ET devient orphelin,
/// publie son PID, puis pend. `scrub` => il se ré-exécute avec un environnement VIDE (il perd donc
/// le marqueur hérité : c'est le cas-limite, pas le cas nominal). Le leader pend ensuite.
fn escaping_engine(pidfile: &std::path::Path, scrub: bool) -> tokio::process::Command {
    let payload = if scrub {
        // `execve` avec un environ VIDE : le marqueur DISPARAÎT du /proc/<pid>/environ du descendant.
        "os.execve('/bin/sh', ['sh', '-c', 'echo $$ > ' + sys.argv[1] + '; exec sleep 120'], {})"
    } else {
        "open(sys.argv[1], 'w').write(str(os.getpid()));  time.sleep(120)"
    };
    let script = format!(
        "import os,sys,time\npid=os.fork()\nif pid==0:\n    os.setsid()\n    if os.fork()>0: os._exit(0)\n    {payload}\nelse:\n    time.sleep(60)\n"
    );
    let mut cmd = tokio::process::Command::new("python3");
    cmd.arg("-c").arg(script).arg(pidfile);
    cmd
}

/// CANAL 1 — LE MARQUEUR HÉRITÉ. Un process qui porte l'entrée d'environnement du spawn est
/// retrouvé même s'il n'est PAS dans l'arbre de parenté du leader (leader inexistant ici : le canal
/// « parenté » ne peut rien apporter). Et un token DIFFÉRENT ne le voit pas : pas de kill à
/// l'aveugle d'un moteur voisin.
#[tokio::test]
async fn marker_channel_finds_a_process_outside_the_parent_chain() {
    let token = crate::gen_token();
    let mut cmd = tokio::process::Command::new("sleep");
    cmd.arg("30").env(ENGINE_SPAWN_MARKER_ENV, &token).kill_on_drop(true);
    spawn_setsid(&mut cmd); // hors du groupe de ce test, comme un évadé
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return, // `sleep` absent : rien à prouver ici
    };
    let pid = child.id().expect("pid") as i32;
    // leader INEXISTANT (PID hors borne) => seul le canal MARQUEUR peut trouver quelque chose.
    let seen = spawn_descendants(i32::MAX, &token);
    assert!(seen.contains(&pid), "le marqueur hérité doit rendre le process visible hors chaîne de parenté (vu={seen:?})");
    // token étranger => invisible (aucun faux positif : un spawn voisin n'est jamais visé).
    let other = spawn_descendants(i32::MAX, &crate::gen_token());
    assert!(!other.contains(&pid), "un token différent ne doit JAMAIS voir ce process (vu={other:?})");
    let _ = child.start_kill();
    let _ = child.wait().await;
}

/// CANAL 2 — LA CHAÎNE DE PARENTÉ. Un descendant qui a REMPLACÉ son environnement (donc invisible
/// au marqueur) reste rattaché au leader marqué `PR_SET_CHILD_SUBREAPER`, malgré `setsid` ET le
/// double-fork. C'est une forme que le marqueur ne traite pas : elle doit quand même tomber du bon
/// côté tant que le leader vit.
#[tokio::test]
async fn parent_chain_finds_a_descendant_that_replaced_its_environment() {
    let pidfile = tmpfile("scrub");
    let _ = std::fs::remove_file(&pidfile);
    let token = crate::gen_token();
    let mut cmd = escaping_engine(&pidfile, true);
    cmd.env(ENGINE_SPAWN_MARKER_ENV, &token).kill_on_drop(true);
    spawn_setsid_subreaper(&mut cmd);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => {
            eprintln!("python3 indisponible — test sauté");
            return;
        }
    };
    let leader = child.id().expect("pid") as i32;
    let escapee = wait_pid(&pidfile).await;
    assert!(escapee > 1, "le descendant à environnement vide doit avoir publié son PID");
    // marqueur SEUL (leader inexistant) : il ne le voit pas — l'environnement a été remplacé.
    assert!(
        !spawn_descendants(i32::MAX, &token).contains(&escapee),
        "environ remplacé : le canal marqueur ne peut pas le voir (c'est la limite documentée)"
    );
    // chaîne de parenté depuis le leader : il le voit — un process ne choisit pas son parent.
    let seen = spawn_descendants(leader, &token);
    assert!(seen.contains(&escapee), "le descendant réadopté par le leader doit être vu (vu={seen:?})");
    let _ = std::fs::remove_file(&pidfile);
    unsafe { libc::kill(escapee, libc::SIGKILL) };
    let _ = child.start_kill();
    let _ = child.wait().await;
}

/// DE BOUT EN BOUT, CHEMIN BUDGET — le symptôme d'origine : un descendant `setsid`+double-fork
/// survivait au budget dépassé et le slot était rendu quand même. Ici : la borne rend `Timeout`,
/// AUCUN descendant ne survit, et le slot est bien RENDU (une prise suivante réussit).
#[tokio::test]
async fn escaped_descendant_dies_on_budget_and_slot_comes_back() {
    static GATE: EngineGate = EngineGate::new("FORGE_TEST_ESCAPE_BUDGET_MAX", 1);
    let pidfile = tmpfile("budget");
    let _ = std::fs::remove_file(&pidfile);
    let cmd = escaping_engine(&pidfile, false);
    let waited = bounded_engine_output(&GATE, cmd, std::time::Duration::from_secs(3), 1 << 20, None).await;
    assert!(matches!(waited, Err(EngineBoundErr::Timeout(_))), "le leader pend -> budget dépassé");
    let escapee = std::fs::read_to_string(&pidfile).ok().and_then(|s| s.trim().parse::<i32>().ok()).unwrap_or(-1);
    if escapee < 0 {
        eprintln!("python3 indisponible ou fork impossible — test sauté");
        return;
    }
    assert!(process_gone(escapee), "le descendant détaché ({escapee}) doit être mort quand la borne rend la main");
    // le slot est RENDU : une prise suivante ne doit pas rendre `Busy` (plafond = 1).
    let mut ok = tokio::process::Command::new("sh");
    ok.arg("-c").arg("exit 0");
    let second = bounded_engine_output(&GATE, ok, std::time::Duration::from_secs(5), 1 << 20, None).await;
    assert!(!matches!(second, Err(EngineBoundErr::Busy { .. })), "slot non rendu après la mort du spawn");
    let _ = std::fs::remove_file(&pidfile);
}

/// DE BOUT EN BOUT, CHEMIN ABANDON — c'est CE chemin qui a été mesuré à 40 survivants. La tâche du
/// handler est ABANDONNÉE (client déconnecté) : le superviseur détaché doit quand même tuer le
/// descendant détaché AVANT de rendre le slot.
#[tokio::test]
async fn escaped_descendant_dies_when_the_request_is_abandoned() {
    static GATE: EngineGate = EngineGate::new("FORGE_TEST_ESCAPE_ABANDON_MAX", 1);
    let pidfile = tmpfile("abandon");
    let _ = std::fs::remove_file(&pidfile);
    let cmd = escaping_engine(&pidfile, false);
    let handle = tokio::spawn(async move {
        let _ = bounded_engine_output(&GATE, cmd, std::time::Duration::from_secs(60), 1 << 20, None).await;
    });
    let escapee = wait_pid(&pidfile).await;
    if escapee < 0 {
        handle.abort();
        eprintln!("python3 indisponible — test sauté");
        return;
    }
    handle.abort(); // ABANDON : exactement ce que fait un client qui coupe
    let mut gone = false;
    for _ in 0..200 {
        if process_gone(escapee) {
            gone = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(gone, "abandon client : le descendant détaché ({escapee}) doit être tué, pas laissé vivant");
    // Le slot est rendu APRÈS la mort du spawn (c'est l'ordre voulu) : on sonde donc le compteur,
    // borné, au lieu de supposer qu'il est déjà à zéro à l'instant où le descendant meurt.
    let mut released = false;
    for _ in 0..200 {
        if GATE.in_flight.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            released = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(released, "slot non rendu après un abandon");
    let mut ok = tokio::process::Command::new("sh");
    ok.arg("-c").arg("exit 0");
    let second = bounded_engine_output(&GATE, ok, std::time::Duration::from_secs(5), 1 << 20, None).await;
    assert!(!matches!(second, Err(EngineBoundErr::Busy { .. })), "slot non repris après un abandon");
    let _ = std::fs::remove_file(&pidfile);
}

/// LE MARQUEUR EST POSÉ PAR LA BORNE, PAS PAR L'APPELANT — et il est UNIQUE par spawn. C'est ce qui
/// rend la garde non-énumérée : un futur site d'appel n'a rien à écrire pour en bénéficier, et deux
/// spawns simultanés ne peuvent pas se balayer l'un l'autre.
#[tokio::test]
async fn every_bounded_spawn_carries_its_own_marker_without_the_caller_asking() {
    static GATE: EngineGate = EngineGate::new("FORGE_TEST_MARKER_MAX", 4);
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c").arg(format!("printf %s \"${ENGINE_SPAWN_MARKER_ENV}\""));
        let out = bounded_engine_output(&GATE, cmd, std::time::Duration::from_secs(10), 1 << 20, None)
            .await
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string());
        match out {
            Ok(v) => seen.push(v),
            Err(_) => return, // `sh` absent : rien à prouver
        }
    }
    assert!(!seen[0].is_empty(), "tout spawn borné doit porter le marqueur (aucun appelant ne l'écrit)");
    assert_ne!(seen[0], seen[1], "le marqueur doit être UNIQUE par spawn (sinon un spawn balaierait le voisin)");
}
