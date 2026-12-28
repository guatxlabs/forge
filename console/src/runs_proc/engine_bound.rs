// SPDX-License-Identifier: AGPL-3.0-or-later
//! Spawn moteur BORNÉ (PURE MOVE extrait de `runs_proc.rs`) : nombre de process vivants, budget de temps et
//! plafond d'octets, partagés par toutes les routes qui lancent le moteur pour une réponse immédiate. Le
//! cycle de vie des RUNS supervisés (`claim_and_spawn`, `spawn_supervisor`) reste dans le module parent.
use super::*;

#[cfg(all(test, target_os = "linux"))]
mod escaped_descendant_tests;

// =====================================================================================
// BORNE MACHINE DES SPAWNS MOTEUR (S5-bis) — un process moteur par requête est un COÛT MACHINE, pas
// une lecture. Trois bornes, une seule implémentation, partagée par TOUTES les routes qui spawnent :
// nombre de PROCESS vivants (`EngineGate`), budget de TEMPS et plafond d'OCTETS (`bounded_engine_output`).
//
// CE QUE LE SLOT MESURE (corrigé DEUX FOIS) : un slot est tenu par la VIE DU PROCESS ET DE SES
// DESCENDANTS, pas par la vie de la requête HTTP. (1) Avant, le permis appartenait au future du
// handler : abandonner la requête (client déconnecté) le rendait INSTANTANÉMENT alors que
// `kill_on_drop` ne tue que l'enfant DIRECT — un petit-enfant survivait et la borne ne comptait plus
// rien (mesuré : 20 requêtes abandonnées -> 20 process vivants avec un plafond de 4, sans un seul
// refus). Le permis est donc MOVÉ dans un superviseur DÉTACHÉ (`tokio::spawn`) que l'abandon ne peut
// pas annuler. (2) Mais tenir le slot « jusqu'à la mort du GROUPE » restait une FORME : un descendant
// qui QUITTE le groupe (`setsid`/double-fork) n'était ni tué ni compté (mesuré à nouveau : 40
// descendants vivants après 40 abandons, plafond 4, aucun refus). Le superviseur balaie désormais AUSSI
// les descendants détachés par deux HÉRITAGES qu'un détachement ne défait pas (marqueur d'environnement
// + chaîne de parenté fermée par subreaper — cf. `kill_and_reap_spawn`), PUIS rend le slot.
//
// PAR CONSTRUCTION (vérifié par le compilateur) : `EnginePermit` et `EngineGate::try_acquire` sont
// PRIVÉS À CE MODULE — aucun autre fichier ne peut nommer le type, donc aucun ne peut prendre, tenir ni
// rendre un slot. Dans ce module il y a exactement UNE prise (`bounded_engine_output`) et UN `drop`
// (le superviseur, après la mort du groupe). Le plafond franchi n'est plus un `Option::None` que
// l'appelant peut jeter, mais une VARIANTE D'ERREUR NOMMÉE (`EngineBoundErr::Busy`) qu'il doit traiter.
//
// CE QUI EST GARANTI, ET RIEN DE PLUS : (1) au-delà du plafond, la prise échoue -> `Busy` (jamais de
// file d'attente muette) ; (2) au-delà du budget, le groupe est SIGTERM puis SIGKILL ; (3) au-delà du
// plafond d'octets, la collecte s'arrête et le groupe est tué — aucune sortie partielle rendue comme
// complète ; (4) sur TOUS les chemins (succès, temps, octets, abandon client), le groupe est tué et
// RÉCOLTÉ avant que le slot ne soit rendu et avant que la réponse ne parte. Limite mesurable : si un
// membre du groupe survit à SIGKILL (état D), l'attente est bornée (cf. `kill_and_reap_group`), le slot
// est rendu et un log le dit — c'est une borne d'attente, pas une promesse d'omnipotence.
// =====================================================================================

/// Plafond de process moteur VIVANTS, relu dans l'ENV À CHAQUE PRISE (donc modifiable sans redémarrer,
/// contrairement à un `OnceLock` dimensionné au premier appel). Valeur d'env absente/invalide/0 => le
/// défaut du site d'appel. Compteur PROCESS-GLOBAL : la borne est celle de la MACHINE, pas d'une session.
pub(crate) struct EngineGate {
    in_flight: std::sync::atomic::AtomicUsize,
    env_var: &'static str,
    default_max: usize,
}

/// Réservation d'un slot. PRIVÉE AU MODULE (pas `pub(crate)`) : aucun autre module ne peut nommer ce
/// type, donc aucun ne peut détenir un slot ni décider quand il est rendu. Le seul détenteur possible
/// est le superviseur détaché de `bounded_engine_output`, qui le libère après la mort du groupe.
struct EnginePermit {
    gate: &'static EngineGate,
}

impl EngineGate {
    pub(crate) const fn new(env_var: &'static str, default_max: usize) -> Self {
        Self { in_flight: std::sync::atomic::AtomicUsize::new(0), env_var, default_max }
    }

    /// Plafond EFFECTIF au moment de l'appel (lecture d'env, jamais figée).
    fn max(&self) -> usize {
        std::env::var(self.env_var)
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(self.default_max)
    }

    /// Prend un slot SANS ATTENDRE. `None` => plafond atteint. PRIVÉE : le seul appelant possible est
    /// `bounded_engine_output`, qui transforme le `None` en `EngineBoundErr::Busy` (erreur nommée).
    fn try_acquire(&'static self) -> Option<EnginePermit> {
        let max = self.max();
        self.in_flight
            .fetch_update(std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst, |n| {
                if n < max { Some(n + 1) } else { None }
            })
            .ok()?;
        Some(EnginePermit { gate: self })
    }

    /// Nom de la variable d'env qui règle ce plafond — pour que le refus la NOMME à l'exploitant.
    fn env_var(&self) -> &'static str {
        self.env_var
    }
}

impl Drop for EnginePermit {
    fn drop(&mut self) {
        self.gate.in_flight.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Slots des spawns moteur de LECTURE (catalogue de techniques, workflows intégrés, rendu du livrable
/// DOCX/PDF, collecteur de détections). Distinct des slots du dry-plan : une rafale de lectures ne doit
/// pas affamer l'opérateur, et réciproquement. Le total de process moteur vivants est donc la SOMME des
/// trois plafonds (lecture + opérateur + dry-plan), pas l'un d'eux.
pub(crate) static ENGINE_GATE: EngineGate = EngineGate::new("FORGE_ENGINE_MAX_CONCURRENT", 4);

/// Slots des spawns moteur déclenchés par un OPÉRATEUR authentifié (import de scan `POST /api/import`,
/// re-probe du registre `POST /api/modules/refresh` et son appel de BOOT). Gate SÉPARÉE de la lecture
/// pour deux raisons mesurées : une rafale de lectures viewer ne doit pas faire échouer un import
/// opérateur, et 40 refresh concurrents ne doivent pas rendre une lecture viewer 50× plus lente
/// (mesuré 0,21 s -> 11,4 s avant borne). Défaut 2.
pub(crate) static ENGINE_OPERATOR_GATE: EngineGate = EngineGate::new("FORGE_ENGINE_OPERATOR_MAX_CONCURRENT", 2);

/// Budget de temps par défaut d'un spawn moteur de lecture (`FORGE_ENGINE_TIMEOUT`).
pub(crate) const ENGINE_TIMEOUT_DEFAULT_SECS: u64 = 120;

/// Budget EFFECTIF, relu à l'appel.
pub(crate) fn engine_timeout_secs() -> u64 {
    std::env::var("FORGE_ENGINE_TIMEOUT")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(ENGINE_TIMEOUT_DEFAULT_SECS)
}

/// Plafond d'octets collectés en RAM pour une sortie TEXTE de moteur (catalogue JSON, sortie du
/// dry-plan). Constante : ce n'est pas un réglage d'exploitation mais une digue anti-OOM.
pub(crate) const ENGINE_TEXT_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Idem pour une sortie BINAIRE (DOCX/PDF du livrable) — plus haut, un rapport est plus gros qu'un JSON.
pub(crate) const ENGINE_BINARY_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Sortie d'un spawn moteur BORNÉ.
pub(crate) struct EngineOutput {
    pub(crate) status: std::process::ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Échec d'un spawn borné. Chaque variante est EXPLICITE côté appelant (jamais un silence). `Busy` est
/// une VARIANTE, pas un `None` : un appelant ne peut plus « perdre » le plafond franchi en le confondant
/// avec une absence de dépendance (c'est ce que faisait `try_acquire()?` sur le chemin DOCX/PDF).
pub(crate) enum EngineBoundErr {
    /// plafond de process VIVANTS atteint — AUCUN process n'a été spawné. Porte la variable et sa valeur.
    Busy { var: &'static str, max: usize },
    /// budget de temps dépassé (secondes) — le groupe a été tué.
    Timeout(u64),
    /// plafond d'octets dépassé (octets) — le groupe a été tué, rien n'est rendu.
    TooLarge(usize),
    /// requête abandonnée par le client — le groupe a été tué, personne n'attend la réponse.
    Abandoned,
    /// spawn/IO impossible (moteur absent, pipe cassé…).
    Io(String),
}

impl EngineBoundErr {
    /// Message destiné à l'exploitant : il NOMME la borne franchie et la variable qui la règle.
    pub(crate) fn why(&self) -> String {
        match self {
            EngineBoundErr::Busy { var, max } => format!("trop de spawns moteur en cours ({var}={max}) — réessayez dans un instant"),
            EngineBoundErr::Timeout(s) => format!("moteur interrompu au-delà de {s}s (FORGE_ENGINE_TIMEOUT) — process arrêté, aucune sortie partielle rendue"),
            EngineBoundErr::TooLarge(n) => format!("sortie moteur au-delà de {n} octets — process arrêté, aucune sortie partielle rendue"),
            EngineBoundErr::Abandoned => "requête abandonnée par le client — moteur arrêté".to_string(),
            EngineBoundErr::Io(e) => format!("spawn échoué: {e}"),
        }
    }
}

// -------------------------------------------------------------------------------------
// IDENTIFIER UN DESCENDANT QUI A QUITTÉ LE GROUPE — deux propriétés HÉRITÉES, pas une liste de formes
// -------------------------------------------------------------------------------------
// Le groupe de session (`setsid`+`killpg`) est le chemin RAPIDE, mais c'est une FORME : `setsid` /
// double-fork en sortent, donc un descendant détaché n'était ni compté ni tué (mesuré : 40 descendants
// vivants après 40 requêtes abandonnées, plafond 4, aucun refus). Ce que le descendant ne peut PAS
// éviter en se détachant, ce sont deux héritages posés AVANT son existence :
//
//   1. L'ENVIRONNEMENT. `FORGE_ENGINE_SPAWN=<token unique>` est posé par `bounded_engine_output`
//      lui-même (pas par l'appelant), et fork/exec recopient l'environnement — `setsid` et le
//      double-fork n'y changent rien. C'est EXACTEMENT le mécanisme que le moteur Python a dû
//      construire pour la même raison (`forge/modules/_daemon_reap.py` : « le daemon est souvent
//      DÉTACHÉ (setsid/double-fork) -> il ÉCHAPPE au reap par groupe de processus »).
//   2. LA CHAÎNE DE PARENTÉ. Le leader du spawn est marqué `PR_SET_CHILD_SUBREAPER` (Linux) : un
//      descendant orphelin (double-fork) est ré-attaché AU LEADER au lieu d'`init`. Un process ne
//      choisit pas son parent — cette propriété tient même si le descendant a REMPLACÉ son
//      environnement (`env -i`, re-exec avec un environ vide), tant que le leader vit.
//
// LIMITES MESURÉES (écrites, pas contournées) :
//   - hors Linux, `/proc` n'existe pas : les deux scans rendent une liste VIDE et la garde retombe sur
//     le kill de groupe seul (no-op sûr, jamais de kill à l'aveugle) — cf. docs/PLATFORMS.md ;
//   - un descendant qui remplace son environnement ET dont le leader est DÉJÀ mort (chemin nominal,
//     où le leader a rendu la main avant le balayage) n'est plus rattachable : il n'est ni tué ni
//     compté. Résidu MESURÉ et documenté (`docs/HTTP_API.md`), pas une promesse d'omnipotence.

/// Variable d'environnement portant le marqueur unique d'un spawn moteur borné. Miroir Rust de
/// `FORGE_RUN_MARKER` (`forge/modules/_daemon_reap.py`).
pub(crate) const ENGINE_SPAWN_MARKER_ENV: &str = "FORGE_ENGINE_SPAWN";

/// Descendants d'un spawn encore vivants, par les DEUX héritages ci-dessus, en UNE seule passe sur
/// `/proc` : (a) `environ` porte l'entrée NUL-délimitée COMPLÈTE `FORGE_ENGINE_SPAWN=<token>` (jamais
/// une sous-chaîne ; le token est unique donc aucun faux positif, et un moteur concurrent n'est jamais
/// touché) ; (b) le pid descend de `leader` par la chaîne `ppid` (fermée par le subreaper). Exclut
/// soi-même, `init` et le leader. Best-effort : un `/proc` illisible n'entraîne AUCUN kill.
#[cfg(target_os = "linux")]
fn spawn_descendants(leader: i32, token: &str) -> Vec<i32> {
    let me = std::process::id() as i32;
    let needle = format!("{ENGINE_SPAWN_MARKER_ENV}={token}").into_bytes();
    let mut marked: Vec<i32> = Vec::new();
    let mut parent: Vec<(i32, i32)> = Vec::new();
    let entries = match std::fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return Vec::new(), // pas de /proc -> aucune victime (no-op sûr)
    };
    for e in entries.flatten() {
        let pid = match e.file_name().to_string_lossy().parse::<i32>() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if pid <= 1 || pid == me {
            continue;
        }
        if let Ok(st) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            // le champ `comm` peut contenir espaces ET parenthèses -> on coupe à la DERNIÈRE `)`.
            if let Some((_, tail)) = st.rsplit_once(')') {
                if let Some(ppid) = tail.split_whitespace().nth(1).and_then(|v| v.parse::<i32>().ok()) {
                    parent.push((pid, ppid));
                }
            }
        }
        if let Ok(env) = std::fs::read(format!("/proc/{pid}/environ")) {
            if env.split(|&b| b == 0).any(|entry| entry == needle) {
                marked.push(pid);
            }
        }
    }
    // fermeture transitive de la parenté depuis le leader (le leader lui-même est exclu du résultat).
    let mut tree: Vec<i32> = Vec::new();
    let mut frontier = vec![leader];
    while let Some(cur) = frontier.pop() {
        for &(pid, ppid) in &parent {
            if ppid == cur && pid != leader && !tree.contains(&pid) {
                tree.push(pid);
                frontier.push(pid);
            }
        }
    }
    for pid in tree {
        if !marked.contains(&pid) {
            marked.push(pid);
        }
    }
    marked.retain(|&p| p != leader);
    marked
}

#[cfg(not(target_os = "linux"))]
fn spawn_descendants(_leader: i32, _token: &str) -> Vec<i32> {
    Vec::new() // pas de /proc : aucun kill à l'aveugle (cf. docs/PLATFORMS.md)
}

/// Vrai si `pid` existe et n'est pas un zombie déjà récolté. `kill(pid,0)` : test d'existence pur.
#[cfg(unix)]
fn pid_alive(pid: i32) -> bool {
    pid > 1 && unsafe { libc::kill(pid, 0) == 0 }
}

#[cfg(unix)]
fn signal_all(pids: &[i32], sig: i32) {
    for &p in pids {
        if p > 1 {
            unsafe {
                libc::kill(p, sig);
            }
        }
    }
}

/// Tue le spawn ENTIER puis RÉCOLTE, avant que le slot ne soit rendu. Ordre (et raison de chaque étape) :
/// (0) INVENTAIRE des descendants AVANT tout kill — tant que le leader vit, la chaîne de parenté est
/// fermée (subreaper) et le marqueur hérité est lisible ; tuer d'abord perdrait l'attribution ;
/// (1) SIGTERM aux évadés inventoriés (PID exacts) ; (2) l'enfant DIRECT est SIGKILLé puis `wait()` —
/// un zombie non récolté ferait répondre « vivant » à `group_alive` (cf. son doc-comment) et le slot
/// serait tenu pour rien ; (3) SIGTERM au GROUPE, et SEULEMENT s'il a encore un membre (signaler un
/// pgid déjà libéré viserait un PID recyclé, donc étranger) ; (4) grâce PARTAGÉE
/// (`CANCEL_GRACE_SECS`) pendant laquelle on sonde groupe ET évadés ; (5) SIGKILL des deux, sur un
/// inventaire RAFRAÎCHI (un descendant peut naître pendant la grâce) ; (6) sonde bornée de la
/// disparition effective. Le budget d'attente est celui d'AVANT (grâce puis `GROUP_REAP_POLLS`
/// sondes) : fermer l'évasion n'allonge pas la fenêtre pendant laquelle le slot reste tenu.
#[cfg(unix)]
async fn kill_and_reap_spawn(child: &mut tokio::process::Child, pgid: i32, token: &str) {
    // (0) inventaire AVANT de tuer.
    let mut victims = spawn_descendants(pgid, token);
    // (1) SIGTERM aux évadés : des PID EXACTS, relevés à l'instant (jamais un pgid périmé).
    signal_all(&victims, libc::SIGTERM);
    // (2) récolte de l'enfant direct AVANT de tester le groupe : un zombie non récolté ferait
    //     répondre « vivant » à `group_alive` et on signalerait un groupe qui n'existe plus.
    let _ = child.start_kill();
    let _ = child.wait().await;
    // (3) le groupe n'est signalé QUE s'il a encore un membre. Signaler un pgid déjà libéré n'est pas
    //     un no-op inoffensif à terme : un PID recyclé rendrait le signal ÉTRANGER (le chemin nominal
    //     passe ici avec un leader déjà mort et récolté).
    let group_live = pgid > 1 && group_alive(pgid);
    if group_live {
        kill_group(pgid);
    }
    if !group_live && !victims.iter().any(|&p| pid_alive(p)) {
        return; // cas nominal : rien à attendre, on ne dort pas.
    }
    // (4) grâce PARTAGÉE groupe + évadés (même budget qu'avant l'ajout des évadés).
    let step = std::time::Duration::from_millis(100);
    let mut waited = std::time::Duration::ZERO;
    let grace = std::time::Duration::from_secs(CANCEL_GRACE_SECS);
    while waited < grace {
        if (pgid <= 1 || !group_alive(pgid)) && !victims.iter().any(|&p| pid_alive(p)) {
            return; // sorti proprement dans la grâce -> pas de SIGKILL
        }
        tokio::time::sleep(step).await;
        waited += step;
    }
    // (5) dernier ressort : SIGKILL. Inventaire RAFRAÎCHI — un descendant né pendant la grâce hérite
    // du même marqueur, donc il est vu ici même s'il n'existait pas à l'étape (0).
    for p in spawn_descendants(pgid, token) {
        if !victims.contains(&p) {
            victims.push(p);
        }
    }
    if pgid > 1 && group_alive(pgid) {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    signal_all(&victims, libc::SIGKILL);
    // (6) sonde bornée de la disparition effective.
    for _ in 0..GROUP_REAP_POLLS {
        if (pgid <= 1 || !group_alive(pgid)) && !victims.iter().any(|&p| pid_alive(p)) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let survivors: Vec<i32> = victims.into_iter().filter(|&p| pid_alive(p)).collect();
    eprintln!(
        "[forge] moteur: spawn {pgid} encore vivant après SIGKILL (groupe={} évadés={survivors:?}) — slot rendu à la borne d'attente",
        group_alive(pgid)
    );
}

#[cfg(not(unix))]
async fn kill_and_reap_spawn(child: &mut tokio::process::Child, _pgid: i32, _token: &str) {
    let _ = child.start_kill();
    let _ = child.wait().await;
}

/// Sondes de 50 ms après le SIGKILL avant d'abandonner (borne D'ATTENTE, pas une promesse) : 2,5 s.
const GROUP_REAP_POLLS: usize = 50;

/// Fenêtre de DRAINAGE des pipes APRÈS la mort du process moteur. Ce n'est PAS une attente de fermeture
/// du pipe : c'est le temps laissé aux lectures pour vider ce que le moteur a écrit AVANT de sortir.
///
/// POURQUOI ELLE EXISTE (mesuré). La collecte s'arrêtait quand les pipes atteignaient EOF. Or un
/// DESCENDANT qui hérite du pipe stdout — le comportement PAR DÉFAUT d'un `fork`/`Popen` SANS
/// redirection, et `forge/modules/_daemon_reap.py` prouve que des daemons détachés existent dans ce
/// produit — tient ce pipe ouvert après la sortie du moteur. Attendre EOF facturait alors à une requête
/// RÉUSSIE le BUDGET MOTEUR ENTIER, et jetait la sortie valide : mesuré sur le binaire, `GET
/// /api/techniques` avec un descendant qui hérite du pipe et MEURT pourtant au SIGTERM — 5,127–5,136 s
/// à `FORGE_ENGINE_TIMEOUT=5`, 9,130–9,140 s à 9 (donc indexé sur le BUDGET, pas sur `CANCEL_GRACE_SECS`),
/// et 120,061 s au DÉFAUT LIVRÉ, corps `{"error":"techniques_unavailable"}` alors que le moteur était
/// sorti en 0 avec une sortie valide. Le BOOT lui-même (sonde du registre) subissait la même attente :
/// 120,66 s entre le lancement et le `listen`, contre 1,31 s après ce correctif.
///
/// CE QU'ELLE COÛTE, ET CE QU'ELLE COUPE. Sur le chemin nominal (personne d'autre ne tient le pipe),
/// EOF arrive AVEC la mort du process : la fenêtre n'est jamais consommée (mesuré 0,030–0,040 s de
/// bout en bout). Quand un descendant tient le pipe, la lecture est COUPÉE au bout de cette fenêtre et
/// la sortie déjà collectée est rendue — ELLE N'EST PAS TRONQUÉE : contrôle mesuré avec 5 MiB de sortie
/// valide ET un descendant qui hérite du pipe, corps rendu 5 243 025 octets (`pad` = 5 242 880 exact),
/// JSON valide, 0,79 s ; le même contrôle AVANT rendait 351 octets d'erreur en 5,13 s, les 5 MiB jetés.
/// CE QUE ÇA NE CAPTURE PLUS, dit plutôt que tu : une sortie écrite par un DESCENDANT APRÈS la mort du
/// moteur n'est plus attendue (elle l'était, au prix ci-dessus).
const PIPE_DRAIN_AFTER_EXIT: std::time::Duration = std::time::Duration::from_millis(250);

/// Pompe un flux du moteur dans `sink` jusqu'à EOF ou dépassement de `cap` (+1 octet suffit à DÉTECTER
/// le dépassement sans collecter davantage). Le `sink` est PARTAGÉ avec le superviseur : si la lecture
/// est COUPÉE (descendant qui tient le pipe), ce qui a déjà été lu reste lisible — c'est ce qui permet
/// de RENDRE la sortie du moteur au lieu de la jeter. Celui qui atteint le plafond TUE le groupe : sans
/// ça, on cesse de lire un pipe que l'enfant continue de remplir -> il se bloque, et le dépassement
/// d'OCTETS dégénère en dépassement de TEMPS (mesuré).
async fn pump_into<R: tokio::io::AsyncRead + Unpin>(
    mut r: R,
    sink: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    cap: u64,
    pgid: i32,
) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = r.read(&mut buf).await?;
        if n > 0 {
            total += n as u64;
            if let Ok(mut s) = sink.lock() {
                s.extend_from_slice(&buf[..n]);
            }
        }
        if total > cap {
            kill_group(pgid);
            return Ok(());
        }
        if n == 0 {
            return Ok(());
        }
    }
}

/// Spawne `cmd` et collecte sa sortie SOUS TROIS BORNES, ET C'EST LE SEUL ENDROIT DU BINAIRE OÙ UN SLOT
/// DE CONCURRENCE MOTEUR EST PRIS ET RENDU (`EnginePermit` est privé à ce module : le compilateur
/// interdit à tout autre fichier de nommer, détenir ou libérer un slot).
///
/// - `gate` : le plafond à appliquer (lecture/opérateur/dry-plan). Plafond atteint => `Busy`, AUCUN spawn.
/// - `budget` : temps de mur du travail moteur. Dépassé => `Timeout`, groupe tué.
/// - `max_bytes` : octets collectés PAR FLUX. Dépassé => `TooLarge`, groupe tué, rien n'est rendu.
/// - `stdin_data` : entrée optionnelle (délégation DOCX/PDF).
///
/// LE SLOT EST TENU PAR LA VIE DU PROCESS, PAS PAR CELLE DE LA REQUÊTE : la supervision tourne dans une
/// tâche DÉTACHÉE que l'abandon du handler (client déconnecté) ne peut pas annuler. Elle observe cet
/// abandon (`tx.closed()`), tue le spawn, attend sa mort, rend le slot, puis répond.
///
/// CE QUI EST TUÉ, ET COMMENT ON LE TROUVE (cf. `kill_and_reap_spawn`) : le GROUPE de session (chemin
/// rapide) PLUS tout descendant qui l'a QUITTÉ (`setsid`/double-fork), retrouvé par deux héritages
/// qu'un détachement ne défait pas — le marqueur d'environnement unique posé ici même, et la chaîne de
/// parenté fermée par `PR_SET_CHILD_SUBREAPER` sur le leader. Quand cette fonction rend la main, ni le
/// groupe ni ces descendants ne sont vivants.
///
/// RÉSIDU CONNU ET MESURÉ, à ne pas sur-promettre : un descendant qui SE PRIVE DU MARQUEUR et dont le
/// leader est DÉJÀ mort n'est rattachable par aucun des deux héritages — il survit, et le slot est rendu.
/// Ce n'est PAS cher pour lui : il n'a pas à jeter son environnement (`env -i`), il lui suffit d'en
/// retirer UNE variable, celle nommée juste en dessous (`env -u FORGE_ENGINE_SPAWN` -> 7 survivants,
/// identique à `env -i`, mesuré). L'héritage est PASSIF ; un acte délibéré le défait.
/// LIMITE DE MÊME CLASSE, non couverte : un travail DÉLÉGUÉ À UN NON-DESCENDANT (`systemd-run --user`)
/// sort du domaine de la propriété (il n'hérite ni du marqueur ni de la parenté) — mesuré : 4 requêtes
/// abandonnées laissent 5 process vivants et rendent leur slot aussitôt.
/// COÛT SUR LE CHEMIN NOMINAL — DEUX FORMES DE DESCENDANT, DEUX PRIX, MESURÉS SÉPARÉMENT (une seule
/// forme avait été mesurée, et son chiffre généralisé à tort ; cf. `PIPE_DRAIN_AFTER_EXIT`) :
///   - descendant qui REDIRIGE ses fd (`>/dev/null`) et MEURT au SIGTERM : 0,133–0,146 s ;
///   - descendant qui REDIRIGE ses fd et IGNORE SIGTERM : il tient le slot jusqu'au SIGKILL de
///     `CANCEL_GRACE_SECS` — 5,17–5,24 s (INCHANGÉ par ce correctif) ;
///   - descendant qui HÉRITE du pipe stdout (défaut d'un `fork`/`Popen` sans redirection) : 0,380–0,396 s
///     APRÈS ce correctif, contre le BUDGET MOTEUR ENTIER avant (5,13 s à `FORGE_ENGINE_TIMEOUT=5`,
///     9,13 s à 9, 120,061 s au défaut livré) — et la sortie valide était JETÉE ;
///   - aucun descendant : 0,030–0,040 s.
/// CE QUE CE CHOIX COÛTE AILLEURS, dit et mesuré : un moteur qui FERME ses deux pipes puis se BLOQUE
/// n'est plus borné par « EOF + `CANCEL_GRACE_SECS` » mais par `budget` — mesuré à
/// `FORGE_ENGINE_TIMEOUT=9` : 9,128–9,141 s contre 5,130–5,145 s avant. L'issue est la même (`Timeout`,
/// groupe tué, aucune sortie partielle rendue) ; seule l'attente change, et elle ne dépasse jamais le
/// budget annoncé.
/// Hors Linux, `/proc` n'existe pas : la garde retombe sur le kill de groupe seul. Toutes ces limites
/// sont écrites dans `docs/HTTP_API.md`.
pub(crate) async fn bounded_engine_output(
    gate: &'static EngineGate,
    mut cmd: tokio::process::Command,
    budget: std::time::Duration,
    max_bytes: usize,
    stdin_data: Option<Vec<u8>>,
) -> Result<EngineOutput, EngineBoundErr> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // (1) SLOT — pris ICI, avant tout spawn. Plafond atteint => erreur NOMMÉE, aucun process créé.
    let permit = match gate.try_acquire() {
        Some(p) => p,
        None => return Err(EngineBoundErr::Busy { var: gate.env_var(), max: gate.max() }),
    };
    // MARQUEUR HÉRITÉ — posé ICI, au seul endroit qui prend un slot, jamais par l'appelant : un site
    // d'appel ne peut donc pas l'oublier, et tout process issu de ce spawn le porte (fork/exec
    // recopient l'environnement, `setsid`/double-fork n'y changent rien). Token unique par spawn
    // (CSPRNG) -> le balayage ne peut viser qu'un descendant de CE spawn.
    let marker = crate::gen_token();
    cmd.env(ENGINE_SPAWN_MARKER_ENV, &marker);
    cmd.stdin(if stdin_data.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    spawn_setsid_subreaper(&mut cmd); // PGID = PID de l'enfant (kill du GROUPE) + adoption des orphelins
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        // AUCUN process n'existe : rendre le slot ici (drop de `permit`) ne peut rien laisser fuir.
        Err(e) => return Err(EngineBoundErr::Io(e.to_string())),
    };
    let pgid = child.id().map_or(0, |p| p as i32);
    let mut stdin = child.stdin.take();
    let out = child.stdout.take();
    let err = child.stderr.take();
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<EngineOutput, EngineBoundErr>>();
    // (2) SUPERVISEUR DÉTACHÉ — il possède le permis, l'enfant et le pgid. `tokio::spawn` : son cycle de
    // vie est celui du RUNTIME, pas celui du future du handler ; abandonner la requête ne l'annule pas.
    tokio::spawn(async move {
        let mut tx = tx;
        let cap = max_bytes as u64;
        let out_sink = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let err_sink = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let pipes = match (out, err) {
            (Some(o), Some(e)) => Some((o, e)),
            _ => None,
        };
        // lecture CONCURRENTE des deux flux (sinon un pipe plein bloque l'enfant), chacune plafonnée à
        // max_bytes+1 (cf. `pump_into`). Les tâches écrivent dans des tampons PARTAGÉS : ce qui a été lu
        // reste récupérable même si la lecture est coupée.
        let (mut o_task, mut e_task) = match pipes {
            Some((o, e)) => (
                Some(tokio::spawn(pump_into(o.take(cap + 1), out_sink.clone(), cap, pgid))),
                Some(tokio::spawn(pump_into(e.take(cap + 1), err_sink.clone(), cap, pgid))),
            ),
            None => (None, None),
        };
        // stdin écrit dans SA tâche : alimenter le moteur ne séquence plus la lecture de sa sortie.
        let w_task = tokio::spawn(async move {
            if let (Some(mut w), Some(data)) = (stdin.take(), stdin_data) {
                let _ = w.write_all(&data).await;
                drop(w); // EOF pour l'enfant
            }
        });
        let work = async {
            let (ot, et) = match (o_task.as_mut(), e_task.as_mut()) {
                (Some(o), Some(e)) => (o, e),
                _ => return Err(EngineBoundErr::Io("pipes stdout/stderr indisponibles".into())),
            };
            // (a) LE TRAVAIL DU MOTEUR SE TERMINE QUAND LE PROCESS MOTEUR SORT — pas quand le dernier
            //     détenteur du pipe le ferme. C'est la MÊME règle que celle déjà écrite au-dessus pour le
            //     slot (« tenu par la vie du PROCESS »), appliquée aussi à la COLLECTE.
            let status = child.wait().await.map_err(|e| EngineBoundErr::Io(e.to_string()))?;
            // (b) le moteur est SORTI : ce qu'il a écrit est déjà dans le pipe. On draine brièvement puis
            //     on COUPE — attendre la fermeture d'un pipe HÉRITÉ par un descendant facturerait le
            //     budget moteur entier à une requête réussie (cf. `PIPE_DRAIN_AFTER_EXIT`).
            let _ = tokio::time::timeout(PIPE_DRAIN_AFTER_EXIT, async {
                let _ = (&mut *ot).await;
                let _ = (&mut *et).await;
            })
            .await;
            ot.abort();
            et.abort();
            let ob = out_sink.lock().map(|g| g.clone()).unwrap_or_default();
            let eb = err_sink.lock().map(|g| g.clone()).unwrap_or_default();
            if ob.len() > max_bytes || eb.len() > max_bytes {
                return Err(EngineBoundErr::TooLarge(max_bytes));
            }
            Ok(EngineOutput { status, stdout: ob, stderr: eb })
        };
        // ABANDON CLIENT : `tx.closed()` se résout quand le récepteur est libéré, c.-à-d. quand le future
        // du handler est abandonné. On ne rend PAS le slot pour autant — on part tuer le groupe.
        let outcome = tokio::select! {
            r = tokio::time::timeout(budget, work) => match r {
                Ok(inner) => inner,
                Err(_) => Err(EngineBoundErr::Timeout(budget.as_secs())),
            },
            _ = tx.closed() => Err(EngineBoundErr::Abandoned),
        };
        // Plus personne n'écoute les pipes : les lectures et l'alimentation stdin sont coupées, quel que
        // soit le chemin de sortie (une tâche de lecture laissée vivante tiendrait le pipe d'un
        // descendant jusqu'à la fin des temps).
        w_task.abort();
        if let Some(t) = o_task.as_ref() {
            t.abort();
        }
        if let Some(t) = e_task.as_ref() {
            t.abort();
        }
        // (3) MORT DU SPAWN (groupe + descendants détachés) puis — et seulement ensuite — RESTITUTION
        // DU SLOT. Unique site de `drop`.
        kill_and_reap_spawn(&mut child, pgid, &marker).await;
        drop(permit);
        let _ = tx.send(outcome);
    });
    match rx.await {
        Ok(r) => r,
        // le superviseur ne peut disparaître qu'à l'arrêt du runtime ; on ne rend jamais un faux succès.
        Err(_) => Err(EngineBoundErr::Io("superviseur de spawn moteur perdu".into())),
    }
}
