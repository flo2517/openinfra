//! The one-moment read of a volume in use (ADR-057 Amendment 6).
//!
//! A CRASH_CONSISTENT pass pauses every container that mounts the volume, flushes
//! the file system, reads the volume, and resumes. The workload always resumes:
//! on error, at the ceiling, and after an Agent restart during a pause. A durable
//! record names the containers the Agent intends to pause, written before the
//! first pause and cleared only after every one has resumed. Containers that are
//! not paused are never unpaused.
//!
//! The Docker operations sit behind [`Runtime`], so the logic is tested without
//! Docker. The bollard implementation is a separate step.

use std::collections::BTreeSet;
use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Mutex;
use std::time::Duration;

/// The pause ceiling when the Agent sets none (Amendment 6). The tenant sees it
/// before signing an order. A volume whose read needs longer fails with it named.
pub const DEFAULT_PAUSE_CEILING: Duration = Duration::from_secs(60);

/// One container that mounts the volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub container: String,
    /// False when the container is not run by this Agent. Such a writer cannot be
    /// paused or accounted for, so the pass is refused.
    pub agent_owned: bool,
    /// The workload the container runs (the executor's `openinfra.workload_id`
    /// label). A writer of another workload, or with none, is refused: the pass
    /// reads only the one tenant's volume.
    pub workload_id: Option<String>,
}

/// The container operations a pause needs. Errors are messages, not typed, so the
/// implementation can wrap any client.
pub trait Runtime: Send + Sync {
    fn mounts(&self, volume: &Path) -> Result<Vec<Mount>, String>;
    fn is_paused(&self, container: &str) -> Result<bool, String>;
    /// Whether the container is one this Agent runs (its managed label). Recovery
    /// resumes only those: a record that names another container is never acted on.
    fn agent_owned(&self, container: &str) -> Result<bool, String>;
    fn pause(&self, container: &str) -> Result<(), String>;
    fn unpause(&self, container: &str) -> Result<(), String>;
}

/// Flushes a volume's file system to stable storage.
pub trait Flush: Send + Sync {
    fn flush(&self, volume: &Path) -> io::Result<()>;
}

/// `syncfs(2)` on the volume's file system.
pub struct SyncFs;

impl Flush for SyncFs {
    fn flush(&self, volume: &Path) -> io::Result<()> {
        let dir = File::open(volume)?;
        // SAFETY: the descriptor is valid for the lifetime of `dir`.
        if unsafe { libc::syncfs(dir.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PauseError {
    #[error("a snapshot pass or a recovery is already running in this Agent; this pass is refused and pauses nothing")]
    PassRunning,
    #[error("the pass lost its pauses before its end ({0}); it publishes nothing")]
    PausesLost(String),
    #[error("a container that is not run by this Agent mounts the volume; the pass is refused")]
    OtherWriter,
    #[error("container {0} mounts the volume for another workload, or for none; the pass is refused and pauses nothing")]
    OtherWorkload(String),
    #[error("container {0} started to mount the volume after the pauses; the pass is refused and publishes nothing")]
    WriterAppeared(String),
    #[error("a container start on volume {0} has not answered yet; the pass is refused and pauses nothing")]
    StartInFlight(String),
    #[error("the read needed longer than the {0:?} pause ceiling, so the pass failed and publishes nothing; this volume needs a longer ceiling than the Agent allows")]
    CeilingExceeded(Duration),
    #[error("container {0} is paused for a snapshot pass, or mounts a volume that one reads, and cannot be started or resumed until the pass ends")]
    StartRefused(String),
    #[error("a pause record already exists at {0:?}: run recovery first; this pass is refused and pauses nothing")]
    RecordExists(PathBuf),
    #[error("runtime: {0}")]
    Runtime(String),
    #[error("read: {0}")]
    Read(String),
    #[error("flush: {0}")]
    Flush(io::Error),
    #[error("pause record: {0}")]
    Record(#[from] io::Error),
}

impl From<agent_core::gate::GateRefused> for PauseError {
    fn from(e: agent_core::gate::GateRefused) -> Self {
        PauseError::StartRefused(e.0)
    }
}

/// A volume a pass reads: its Docker name (what the gate compares) and the path
/// that holds its data (what the runtime and the read use).
#[derive(Clone, Copy)]
pub struct VolumeRef<'a> {
    pub name: &'a str,
    pub path: &'a Path,
    /// The workload the volume belongs to. Every writer must run it.
    pub workload_id: &'a str,
}

/// The error a runtime returns for a container that no longer exists. A record that
/// names such a container has nothing left to resume, so the release counts it done.
pub const CONTAINER_GONE: &str = "container is gone";

/// The durable list of containers a pause intends to hold. Removed only when all
/// of them have resumed.
pub struct PauseRecord {
    path: PathBuf,
}

impl PauseRecord {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Writes the record and syncs it before any pause. The record is created
    /// exclusively: a record that already exists makes the write fail with
    /// `AlreadyExists`, so two passes can never share one record file.
    pub fn write(&self, ids: &[String]) -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.path)?;
        for id in ids {
            writeln!(f, "{id}")?;
        }
        f.sync_all()?;
        sync_parent(&self.path)
    }

    /// The containers the record names; empty when there is no record.
    pub fn read(&self) -> io::Result<Vec<String>> {
        match fs::read_to_string(&self.path) {
            Ok(s) => Ok(s
                .lines()
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Ok(()) => sync_parent(&self.path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn sync_parent(path: &Path) -> io::Result<()> {
    File::open(agent_core::keyfile::folder_of(path))?.sync_all()
}

/// Resumes the named containers that are paused. A container that is not paused is
/// left alone. The record is cleared only when every one has resumed; otherwise it
/// stays, and the next recovery tries again.
fn release(
    rt: &dyn Runtime,
    record: &PauseRecord,
    ids: &[String],
    clear: bool,
) -> Result<(), PauseError> {
    let mut failed = Vec::new();
    for id in ids {
        match rt.is_paused(id) {
            Ok(false) => {}
            Ok(true) => match rt.agent_owned(id) {
                // Not ours: a record naming it is wrong, and it is never resumed.
                Ok(false) => tracing::error!(
                    container = %id,
                    "a snapshot pause record names a container this Agent does not run; not resumed"
                ),
                Ok(true) => match rt.unpause(id) {
                    Ok(()) => {}
                    Err(e) if e == CONTAINER_GONE => {}
                    Err(e) => failed.push(format!("{id}: {e}")),
                },
                Err(e) if e == CONTAINER_GONE => {}
                Err(e) => failed.push(format!("{id}: {e}")),
            },
            Err(e) if e == CONTAINER_GONE => {}
            Err(e) => failed.push(format!("{id}: {e}")),
        }
    }
    if !failed.is_empty() {
        return Err(PauseError::Runtime(failed.join("; ")));
    }
    // Only the pass's final release clears the record. A watchdog release leaves it
    // in place, so every container a pass pauses is named until the pass ends.
    if clear {
        record.clear()?;
    }
    Ok(())
}

/// Resumes whatever the record names, after an Agent restart. Returns when the
/// record is cleared.
pub fn recover(rt: &dyn Runtime, record: &PauseRecord) -> Result<(), PauseError> {
    let ids = record.read()?;
    release(rt, record, &ids, true)
}

pub use agent_core::gate::{Gate, StartMounts};

/// Recovers a record a crash left, at Agent start. Never raises: a failure is logged
/// and reported as `false`, so the Agent still starts, and the next start tries
/// again. A missing record is nothing to recover.
pub fn recover_at_start(rt: &dyn Runtime, record: &PauseRecord) -> bool {
    if !record.exists() {
        return true;
    }
    match recover(rt, record) {
        Ok(()) => {
            tracing::info!("a snapshot pause record left by a crash was recovered");
            true
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                "a snapshot pause record could not be recovered; the Agent starts anyway and the next start tries again"
            );
            false
        }
    }
}

/// Runs one read of a volume in use under a pause. The workload is resumed before
/// this returns, on every path: when the read finishes, on error, and when the
/// ceiling passes (the watchdog resumes it while the read is still running, and the
/// pass then fails).
pub fn read_in_one_moment<T, E: Display>(
    rt: &dyn Runtime,
    flush: &dyn Flush,
    gate: &Gate,
    record: &PauseRecord,
    volume: VolumeRef<'_>,
    ceiling: Duration,
    read: impl FnOnce() -> Result<T, E>,
) -> Result<T, PauseError> {
    let (volume_name, workload_id, volume) = (volume.name, volume.workload_id, volume.path);
    // PZ9: the whole pass holds the process-wide lock, so the recovery timer cannot
    // resume its containers while it reads them.
    let _pass = gate.begin_pass().ok_or(PauseError::PassRunning)?;
    // A record left by a crash must be recovered first, even when its containers
    // are already paused: otherwise the pass would run with the record still there.
    if record.exists() {
        return Err(PauseError::RecordExists(record.path.clone()));
    }
    // The volume is held by name before the writers are listed, in every
    // branch, so no container can start on it between the list and the read. It is
    // released when this function returns.
    // Refused while a start on the volume has not answered Docker yet.
    gate.hold_volume(volume_name)
        .map_err(|e| PauseError::StartInFlight(e.0))?;
    let _volume_hold = VolumeHold {
        gate,
        volume: volume_name,
    };
    let mounts = rt.mounts(volume).map_err(PauseError::Runtime)?;
    // The tenant match and the Agent-owned check: every writer is the volume's own
    // workload, run by this Agent.
    let writers = writers_of(&mounts, workload_id)?;
    // A container paused before the pass counts as stopped: the pass does not
    // record it, does not pause it, and does not resume it.
    let mut ids = Vec::new();
    for id in &writers {
        if !rt.is_paused(id).map_err(PauseError::Runtime)? {
            ids.push(id.clone());
        }
    }

    if ids.is_empty() {
        confirm_writers(rt, volume, workload_id, &writers)?;
        flush.flush(volume).map_err(PauseError::Flush)?;
        return read().map_err(|e| PauseError::Read(e.to_string()));
    }

    match record.write(&ids) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(PauseError::RecordExists(record.path.clone()));
        }
        Err(e) => return Err(e.into()),
    }
    gate.hold(&ids, volume_name);
    let guard = ResumeOnDrop {
        rt,
        record,
        ids: ids.clone(),
    };

    let expired = AtomicBool::new(false);
    let outcome: Result<Result<T, E>, PauseError> = std::thread::scope(|s| {
        let (cancel, cancelled) = mpsc::channel::<()>();
        let expired_ref = &expired;
        let guard_ref = &guard;
        let ids_ref = &ids;
        // The clock starts before the first pause, so a pause call that hangs is
        // bounded too. A cancel or the end of the pass disconnects the channel.
        s.spawn(move || {
            if let Err(RecvTimeoutError::Timeout) = cancelled.recv_timeout(ceiling) {
                expired_ref.store(true, Ordering::SeqCst);
                let _ = guard_ref.unpause_only();
                // The pass has failed and publishes nothing, so the volume and its
                // containers are released now, even if the read is still running.
                gate.release_all(ids_ref, volume_name);
            }
        });
        let recheck = || confirm_writers(rt, volume, workload_id, &writers);
        let body = pause_then_read(rt, flush, volume, &ids, &expired, &recheck, read);
        drop(cancel);
        body
    });

    // PZ9: a pass whose pauses were lifted under it (the record gone, or a container
    // it paused no longer paused) publishes nothing: its copy is not one moment.
    // Only a pass whose read completed is checked: a failed pass already reports its
    // own error.
    let lost = if expired.load(Ordering::SeqCst) || !matches!(outcome, Ok(Ok(_))) {
        None
    } else {
        pauses_lost(rt, record, &ids).err()
    };
    let resumed = guard.resume();
    gate.release_all(&ids, volume_name);
    if expired.load(Ordering::SeqCst) {
        return Err(PauseError::CeilingExceeded(ceiling));
    }
    resumed?;
    if let Some(reason) = lost {
        return Err(PauseError::PausesLost(reason));
    }
    match outcome {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(PauseError::Read(e.to_string())),
        Err(e) => Err(e),
    }
}

/// Ok while the pass's record is on disk and every container it paused is still
/// paused. Checked at the end of the pass, before anything is resumed.
fn pauses_lost(rt: &dyn Runtime, record: &PauseRecord, ids: &[String]) -> Result<(), String> {
    if !record.exists() {
        return Err("the pause record is gone".into());
    }
    for id in ids {
        match rt.is_paused(id) {
            Ok(true) => {}
            Ok(false) => return Err(format!("container {id} is no longer paused")),
            Err(error) => return Err(format!("container {id} could not be checked: {error}")),
        }
    }
    Ok(())
}

/// Pauses the containers, flushes, and reads. The read never starts once the ceiling
/// has passed, because the watchdog has already resumed the workload.
fn pause_then_read<T, E: Display>(
    rt: &dyn Runtime,
    flush: &dyn Flush,
    volume: &Path,
    ids: &[String],
    expired: &AtomicBool,
    recheck: &dyn Fn() -> Result<(), PauseError>,
    read: impl FnOnce() -> Result<T, E>,
) -> Result<Result<T, E>, PauseError> {
    for id in ids {
        // No container is paused once the ceiling has passed: the watchdog has
        // already resumed the ones paused so far, and the final release resumes
        // the rest.
        if expired.load(Ordering::SeqCst) {
            return Err(PauseError::Runtime(
                "the ceiling passed before every container was paused".into(),
            ));
        }
        rt.pause(id)
            .map_err(|e| PauseError::Runtime(format!("pause {id}: {e}")))?;
    }
    if expired.load(Ordering::SeqCst) {
        return Err(PauseError::Runtime(
            "the ceiling passed during a pause call".into(),
        ));
    }
    // The writers are listed again once the pauses are in, before the flush.
    recheck()?;
    flush.flush(volume).map_err(PauseError::Flush)?;
    if expired.load(Ordering::SeqCst) {
        return Err(PauseError::Runtime(
            "the ceiling passed during the flush".into(),
        ));
    }
    Ok(read())
}

/// Resumes its containers when dropped, so a panic in the read cannot leave a
/// workload paused. The release is idempotent: the watchdog and the caller can
/// both call it.
struct ResumeOnDrop<'a> {
    rt: &'a dyn Runtime,
    record: &'a PauseRecord,
    ids: Vec<String>,
}

impl ResumeOnDrop<'_> {
    /// The pass's final release: resumes its containers and clears the record.
    fn resume(&self) -> Result<(), PauseError> {
        self.release(true)
    }

    /// The watchdog's release: resumes the containers and keeps the record.
    fn unpause_only(&self) -> Result<(), PauseError> {
        self.release(false)
    }

    fn release(&self, clear: bool) -> Result<(), PauseError> {
        // A process-wide lock would serialise releases; the record and runtime
        // calls are already idempotent, so one thread's release is enough.
        static RELEASE: Mutex<()> = Mutex::new(());
        let _g = RELEASE.lock().unwrap_or_else(|p| p.into_inner());
        release(self.rt, self.record, &self.ids, clear)
    }
}

impl Drop for ResumeOnDrop<'_> {
    fn drop(&mut self) {
        let _ = self.resume();
    }
}

/// Holds the volume by name until dropped. Taken before the writers are
/// listed, so a container that replaces a removed one cannot start on the volume
/// while the pass reads it, on every path. The containers are held separately, by
/// `Gate::hold`, once they are paused.
struct VolumeHold<'a> {
    gate: &'a Gate,
    volume: &'a str,
}

impl Drop for VolumeHold<'_> {
    fn drop(&mut self) {
        self.gate.release_all(&[], self.volume);
    }
}

/// The containers that write the volume. Refused when one is not run by this Agent
/// or is not the volume's own workload.
fn writers_of(mounts: &[Mount], workload_id: &str) -> Result<BTreeSet<String>, PauseError> {
    if mounts.iter().any(|m| !m.agent_owned) {
        return Err(PauseError::OtherWriter);
    }
    if let Some(m) = mounts
        .iter()
        .find(|m| m.workload_id.as_deref() != Some(workload_id))
    {
        return Err(PauseError::OtherWorkload(m.container.clone()));
    }
    Ok(mounts.iter().map(|m| m.container.clone()).collect())
}

/// Lists the writers again and refuses the pass when one is not among the known
/// ones: a container that started on the volume after the first list.
fn confirm_writers(
    rt: &dyn Runtime,
    volume: &Path,
    workload_id: &str,
    known: &BTreeSet<String>,
) -> Result<(), PauseError> {
    let now = rt.mounts(volume).map_err(PauseError::Runtime)?;
    let current = writers_of(&now, workload_id)?;
    match current.iter().find(|c| !known.contains(*c)) {
        Some(c) => Err(PauseError::WriterAppeared(c.clone())),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    #[derive(Default)]
    struct Fake {
        mounts: Vec<Mount>,
        state: Mutex<BTreeMap<String, bool>>, // container -> paused
        unpause_calls: Mutex<Vec<String>>,
        fail_pause: Option<String>,
        fail_unpause: Mutex<BTreeSet<String>>,
        pause_delay: Duration,
        pause_calls: Mutex<Vec<String>>,
        not_owned: Mutex<BTreeSet<String>>,
        /// What the list returns once a container has been paused, when set.
        mounts_after_pause: Mutex<Option<Vec<Mount>>>,
        /// When set, each list records whether a start on the volume is refused
        /// at that moment.
        list_probe: Mutex<Option<(Gate, String)>>,
        probe_seen: Mutex<Vec<bool>>,
    }

    impl Fake {
        fn with(ids: &[&str], paused: &[&str]) -> Arc<Self> {
            let mut state = BTreeMap::new();
            for id in ids {
                state.insert(id.to_string(), paused.contains(id));
            }
            Arc::new(Fake {
                mounts: ids
                    .iter()
                    .map(|id| Mount {
                        container: id.to_string(),
                        agent_owned: true,
                        workload_id: Some("w1".into()),
                    })
                    .collect(),
                state: Mutex::new(state),
                ..Default::default()
            })
        }
        fn paused_now(&self) -> Vec<String> {
            self.state
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, p)| **p)
                .map(|(k, _)| k.clone())
                .collect()
        }
    }

    impl Runtime for Fake {
        fn mounts(&self, _: &Path) -> Result<Vec<Mount>, String> {
            if let Some((gate, volume)) = self.list_probe.lock().unwrap().as_ref() {
                let refused = gate.check_start("new", &[volume.as_str()]).is_err();
                self.probe_seen.lock().unwrap().push(refused);
            }
            if !self.pause_calls.lock().unwrap().is_empty() {
                if let Some(later) = self.mounts_after_pause.lock().unwrap().clone() {
                    return Ok(later);
                }
            }
            Ok(self.mounts.clone())
        }
        fn agent_owned(&self, c: &str) -> Result<bool, String> {
            Ok(!self.not_owned.lock().unwrap().contains(c))
        }
        fn is_paused(&self, c: &str) -> Result<bool, String> {
            self.state
                .lock()
                .unwrap()
                .get(c)
                .copied()
                .ok_or_else(|| CONTAINER_GONE.into())
        }
        fn pause(&self, c: &str) -> Result<(), String> {
            if self.fail_pause.as_deref() == Some(c) {
                return Err("pause refused".into());
            }
            self.pause_calls.lock().unwrap().push(c.to_string());
            std::thread::sleep(self.pause_delay);
            self.state.lock().unwrap().insert(c.to_string(), true);
            Ok(())
        }
        fn unpause(&self, c: &str) -> Result<(), String> {
            self.unpause_calls.lock().unwrap().push(c.to_string());
            if self.fail_unpause.lock().unwrap().contains(c) {
                return Err("unpause refused".into());
            }
            self.state.lock().unwrap().insert(c.to_string(), false);
            Ok(())
        }
    }

    /// Records whether the flush saw every container paused.
    struct FlushSeen {
        rt: Arc<Fake>,
        all_paused: AtomicBool,
    }

    impl Flush for FlushSeen {
        fn flush(&self, _: &Path) -> io::Result<()> {
            let ids: Vec<String> = self.rt.state.lock().unwrap().keys().cloned().collect();
            let paused = self.rt.paused_now();
            self.all_paused
                .store(paused.len() == ids.len(), Ordering::SeqCst);
            Ok(())
        }
    }

    /// A scratch directory under the system temp dir, removed on drop.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn setup() -> (Scratch, PauseRecord, PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("pause-test-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let record = PauseRecord::new(root.join("pause-record"));
        let volume = root.join("volume");
        fs::create_dir(&volume).unwrap();
        (Scratch(root), record, volume)
    }

    #[test]
    fn pz9_a_pass_whose_containers_are_resumed_under_it_publishes_nothing() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db", "app"], &[]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        // The read stands in for a database being written to while the pass reads: a
        // recovery resumes its containers mid-read, and the read carries on.
        let rt_for_read = rt.clone();
        let result = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || {
                for paused in rt_for_read.state.lock().unwrap().values_mut() {
                    *paused = false;
                }
                Ok::<_, String>(())
            },
        );
        match result {
            Err(PauseError::PausesLost(reason)) => {
                assert!(reason.contains("no longer paused"), "{reason}")
            }
            other => panic!("expected the pass to fail with PausesLost, got {other:?}"),
        }
        assert!(
            !record.exists(),
            "the record is cleared at the final release"
        );
        assert!(rt.paused_now().is_empty(), "nothing is left paused");
    }

    #[test]
    fn pz9_a_pass_is_refused_while_another_pass_or_a_recovery_runs() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let _running = gate.begin_pass().expect("the first holder takes the lock");
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(()),
        )
        .unwrap_err();
        assert!(matches!(err, PauseError::PassRunning), "{err:?}");
        assert!(
            rt.paused_now().is_empty(),
            "the refused pass paused nothing"
        );
        assert!(!record.exists(), "the refused pass wrote no record");
    }

    fn one_volume<'a>(volume: &'a Path) -> VolumeRef<'a> {
        VolumeRef {
            name: "vol",
            path: volume,
            workload_id: "w1",
        }
    }

    #[test]
    fn a_writer_that_starts_after_the_pauses_refuses_the_pass() {
        // A container that replaces a removed one can appear on the volume
        // after the first list. The pass must notice it before the read.
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        *rt.mounts_after_pause.lock().unwrap() = Some(vec![
            Mount {
                container: "db".into(),
                agent_owned: true,
                workload_id: Some("w1".into()),
            },
            Mount {
                container: "new".into(),
                agent_owned: true,
                workload_id: Some("w1".into()),
            },
        ]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let read_ran = AtomicBool::new(false);
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            one_volume(&volume),
            Duration::from_secs(5),
            || {
                read_ran.store(true, Ordering::SeqCst);
                Ok::<_, String>(())
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, PauseError::WriterAppeared(ref c) if c == "new"),
            "{err:?}"
        );
        assert!(!read_ran.load(Ordering::SeqCst), "the read did not run");
        assert!(rt.paused_now().is_empty(), "db was resumed");
        assert!(!record.exists(), "the record was cleared");
        assert!(
            gate.check_start("new", &["vol"]).is_ok(),
            "the volume hold was released when the pass ended"
        );
    }

    #[test]
    fn the_volume_is_held_while_its_writers_are_listed() {
        // The hold is taken before the first list, and again for the list after
        // the pauses. A start on the volume is refused at both moments.
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        *rt.list_probe.lock().unwrap() = Some((gate.clone(), "vol".to_string()));
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            one_volume(&volume),
            Duration::from_secs(5),
            || Ok::<_, String>(()),
        )
        .unwrap();
        assert_eq!(*rt.probe_seen.lock().unwrap(), vec![true, true]);
        assert!(
            gate.check_start("new", &["vol"]).is_ok(),
            "released when the pass ended"
        );

        // With every writer already paused, nothing is paused or recorded, and the
        // one list before the read is still taken under the hold.
        let (_d2, record2, volume2) = setup();
        let paused = Fake::with(&["db"], &["db"]);
        *paused.list_probe.lock().unwrap() = Some((gate.clone(), "vol".to_string()));
        let flush2 = FlushSeen {
            rt: paused.clone(),
            all_paused: AtomicBool::new(false),
        };
        read_in_one_moment(
            paused.as_ref(),
            &flush2,
            &gate,
            &record2,
            one_volume(&volume2),
            Duration::from_secs(5),
            || Ok::<_, String>(()),
        )
        .unwrap();
        assert_eq!(*paused.probe_seen.lock().unwrap(), vec![true, true]);
        assert!(paused.pause_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_start_in_flight_refuses_the_pass_and_pauses_nothing() {
        // A start past its check, not yet answered by Docker, must stop the pass
        // before it pauses or reads anything.
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        let _start = gate.begin_start("new", &["vol"]).unwrap();
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let read_ran = AtomicBool::new(false);
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            one_volume(&volume),
            Duration::from_secs(5),
            || {
                read_ran.store(true, Ordering::SeqCst);
                Ok::<_, String>(())
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, PauseError::StartInFlight(ref v) if v == "vol"),
            "{err:?}"
        );
        assert!(!read_ran.load(Ordering::SeqCst), "the read did not run");
        assert!(
            rt.pause_calls.lock().unwrap().is_empty(),
            "nothing was paused"
        );
        assert!(!record.exists(), "no record was written");
    }

    #[test]
    fn pauses_flushes_reads_and_resumes_in_one_moment() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db", "app"], &[]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let rt_for_read = rt.clone();
        let out = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(rt_for_read.paused_now().len()),
        )
        .unwrap();
        assert_eq!(out, 2, "both containers were paused during the read");
        assert!(
            flush.all_paused.load(Ordering::SeqCst),
            "the flush ran while both were paused"
        );
        assert!(rt.paused_now().is_empty(), "both are resumed afterwards");
        assert!(
            !record.exists(),
            "the record is cleared once everything resumed"
        );
    }

    #[test]
    fn a_read_error_still_resumes_the_workload() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Err::<(), _>("disk gone"),
        )
        .unwrap_err();
        assert!(matches!(err, PauseError::Read(_)));
        assert!(rt.paused_now().is_empty());
        assert!(!record.exists());
    }

    #[test]
    fn the_ceiling_resumes_the_workload_while_the_read_runs_and_fails_the_pass() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let rt_for_read = rt.clone();
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_millis(50),
            || {
                std::thread::sleep(Duration::from_millis(400));
                // The read is still going: the watchdog must have resumed the workload.
                Ok::<_, String>(rt_for_read.paused_now().len())
            },
        )
        .unwrap_err();
        assert!(matches!(err, PauseError::CeilingExceeded(_)), "got {err:?}");
        assert!(
            rt.paused_now().is_empty(),
            "the workload is running after the ceiling"
        );
        assert!(!record.exists());
    }

    #[test]
    fn a_volume_with_a_writer_the_agent_does_not_run_is_refused_before_any_pause() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let mut rt = Fake::with(&["db"], &[]);
        Arc::get_mut(&mut rt).unwrap().mounts.push(Mount {
            container: "other".into(),
            agent_owned: false,
            workload_id: None,
        });
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(()),
        )
        .unwrap_err();
        assert!(matches!(err, PauseError::OtherWriter));
        assert!(rt.paused_now().is_empty(), "nothing was paused");
        assert!(!record.exists());
    }

    #[test]
    fn a_pause_that_fails_part_way_resumes_what_was_paused() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let mut rt = Fake::with(&["a", "b"], &[]);
        Arc::get_mut(&mut rt).unwrap().fail_pause = Some("b".into());
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(()),
        )
        .unwrap_err();
        assert!(matches!(err, PauseError::Runtime(_)));
        assert!(
            rt.paused_now().is_empty(),
            "the container that was paused is resumed"
        );
        assert!(!record.exists());
    }

    #[test]
    fn an_unpause_that_fails_keeps_the_record_so_a_restart_retries() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        rt.fail_unpause.lock().unwrap().insert("db".into());
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(()),
        );
        assert!(err.is_err());
        assert!(
            record.exists(),
            "the record stays while a container is still paused"
        );
        assert_eq!(record.read().unwrap(), vec!["db".to_string()]);

        rt.fail_unpause.lock().unwrap().clear();
        recover(rt.as_ref(), &record).unwrap();
        assert!(rt.paused_now().is_empty());
        assert!(!record.exists());
    }

    #[test]
    fn a_restart_resumes_only_what_is_paused() {
        let (_d, record, _volume) = setup();
        // The Agent died after writing the record and pausing "db", before "app".
        let rt = Fake::with(&["db", "app"], &["db"]);
        record.write(&["db".into(), "app".into()]).unwrap();
        recover(rt.as_ref(), &record).unwrap();
        assert!(rt.paused_now().is_empty());
        assert_eq!(
            *rt.unpause_calls.lock().unwrap(),
            vec!["db".to_string()],
            "app was running and was not touched"
        );
        assert!(!record.exists());
    }

    #[test]
    fn a_crash_mid_pass_is_cleared_by_recovery_before_the_next_pass() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        // The Agent died mid-pass: the record is on disk and "db" is paused.
        let rt = Fake::with(&["db"], &["db"]);
        record.write(&["db".into()]).unwrap();
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let refused = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(()),
        )
        .unwrap_err();
        assert!(matches!(refused, PauseError::RecordExists(_)));
        // Recovery at start clears the record and resumes the paused container.
        recover(rt.as_ref(), &record).unwrap();
        assert!(!record.exists());
        assert!(rt.paused_now().is_empty());
        // The next pass now runs.
        let out = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(9),
        )
        .unwrap();
        assert_eq!(out, 9);
        assert!(!record.exists());
    }

    #[test]
    fn a_volume_mounted_by_nothing_is_flushed_and_read_without_a_record() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&[], &[]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let out = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(7),
        )
        .unwrap();
        assert_eq!(out, 7);
        assert!(!record.exists());
        assert!(rt.unpause_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_start_during_the_pass_is_refused_until_the_pass_ends() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let gate_in_read = gate.clone();
        let during = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(gate_in_read.check_start("db", &[]).is_err()),
        )
        .unwrap();
        assert!(during, "a start of a held container was allowed mid-pass");
        assert!(
            gate.check_start("db", &[]).is_ok(),
            "the hold ends with the pass"
        );
    }

    #[test]
    fn a_container_paused_before_the_pass_stays_paused_and_is_not_recorded() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db", "app"], &["db"]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let rt_for_read = rt.clone();
        read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(rt_for_read.paused_now()),
        )
        .unwrap();
        assert_eq!(
            rt.paused_now(),
            vec!["db".to_string()],
            "the container paused before the pass is still paused"
        );
        assert!(
            !rt.unpause_calls.lock().unwrap().iter().any(|c| c == "db"),
            "the pass never resumed the container it did not pause"
        );
        assert!(!record.exists());
    }

    #[test]
    fn the_default_ceiling_is_sixty_seconds() {
        assert_eq!(DEFAULT_PAUSE_CEILING, Duration::from_secs(60));
    }

    #[test]
    fn syncfs_on_a_real_directory_succeeds() {
        let (_d, _record, volume) = setup();
        SyncFs.flush(&volume).unwrap();
    }

    #[test]
    fn pz1_an_existing_record_refuses_the_pass_and_is_left_alone() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        record.write(&["earlier".to_string()]).unwrap();
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(()),
        )
        .unwrap_err();
        assert!(matches!(err, PauseError::RecordExists(_)), "got {err:?}");
        assert!(
            rt.paused_now().is_empty(),
            "a refused pass paused a container"
        );
        assert_eq!(record.read().unwrap(), vec!["earlier".to_string()]);
        assert!(gate.check_start("db", &[]).is_ok());
    }

    #[test]
    fn pz2_the_ceiling_clock_starts_before_the_first_pause() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Arc::new(Fake {
            mounts: vec![Mount {
                container: "db".into(),
                agent_owned: true,
                workload_id: Some("w1".into()),
            }],
            state: Mutex::new(BTreeMap::from([("db".to_string(), false)])),
            pause_delay: Duration::from_millis(400),
            ..Default::default()
        });
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let read_ran = AtomicBool::new(false);
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_millis(100),
            || {
                read_ran.store(true, Ordering::SeqCst);
                Ok::<_, String>(())
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, PauseError::CeilingExceeded(_)),
            "a slow pause call was not bounded: {err:?}"
        );
        assert!(
            !read_ran.load(Ordering::SeqCst),
            "the read ran past the ceiling"
        );
        assert!(rt.paused_now().is_empty(), "the workload stayed paused");
        assert!(!record.exists());
    }

    #[test]
    fn pz2_no_container_is_paused_after_the_ceiling_has_passed() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let names = ["a", "b", "c"];
        let rt = Arc::new(Fake {
            mounts: names
                .iter()
                .map(|n| Mount {
                    container: n.to_string(),
                    agent_owned: true,
                    workload_id: Some("w1".into()),
                })
                .collect(),
            state: Mutex::new(names.iter().map(|n| (n.to_string(), false)).collect()),
            // Each pause call outlasts the ceiling, so the ceiling passes during "a".
            pause_delay: Duration::from_millis(600),
            ..Default::default()
        });
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_millis(300),
            || Ok::<_, String>(()),
        )
        .unwrap_err();
        assert!(matches!(err, PauseError::CeilingExceeded(_)), "got {err:?}");
        assert_eq!(
            *rt.pause_calls.lock().unwrap(),
            vec!["a".to_string()],
            "a pause call started after the ceiling had passed"
        );
        assert!(rt.paused_now().is_empty(), "the workload stayed paused");
        assert!(!record.exists());
    }

    #[test]
    fn pz3_a_record_naming_a_vanished_container_is_cleared_by_recovery() {
        let (_d, record, _volume) = setup();
        record.write(&["vanished".to_string()]).unwrap();
        let rt = Fake::with(&[], &[]);
        recover(rt.as_ref(), &record).unwrap();
        assert!(
            !record.exists(),
            "a vanished container kept the record forever"
        );
    }

    #[test]
    fn pz5_a_new_container_on_the_held_volume_waits_until_the_pass_ends() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let gate_in_read = gate.clone();
        let (refused_on_volume, allowed_elsewhere) = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || {
                Ok::<_, String>((
                    gate_in_read.check_start("new", &["vol"]).is_err(),
                    gate_in_read.check_start("other", &["elsewhere"]).is_ok(),
                ))
            },
        )
        .unwrap();
        assert!(
            refused_on_volume,
            "a new container on the held volume was allowed"
        );
        assert!(allowed_elsewhere, "a container on another path was refused");
        assert!(gate.check_start("new", &["vol"]).is_ok());
    }

    #[test]
    fn a_failed_recovery_at_start_is_reported_and_the_record_is_kept_for_the_next_start() {
        let (_d, record, _volume) = setup();
        let rt = Fake::with(&["db"], &["db"]);
        rt.fail_unpause.lock().unwrap().insert("db".into());
        record.write(&["db".into()]).unwrap();
        assert!(
            !recover_at_start(rt.as_ref(), &record),
            "a failure must be reported"
        );
        assert!(record.exists(), "the record was dropped on a failed resume");
        // The next start, with the runtime answering, finishes the job.
        rt.fail_unpause.lock().unwrap().clear();
        assert!(recover_at_start(rt.as_ref(), &record));
        assert!(!record.exists());
        assert!(rt.paused_now().is_empty());
    }

    #[test]
    fn a_held_volume_starts_again_as_soon_as_recovery_has_run() {
        let (_d, record, _volume) = setup();
        // The Agent died mid-pass: "db" is paused and its record is on disk.
        let rt = Fake::with(&["db"], &["db"]);
        record.write(&["db".into()]).unwrap();
        // The restarted process has an empty gate, so nothing is refused before
        // recovery either; after recovery the start path is open for the container.
        let gate = Gate::new();
        assert!(gate.check_start("db", &["vol"]).is_ok());
        assert!(recover_at_start(rt.as_ref(), &record));
        assert!(gate.check_start("db", &["vol"]).is_ok());
        assert!(
            rt.paused_now().is_empty(),
            "the container stayed paused after recovery"
        );
    }

    #[test]
    fn a_vanished_container_does_not_block_the_start() {
        let (_d, record, _volume) = setup();
        record.write(&["gone".into()]).unwrap();
        let rt = Fake::with(&[], &[]);
        assert!(recover_at_start(rt.as_ref(), &record));
        assert!(!record.exists());
    }

    fn fake_with_writers(writers: &[(&str, Option<&str>)]) -> Arc<Fake> {
        Arc::new(Fake {
            mounts: writers
                .iter()
                .map(|(c, w)| Mount {
                    container: c.to_string(),
                    agent_owned: true,
                    workload_id: w.map(str::to_string),
                })
                .collect(),
            state: Mutex::new(
                writers
                    .iter()
                    .map(|(c, _)| (c.to_string(), false))
                    .collect(),
            ),
            ..Default::default()
        })
    }

    #[test]
    fn pz4_another_workloads_writer_refuses_the_pass_and_pauses_nothing() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = fake_with_writers(&[("db", Some("w1")), ("app", Some("w2"))]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(()),
        )
        .unwrap_err();
        assert!(
            matches!(err, PauseError::OtherWorkload(ref c) if c == "app"),
            "got {err:?}"
        );
        assert!(
            rt.paused_now().is_empty(),
            "a refused pass paused a container"
        );
        assert!(!record.exists());
        assert!(
            gate.check_start("db", &["vol"]).is_ok(),
            "a refused pass held the volume"
        );
    }

    #[test]
    fn pz4_a_writer_with_no_workload_label_is_refused() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = fake_with_writers(&[("db", Some("w1")), ("unlabelled", None)]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_secs(5),
            || Ok::<_, String>(()),
        )
        .unwrap_err();
        assert!(
            matches!(err, PauseError::OtherWorkload(ref c) if c == "unlabelled"),
            "got {err:?}"
        );
        assert!(rt.paused_now().is_empty());
    }

    #[test]
    fn recovery_never_resumes_a_container_the_agent_does_not_run() {
        let (_d, record, _volume) = setup();
        let rt = Fake::with(&["foreign"], &["foreign"]);
        rt.not_owned.lock().unwrap().insert("foreign".into());
        record.write(&["foreign".into()]).unwrap();
        assert!(recover_at_start(rt.as_ref(), &record));
        assert!(
            rt.unpause_calls.lock().unwrap().is_empty(),
            "a foreign container was resumed"
        );
        assert!(!record.exists(), "a wrong record stayed for ever");
    }

    #[test]
    fn pz6_the_volume_is_released_at_the_ceiling_even_while_the_read_runs() {
        let (_d, record, volume) = setup();
        let gate = Gate::new();
        let rt = Fake::with(&["db"], &[]);
        let flush = FlushSeen {
            rt: rt.clone(),
            all_paused: AtomicBool::new(false),
        };
        let gate_in_read = gate.clone();
        let released_while_reading = AtomicBool::new(false);
        let err = read_in_one_moment(
            rt.as_ref(),
            &flush,
            &gate,
            &record,
            VolumeRef {
                name: "vol",
                path: &volume,
                workload_id: "w1",
            },
            Duration::from_millis(100),
            || {
                // The read outlives the ceiling; the watchdog has already failed the pass.
                std::thread::sleep(Duration::from_millis(400));
                released_while_reading.store(
                    gate_in_read.check_start("new", &["vol"]).is_ok(),
                    Ordering::SeqCst,
                );
                Ok::<_, String>(())
            },
        )
        .unwrap_err();
        assert!(matches!(err, PauseError::CeilingExceeded(_)), "got {err:?}");
        assert!(
            released_while_reading.load(Ordering::SeqCst),
            "a stuck read held the volume after the ceiling"
        );
    }
}

/// A path with a bare file name has an empty parent. Its folder sync must use the current folder.
#[cfg(test)]
mod bare_name_tests {
    use super::*;

    #[test]
    fn the_folder_of_a_bare_file_name_is_synced() {
        sync_parent(Path::new("pause-bare-name.json")).expect("synced");
    }
}
