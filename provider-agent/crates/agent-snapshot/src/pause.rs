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
use std::sync::{Arc, Mutex};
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
}

/// The container operations a pause needs. Errors are messages, not typed, so the
/// implementation can wrap any client.
pub trait Runtime: Send + Sync {
    fn mounts(&self, volume: &Path) -> Result<Vec<Mount>, String>;
    fn is_paused(&self, container: &str) -> Result<bool, String>;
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
    #[error("a container that is not run by this Agent mounts the volume; the pass is refused")]
    OtherWriter,
    #[error("the read needed longer than the {0:?} pause ceiling, so the pass failed and publishes nothing; this volume needs a longer ceiling than the Agent allows")]
    CeilingExceeded(Duration),
    #[error("container {0} is paused for a snapshot pass and cannot be started or resumed until it ends")]
    StartRefused(String),
    #[error("runtime: {0}")]
    Runtime(String),
    #[error("read: {0}")]
    Read(String),
    #[error("flush: {0}")]
    Flush(io::Error),
    #[error("pause record: {0}")]
    Record(#[from] io::Error),
}

/// The durable list of containers a pause intends to hold. Removed only when all
/// of them have resumed.
pub struct PauseRecord {
    path: PathBuf,
}

impl PauseRecord {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Writes the record and syncs it before any pause.
    pub fn write(&self, ids: &[String]) -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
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
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    File::open(dir)?.sync_all()
}

/// Resumes the named containers that are paused. A container that is not paused is
/// left alone. The record is cleared only when every one has resumed; otherwise it
/// stays, and the next recovery tries again.
fn release(rt: &dyn Runtime, record: &PauseRecord, ids: &[String]) -> Result<(), PauseError> {
    let mut failed = Vec::new();
    for id in ids {
        match rt.is_paused(id) {
            Ok(false) => {}
            Ok(true) => {
                if let Err(e) = rt.unpause(id) {
                    failed.push(format!("{id}: {e}"));
                }
            }
            Err(e) => failed.push(format!("{id}: {e}")),
        }
    }
    if !failed.is_empty() {
        return Err(PauseError::Runtime(failed.join("; ")));
    }
    record.clear()?;
    Ok(())
}

/// Resumes whatever the record names, after an Agent restart. Returns when the
/// record is cleared.
pub fn recover(rt: &dyn Runtime, record: &PauseRecord) -> Result<(), PauseError> {
    let ids = record.read()?;
    release(rt, record, &ids)
}

/// The containers a pass is holding. The Agent's start path must ask the gate
/// before starting or resuming a container: a start of a held container is refused
/// until the pass ends.
#[derive(Clone, Default)]
pub struct Gate {
    held: Arc<Mutex<BTreeSet<String>>>,
}

impl Gate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ok when the container is not held by a pass.
    pub fn check_start(&self, container: &str) -> Result<(), PauseError> {
        let held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        if held.contains(container) {
            return Err(PauseError::StartRefused(container.to_owned()));
        }
        Ok(())
    }

    fn hold(&self, ids: &[String]) {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        held.extend(ids.iter().cloned());
    }

    fn release_all(&self, ids: &[String]) {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        for id in ids {
            held.remove(id);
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
    volume: &Path,
    ceiling: Duration,
    read: impl FnOnce() -> Result<T, E>,
) -> Result<T, PauseError> {
    let mounts = rt.mounts(volume).map_err(PauseError::Runtime)?;
    if mounts.iter().any(|m| !m.agent_owned) {
        return Err(PauseError::OtherWriter);
    }
    let mut unique = BTreeSet::new();
    for m in &mounts {
        unique.insert(m.container.clone());
    }
    // A container paused before the pass counts as stopped: the pass does not
    // record it, does not pause it, and does not resume it.
    let mut ids = Vec::new();
    for id in unique {
        if !rt.is_paused(&id).map_err(PauseError::Runtime)? {
            ids.push(id);
        }
    }

    if ids.is_empty() {
        flush.flush(volume).map_err(PauseError::Flush)?;
        return read().map_err(|e| PauseError::Read(e.to_string()));
    }

    record.write(&ids)?;
    gate.hold(&ids);
    let guard = ResumeOnDrop {
        rt,
        record,
        ids: ids.clone(),
    };
    let paused: Result<(), PauseError> = ids.iter().try_for_each(|id| {
        rt.pause(id)
            .map_err(|e| PauseError::Runtime(format!("pause {id}: {e}")))
    });
    if let Err(e) = paused {
        let _ = guard.resume();
        gate.release_all(&ids);
        return Err(e);
    }

    let expired = AtomicBool::new(false);
    let outcome: Result<Result<T, E>, PauseError> = std::thread::scope(|s| {
        let (cancel, cancelled) = mpsc::channel::<()>();
        let expired_ref = &expired;
        let guard_ref = &guard;
        // A cancel or the read's end disconnects the channel: nothing to do then.
        s.spawn(move || {
            if let Err(RecvTimeoutError::Timeout) = cancelled.recv_timeout(ceiling) {
                expired_ref.store(true, Ordering::SeqCst);
                let _ = guard_ref.resume();
            }
        });
        let read_result = match flush.flush(volume) {
            Ok(()) => Ok(read()),
            Err(e) => Err(PauseError::Flush(e)),
        };
        drop(cancel);
        read_result
    });

    let resumed = guard.resume();
    gate.release_all(&ids);
    if expired.load(Ordering::SeqCst) {
        return Err(PauseError::CeilingExceeded(ceiling));
    }
    resumed?;
    match outcome {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(PauseError::Read(e.to_string())),
        Err(e) => Err(e),
    }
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
    fn resume(&self) -> Result<(), PauseError> {
        // A process-wide lock would serialise releases; the record and runtime
        // calls are already idempotent, so one thread's release is enough.
        static RELEASE: Mutex<()> = Mutex::new(());
        let _g = RELEASE.lock().unwrap_or_else(|p| p.into_inner());
        release(self.rt, self.record, &self.ids)
    }
}

impl Drop for ResumeOnDrop<'_> {
    fn drop(&mut self) {
        let _ = self.resume();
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
            Ok(self.mounts.clone())
        }
        fn is_paused(&self, c: &str) -> Result<bool, String> {
            self.state
                .lock()
                .unwrap()
                .get(c)
                .copied()
                .ok_or_else(|| "no such container".into())
        }
        fn pause(&self, c: &str) -> Result<(), String> {
            if self.fail_pause.as_deref() == Some(c) {
                return Err("pause refused".into());
            }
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
            &volume,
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
            &volume,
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
            &volume,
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
            &volume,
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
            &volume,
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
            &volume,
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
            &volume,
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
            &volume,
            Duration::from_secs(5),
            || Ok::<_, String>(gate_in_read.check_start("db").is_err()),
        )
        .unwrap();
        assert!(during, "a start of a held container was allowed mid-pass");
        assert!(
            gate.check_start("db").is_ok(),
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
            &volume,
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
}
