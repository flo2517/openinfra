//! The tenant log observer (ADR-053 OW1b): starts a lease's log session when its container runs and
//! ends it when the lease's last workload ends.
//!
//! Off until the observation switch turns it on: nothing here is wired into the Agent yet. Nothing
//! here blocks the executor's save: a start (which may wait for a folder held by a draining session,
//! SG45) and a stop (which may drain for up to 20 s, SG40) each run on their own thread.
//!
//! SG41: one session per lease. A second workload of a lease that is already running is not a second
//! session; the lease's session ends when its last workload ends.

// Wired by the observation switch in a later change; until then nothing in the Agent calls it.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use agent_chain::log_session::{SessionRegistry, Ticket};
use agent_executor::WorkloadObserver;

/// SG45: a start that finds the stream folder still held (a restart inside the drain) waits this long
/// before it tries again. The drain bound is 20 s, so `RETRY_ATTEMPTS` covers it with room to spare.
pub const RETRY_EVERY: Duration = Duration::from_secs(1);
pub const RETRY_ATTEMPTS: u32 = 30;

/// One live log session of a lease. Stopping it drains what it holds (bounded) and closes it.
pub trait LogSink: Send {
    fn stop(self: Box<Self>);
}

/// Why a start did not produce a session.
#[derive(Debug, PartialEq, Eq)]
pub enum StartError {
    /// The stream folder is still held by a draining session (SG45): try again.
    Busy,
    /// Any other refusal. The lease's logs are off with this reason; the slot is freed (SG46).
    Refused(String),
}

/// Starts a lease's session. `Ok(None)` means the lease's logs are off (the setting, the grant, the
/// recipient key or the write quorum is missing), which is not an error.
pub trait SessionStarter: Send + Sync {
    fn start(&self, lease_id: u64) -> Result<Option<Box<dyn LogSink>>, StartError>;
}

/// The observer: the executor tells it when a container runs and when its workload ends.
pub struct LogObserver {
    starter: Arc<dyn SessionStarter>,
    registry: Arc<SessionRegistry<Box<dyn LogSink>>>,
    /// lease -> the workloads of that lease the observer was told are running.
    leases: Mutex<HashMap<u64, HashSet<String>>>,
    /// workload -> its lease, so an end is matched without reading the lease record.
    lease_of: Mutex<HashMap<String, u64>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl LogObserver {
    pub fn new(starter: Arc<dyn SessionStarter>) -> Self {
        Self {
            starter,
            registry: Arc::new(SessionRegistry::default()),
            leases: Mutex::new(HashMap::new()),
            lease_of: Mutex::new(HashMap::new()),
        }
    }
}

impl WorkloadObserver for LogObserver {
    fn running(&self, workload_id: &str, lease_id: u64, _container_id: &str) {
        let first = {
            let mut leases = lock(&self.leases);
            let workloads = leases.entry(lease_id).or_default();
            let first = workloads.is_empty();
            workloads.insert(workload_id.to_string());
            first
        };
        lock(&self.lease_of).insert(workload_id.to_string(), lease_id);
        // SG41: the lease already has its session (or is starting it).
        if !first {
            return;
        }
        let key = lease_id.to_string();
        let Some(ticket) = self.registry.begin(&key) else {
            return;
        };
        let starter = Arc::clone(&self.starter);
        let registry = Arc::clone(&self.registry);
        thread::spawn(move || {
            start_and_attach(starter.as_ref(), &registry, &key, ticket, lease_id)
        });
    }

    fn ended(&self, workload_id: &str) {
        let Some(lease_id) = lock(&self.lease_of).remove(workload_id) else {
            return;
        };
        let last = {
            let mut leases = lock(&self.leases);
            let Some(workloads) = leases.get_mut(&lease_id) else {
                return;
            };
            workloads.remove(workload_id);
            if workloads.is_empty() {
                leases.remove(&lease_id);
                true
            } else {
                false
            }
        };
        if !last {
            return;
        }
        if let Some(sink) = self.registry.end(&lease_id.to_string()) {
            // A drain can take up to 20 s: it never runs on the executor's save.
            thread::spawn(move || sink.stop());
        }
    }
}

/// Starts the lease's session under its ticket and attaches it. SG45: a busy folder is retried for a
/// bounded time. A start that is refused, or that gives up, frees its slot (SG46).
fn start_and_attach(
    starter: &dyn SessionStarter,
    registry: &SessionRegistry<Box<dyn LogSink>>,
    key: &str,
    ticket: Ticket,
    lease_id: u64,
) {
    for attempt in 0..RETRY_ATTEMPTS {
        match starter.start(lease_id) {
            Ok(Some(sink)) => {
                // The workload may have ended while this started: attach hands the session back then.
                if let Some(late) = registry.attach(key, ticket, sink) {
                    late.stop();
                }
                return;
            }
            Ok(None) => {
                registry.fail(key, ticket);
                return;
            }
            Err(StartError::Busy) if attempt + 1 < RETRY_ATTEMPTS => thread::sleep(RETRY_EVERY),
            Err(_) => {
                registry.fail(key, ticket);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// One scripted answer of the fake starter.
    enum Step {
        Busy,
        Refuse,
        /// A session that counts its stops.
        Start(Arc<AtomicUsize>),
    }

    struct FakeStarter {
        script: Mutex<VecDeque<Step>>,
        starts: AtomicUsize,
    }

    impl FakeStarter {
        fn new(steps: Vec<Step>) -> Arc<Self> {
            Arc::new(Self {
                script: Mutex::new(steps.into()),
                starts: AtomicUsize::new(0),
            })
        }
    }

    struct CountingSink(Arc<AtomicUsize>);

    impl LogSink for CountingSink {
        fn stop(self: Box<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl SessionStarter for FakeStarter {
        fn start(&self, _lease_id: u64) -> Result<Option<Box<dyn LogSink>>, StartError> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            match lock(&self.script).pop_front() {
                Some(Step::Busy) => Err(StartError::Busy),
                Some(Step::Refuse) => Err(StartError::Refused("no grant".to_string())),
                Some(Step::Start(stops)) => Ok(Some(Box::new(CountingSink(stops)))),
                None => Ok(None),
            }
        }
    }

    /// Waits (bounded) for a background start or stop to land.
    fn wait_until(condition: impl Fn() -> bool) {
        for _ in 0..600 {
            if condition() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_lease_has_one_session_however_many_workloads_run() {
        // SG41: a second workload of a running lease is not a second session (a second writer on the
        // same folder would start its own segments at sequence 0).
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![Step::Start(Arc::clone(&stops))]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 5, "c1");
        observer.running("w2", 5, "c2");
        wait_until(|| starter.starts.load(Ordering::SeqCst) >= 1);
        thread::sleep(Duration::from_millis(50));
        assert_eq!(
            starter.starts.load(Ordering::SeqCst),
            1,
            "one start for the lease"
        );
    }

    #[test]
    fn the_session_stops_only_when_the_lease_s_last_workload_ends() {
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![Step::Start(Arc::clone(&stops))]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 5, "c1");
        observer.running("w2", 5, "c2");
        wait_until(|| starter.starts.load(Ordering::SeqCst) >= 1);
        observer.ended("w1");
        thread::sleep(Duration::from_millis(50));
        assert_eq!(stops.load(Ordering::SeqCst), 0, "w2 still runs");
        observer.ended("w2");
        wait_until(|| stops.load(Ordering::SeqCst) == 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_busy_folder_is_retried_until_the_session_starts() {
        // SG45: a restart inside the drain finds the folder held; the start waits and then attaches.
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![
            Step::Busy,
            Step::Busy,
            Step::Start(Arc::clone(&stops)),
        ]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 7, "c1");
        wait_until(|| starter.starts.load(Ordering::SeqCst) == 3);
        assert_eq!(
            starter.starts.load(Ordering::SeqCst),
            3,
            "two busy answers, then a start"
        );
        observer.ended("w1");
        wait_until(|| stops.load(Ordering::SeqCst) == 1);
        assert_eq!(
            stops.load(Ordering::SeqCst),
            1,
            "the attached session is stopped at the end"
        );
    }

    #[test]
    fn a_refused_start_frees_its_slot_for_the_next_run() {
        // SG46: a refusal leaves the lease with no session, so the next run may start one.
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![Step::Refuse, Step::Start(Arc::clone(&stops))]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 9, "c1");
        wait_until(|| starter.starts.load(Ordering::SeqCst) == 1);
        observer.ended("w1");
        observer.running("w2", 9, "c2");
        wait_until(|| starter.starts.load(Ordering::SeqCst) == 2);
        assert_eq!(
            starter.starts.load(Ordering::SeqCst),
            2,
            "the second run starts again"
        );
        observer.ended("w2");
        wait_until(|| stops.load(Ordering::SeqCst) == 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn an_end_for_an_untold_workload_does_nothing() {
        let starter = FakeStarter::new(vec![]);
        let observer = LogObserver::new(starter.clone());
        observer.ended("never-running");
        assert_eq!(starter.starts.load(Ordering::SeqCst), 0);
    }
}
