//! The tenant log observer (ADR-053 OW1b): starts a lease's log session when its container runs and
//! ends it when the lease's last workload ends.
//!
//! Off until the observation switch turns it on: nothing here is wired into the Agent yet. Nothing
//! here blocks the executor's save: a start (which may wait for a folder held by a draining session,
//! SG45) and a stop (which may drain for up to 20 s, SG40) each run on their own thread.
//!
//! SG41: one session per lease. A second running workload of a lease that already has a session is
//! not a second session; the lease's session ends when its last workload ends.
//! SG48: a start is retried only while its run is still wanted; the lease's ticket is checked before
//! every try, so a run that ended stops retrying.
//! SG49: the lease map, the workload map and the session registry are changed under one lock, so an
//! end that lands between two calls is never lost.
//! SG50: a refused start is not tried again for the same container, and its reason is logged; a new
//! container of the lease starts its own attempt.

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
    /// Any other refusal. The lease's logs are off for this container with this reason (SG46, SG50).
    Refused(String),
}

/// Starts a lease's session for one container. `Ok(None)` means the lease's logs are off (the
/// setting, the grant, the recipient key or the write quorum is missing), which is not an error.
pub trait SessionStarter: Send + Sync {
    fn start(
        &self,
        lease_id: u64,
        container_id: &str,
    ) -> Result<Option<Box<dyn LogSink>>, StartError>;
}

/// What the observer knows about one lease.
#[derive(Default)]
struct Lease {
    /// The workloads of this lease that are running.
    workloads: HashSet<String>,
    /// The ticket of the session being started or running, when there is one.
    ticket: Option<Ticket>,
    /// The container whose start was refused. It is not tried again while it runs (SG50).
    refused: Option<String>,
}

#[derive(Default)]
struct State {
    leases: HashMap<u64, Lease>,
    /// workload -> its lease, so an end is matched without reading the lease record.
    lease_of: HashMap<String, u64>,
}

/// The observer: the executor tells it when a container runs and when its workload ends.
pub struct LogObserver {
    starter: Arc<dyn SessionStarter>,
    registry: Arc<SessionRegistry<Box<dyn LogSink>>>,
    /// SG49: one lock over the lease and workload maps. The registry is only called under it, and
    /// the registry never calls back, so the order is always state, then registry.
    state: Arc<Mutex<State>>,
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
            state: Arc::new(Mutex::new(State::default())),
        }
    }
}

impl WorkloadObserver for LogObserver {
    fn running(&self, workload_id: &str, lease_id: u64, container_id: &str) {
        let mut state = lock(&self.state);
        state.lease_of.insert(workload_id.to_string(), lease_id);
        let lease = state.leases.entry(lease_id).or_default();
        lease.workloads.insert(workload_id.to_string());
        // SG41: the lease already has a session, or a start for it is under way.
        if lease.ticket.is_some() {
            return;
        }
        // SG50: this container's start was refused; a new container gets its own attempt.
        if lease.refused.as_deref() == Some(container_id) {
            return;
        }
        let key = lease_id.to_string();
        let Some(ticket) = self.registry.begin(&key) else {
            return;
        };
        lease.ticket = Some(ticket);
        let starter = Arc::clone(&self.starter);
        let registry = Arc::clone(&self.registry);
        let state_handle = Arc::clone(&self.state);
        let container = container_id.to_string();
        thread::spawn(move || {
            start_and_attach(
                starter.as_ref(),
                &registry,
                &state_handle,
                lease_id,
                ticket,
                &container,
            )
        });
    }

    fn ended(&self, workload_id: &str) {
        let ended_session = {
            let mut state = lock(&self.state);
            let Some(lease_id) = state.lease_of.remove(workload_id) else {
                return;
            };
            let Some(lease) = state.leases.get_mut(&lease_id) else {
                return;
            };
            lease.workloads.remove(workload_id);
            if !lease.workloads.is_empty() {
                return;
            }
            state.leases.remove(&lease_id);
            self.registry.end(&lease_id.to_string())
        };
        // A drain can take up to 20 s: it never runs on the executor's save.
        if let Some(sink) = ended_session {
            thread::spawn(move || sink.stop());
        }
    }
}

/// Whether a start is still wanted: its lease exists and its ticket is still the lease's current one.
fn is_current(state: &Mutex<State>, lease_id: u64, ticket: Ticket) -> bool {
    lock(state)
        .leases
        .get(&lease_id)
        .is_some_and(|lease| lease.ticket == Some(ticket))
}

/// Starts the lease's session for one container under its ticket and attaches it. SG45: a busy folder
/// is retried for a bounded time. SG48: each try first checks the run is still wanted.
fn start_and_attach(
    starter: &dyn SessionStarter,
    registry: &SessionRegistry<Box<dyn LogSink>>,
    state: &Mutex<State>,
    lease_id: u64,
    ticket: Ticket,
    container: &str,
) {
    let key = lease_id.to_string();
    for attempt in 0..RETRY_ATTEMPTS {
        if !is_current(state, lease_id, ticket) {
            return;
        }
        match starter.start(lease_id, container) {
            Ok(Some(sink)) => {
                // Attach under the state lock: an end that landed during the start hands the session back.
                let late = {
                    let _guard = lock(state);
                    registry.attach(&key, ticket, sink)
                };
                if let Some(late) = late {
                    late.stop();
                }
                return;
            }
            Ok(None) => {
                give_up(
                    state,
                    registry,
                    lease_id,
                    ticket,
                    container,
                    "the lease's logs are off",
                );
                return;
            }
            Err(StartError::Refused(reason)) => {
                give_up(state, registry, lease_id, ticket, container, &reason);
                return;
            }
            Err(StartError::Busy) => {
                if attempt + 1 < RETRY_ATTEMPTS {
                    thread::sleep(RETRY_EVERY);
                }
            }
        }
    }
    give_up(
        state,
        registry,
        lease_id,
        ticket,
        container,
        "the stream folder stayed busy",
    );
}

/// A start that will not happen gives its slot back (SG46) and remembers the container, so it is not
/// tried again while that container runs (SG50). The reason is logged.
fn give_up(
    state: &Mutex<State>,
    registry: &SessionRegistry<Box<dyn LogSink>>,
    lease_id: u64,
    ticket: Ticket,
    container: &str,
    reason: &str,
) {
    let mut guard = lock(state);
    let Some(lease) = guard.leases.get_mut(&lease_id) else {
        return;
    };
    if lease.ticket != Some(ticket) {
        return;
    }
    lease.ticket = None;
    lease.refused = Some(container.to_string());
    registry.fail(&lease_id.to_string(), ticket);
    tracing::warn!(
        lease_id,
        container_id = container,
        reason,
        "tenant logs not started for this run"
    );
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
        sessions: AtomicUsize,
    }

    impl FakeStarter {
        fn new(steps: Vec<Step>) -> Arc<Self> {
            Arc::new(Self {
                script: Mutex::new(steps.into()),
                starts: AtomicUsize::new(0),
                sessions: AtomicUsize::new(0),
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
        fn start(
            &self,
            _lease_id: u64,
            _container_id: &str,
        ) -> Result<Option<Box<dyn LogSink>>, StartError> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            match lock(&self.script).pop_front() {
                Some(Step::Busy) => Err(StartError::Busy),
                Some(Step::Refuse) => Err(StartError::Refused("no grant".to_string())),
                Some(Step::Start(stops)) => {
                    self.sessions.fetch_add(1, Ordering::SeqCst);
                    Ok(Some(Box::new(CountingSink(stops))))
                }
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
        // SG41: a second workload of a running lease is not a second session.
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
        // SG46: after the run ends, the next run of the lease starts again.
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
    fn a_refused_container_is_not_tried_again_but_a_new_one_is() {
        // SG50: a refusal for c1 is not retried while c1 runs; a new container c2 gets its own attempt.
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![Step::Refuse, Step::Start(Arc::clone(&stops))]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 11, "c1");
        wait_until(|| {
            lock(&observer.state)
                .leases
                .get(&11)
                .is_some_and(|lease| lease.refused.is_some())
        });
        observer.running("w2", 11, "c1");
        thread::sleep(Duration::from_millis(50));
        assert_eq!(
            starter.starts.load(Ordering::SeqCst),
            1,
            "same container: no second try"
        );
        observer.running("w3", 11, "c2");
        wait_until(|| starter.starts.load(Ordering::SeqCst) == 2);
        assert_eq!(
            starter.starts.load(Ordering::SeqCst),
            2,
            "new container: a new try"
        );
    }

    #[test]
    fn a_run_that_ended_stops_its_start_retrying() {
        // SG48: the first run ends while its start waits on a busy folder; no further tries follow.
        let starter = FakeStarter::new(vec![Step::Busy, Step::Busy, Step::Busy]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 13, "c1");
        wait_until(|| starter.starts.load(Ordering::SeqCst) >= 1);
        observer.ended("w1");
        thread::sleep(Duration::from_millis(2500));
        assert!(
            starter.starts.load(Ordering::SeqCst) <= 2,
            "a run that ended is not tried again (tries: {})",
            starter.starts.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn overlapping_runs_and_ends_leave_no_session_behind() {
        // SG49: many runs and ends of one lease, from several threads: every session started is stopped
        // once, and the lease is left with no workload.
        let stops = Arc::new(AtomicUsize::new(0));
        let steps = (0..4).map(|_| Step::Start(Arc::clone(&stops))).collect();
        let starter = FakeStarter::new(steps);
        let observer = Arc::new(LogObserver::new(starter.clone()));
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let observer = Arc::clone(&observer);
                thread::spawn(move || {
                    let name = format!("w{i}");
                    observer.running(&name, 15, "c1");
                    observer.ended(&name);
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("a thread");
        }
        thread::sleep(Duration::from_millis(100));
        let sessions = starter.sessions.load(Ordering::SeqCst);
        wait_until(|| stops.load(Ordering::SeqCst) == sessions);
        assert!(
            lock(&observer.state).leases.is_empty(),
            "no lease left with a workload"
        );
        assert_eq!(
            stops.load(Ordering::SeqCst),
            sessions,
            "each session started is stopped once"
        );
    }

    #[test]
    fn an_end_for_an_untold_workload_does_nothing() {
        let starter = FakeStarter::new(vec![]);
        let observer = LogObserver::new(starter.clone());
        observer.ended("never-running");
        assert_eq!(starter.starts.load(Ordering::SeqCst), 0);
    }
}
