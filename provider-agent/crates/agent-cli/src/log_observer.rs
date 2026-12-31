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
//! SG50: a refused start is tried again while its container runs, with a growing delay up to
//! `RETRY_MAX`, and stops when its run ends. Only a refusal that cannot change for this container is
//! final. The reason is logged when it changes, not at every try.

// Wired by the observation switch in a later change; until then nothing in the Agent calls it.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use agent_chain::log_session::{SessionRegistry, Ticket};
use agent_executor::WorkloadObserver;

/// The first delay before a start is tried again (SG45: a folder held by a draining session is found
/// free within the drain bound, 20 s, after a few doublings).
pub const RETRY_FIRST: Duration = Duration::from_secs(1);
/// The longest delay between tries of a refused start (SG50): a few minutes.
pub const RETRY_MAX: Duration = Duration::from_secs(180);

/// One live log session of a lease. Stopping it drains what it holds (bounded) and closes it.
pub trait LogSink: Send {
    fn stop(self: Box<Self>);

    /// The key that signed the session's grant (ADR-044 Amendment 10): once it is replaced, the session
    /// ends with that key's period. The key can be replaced while the session runs, so every session with
    /// a grant has one.
    fn signed_by(&self) -> Option<&SignedBy> {
        None
    }
}

/// The key a session's grant is signed by. `still_open` says whether it may still sign here.
pub struct SignedBy {
    pub lease_id: u64,
    pub still_open: Arc<dyn Fn() -> bool + Send + Sync>,
}

/// Why a start did not produce a session.
#[derive(Debug, PartialEq, Eq)]
pub enum StartError {
    /// The stream folder is still held by a draining session (SG45): try again.
    Busy,
    /// A refusal that may change while the container runs (the chain unreadable, no grant yet, a
    /// node down): tried again (SG50).
    Refused(String),
    /// A refusal that cannot change for this container (for example, a grant for another lease): not
    /// tried again for this container.
    Final(String),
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
    /// The container whose start was refused for good. It is not tried again (SG50).
    refused: Option<String>,
    /// The container the current start or session is for (SG50): when its workload ends, the session
    /// moves to a container of a workload still running.
    container: Option<String>,
    /// Each running workload's container.
    containers: HashMap<String, String>,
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

    /// Ends the sessions whose replaced key's period is over, and starts the lease again: the start is
    /// tried while the container runs, so a grant of the key in force reopens the logs. The lines
    /// already queued are drained before the old session closes.
    pub fn check_replaced(&self) {
        for key in self.registry.running_keys() {
            let Some(Some((lease_id, still_open))) = self.registry.with_running(&key, |sink| {
                sink.signed_by()
                    .map(|key| (key.lease_id, Arc::clone(&key.still_open)))
            }) else {
                continue;
            };
            if still_open() {
                continue;
            }
            let ended = {
                let mut state = lock(&self.state);
                let Some(sink) = self.registry.end(&key) else {
                    continue;
                };
                let container = state.leases.get_mut(&lease_id).and_then(|lease| {
                    lease.ticket = None;
                    lease.container.take()
                });
                if let Some(container) = container {
                    self.begin_start(&mut state, lease_id, &container);
                }
                sink
            };
            tracing::warn!(
                lease_id,
                "tenant logs ended: the replaced key's period is over; they resume under a grant of the key in force"
            );
            thread::spawn(move || ended.stop());
        }
    }
}

/// Runs [`LogObserver::check_replaced`] every `every`, for the life of the Agent.
pub fn spawn_replaced_check(observer: Arc<LogObserver>, every: Duration) {
    thread::spawn(move || loop {
        thread::sleep(every);
        observer.check_replaced();
    });
}

impl LogObserver {
    /// Begins a start for the lease's container, under a new ticket, on its own thread. The caller holds
    /// the state lock (SG49): the registry is only ever called under it.
    fn begin_start(&self, state: &mut State, lease_id: u64, container: &str) {
        let key = lease_id.to_string();
        let Some(ticket) = self.registry.begin(&key) else {
            return;
        };
        if let Some(lease) = state.leases.get_mut(&lease_id) {
            lease.ticket = Some(ticket);
            lease.container = Some(container.to_string());
        }
        let starter = Arc::clone(&self.starter);
        let registry = Arc::clone(&self.registry);
        let state_handle = Arc::clone(&self.state);
        let container = container.to_string();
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
}

impl WorkloadObserver for LogObserver {
    fn running(&self, workload_id: &str, lease_id: u64, container_id: &str) {
        let mut state = lock(&self.state);
        state.lease_of.insert(workload_id.to_string(), lease_id);
        let lease = state.leases.entry(lease_id).or_default();
        lease.workloads.insert(workload_id.to_string());
        lease
            .containers
            .insert(workload_id.to_string(), container_id.to_string());
        // SG41: the lease already has a session, or a start for it is under way.
        if lease.ticket.is_some() {
            return;
        }
        // SG50: this container's start was refused for good; a new container gets its own attempt.
        if lease.refused.as_deref() == Some(container_id) {
            return;
        }
        self.begin_start(&mut state, lease_id, container_id);
    }

    fn ended(&self, workload_id: &str) {
        let mut to_stop: Option<Box<dyn LogSink>> = None;
        {
            let mut state = lock(&self.state);
            let Some(lease_id) = state.lease_of.remove(workload_id) else {
                return;
            };
            let key = lease_id.to_string();
            let (empty, moved_to) = {
                let Some(lease) = state.leases.get_mut(&lease_id) else {
                    return;
                };
                lease.workloads.remove(workload_id);
                let ended_container = lease.containers.remove(workload_id);
                if lease.workloads.is_empty() {
                    (true, None)
                } else if lease.container.is_some() && lease.container == ended_container {
                    // SG50: the session's container has ended while other workloads run: the session
                    // moves to a container one of them runs in.
                    let next = lease
                        .containers
                        .values()
                        .find(|container| Some(*container) != ended_container.as_ref())
                        .cloned();
                    match next {
                        Some(next) => {
                            lease.ticket = None;
                            lease.container = None;
                            (false, Some(next))
                        }
                        None => (false, None),
                    }
                } else {
                    (false, None)
                }
            };
            if empty {
                state.leases.remove(&lease_id);
                to_stop = self.registry.end(&key);
            } else if let Some(container) = moved_to {
                to_stop = self.registry.end(&key);
                self.begin_start(&mut state, lease_id, &container);
            }
        }
        // A drain can take up to 20 s: it never runs on the executor's save.
        if let Some(sink) = to_stop {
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

/// Starts the lease's session for one container under its ticket and attaches it. A start that is
/// refused or finds the folder busy is tried again while the container runs (SG45, SG50), with a
/// growing delay up to `RETRY_MAX`. Each try first checks the run is still wanted (SG48). The reason
/// is logged when it changes.
fn start_and_attach(
    starter: &dyn SessionStarter,
    registry: &SessionRegistry<Box<dyn LogSink>>,
    state: &Mutex<State>,
    lease_id: u64,
    ticket: Ticket,
    container: &str,
) {
    let key = lease_id.to_string();
    let mut delay = RETRY_FIRST;
    let mut last_reason: Option<String> = None;
    loop {
        if !is_current(state, lease_id, ticket) {
            return;
        }
        // A panic in a start must not leave the ticket taken with no session (SG51): it is a refusal
        // that may change, so it is tried again while the container runs.
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            starter.start(lease_id, container)
        }));
        let attempt = match attempt {
            Ok(attempt) => attempt,
            Err(_) => Err(StartError::Refused("the start panicked".to_string())),
        };
        let reason = match attempt {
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
            Ok(None) => "the lease's logs are off".to_string(),
            Err(StartError::Refused(reason)) => reason,
            Err(StartError::Final(reason)) => {
                give_up(state, registry, lease_id, ticket, container, &reason);
                return;
            }
            Err(StartError::Busy) => "the stream folder is held by a draining session".to_string(),
        };
        if last_reason.as_deref() != Some(reason.as_str()) {
            tracing::warn!(
                lease_id,
                container_id = container,
                reason = reason.as_str(),
                "tenant logs not started yet; trying again while the container runs"
            );
            last_reason = Some(reason);
        }
        thread::sleep(delay);
        delay = (delay * 2).min(RETRY_MAX);
    }
}

/// A start that cannot change for this container gives its slot back (SG46) and is not tried again
/// for it (SG50). The reason is logged.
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
        "tenant logs not started for this container"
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
        /// A refusal that cannot change for the container.
        Final,
        /// A start that panics.
        Panic,
        /// A session under a replaced key, whose period is open while the flag is set.
        Replaced(Arc<AtomicUsize>, Arc<std::sync::atomic::AtomicBool>),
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

    struct ReplacedSink {
        stops: Arc<AtomicUsize>,
        signed_by: SignedBy,
    }

    impl LogSink for ReplacedSink {
        fn stop(self: Box<Self>) {
            self.stops.fetch_add(1, Ordering::SeqCst);
        }
        fn signed_by(&self) -> Option<&SignedBy> {
            Some(&self.signed_by)
        }
    }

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
                Some(Step::Panic) => panic!("a start that panics"),
                Some(Step::Final) => {
                    Err(StartError::Final("a grant for another lease".to_string()))
                }
                Some(Step::Start(stops)) => {
                    self.sessions.fetch_add(1, Ordering::SeqCst);
                    Ok(Some(Box::new(CountingSink(stops))))
                }
                Some(Step::Replaced(stops, open)) => {
                    self.sessions.fetch_add(1, Ordering::SeqCst);
                    Ok(Some(Box::new(ReplacedSink {
                        stops,
                        signed_by: SignedBy {
                            lease_id: 5,
                            still_open: Arc::new(move || open.load(Ordering::SeqCst)),
                        },
                    })))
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

    /// ADR-044 Amendment 10: a session under a replaced key ends when its period is over, and the lease is
    /// started again, so the logs resume under a grant of the key in force. A session whose period is open
    /// is left alone.
    #[test]
    fn a_session_under_a_closed_key_period_ends_and_the_lease_starts_again() {
        let stops = Arc::new(AtomicUsize::new(0));
        let open = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let starter = FakeStarter::new(vec![Step::Replaced(Arc::clone(&stops), Arc::clone(&open))]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 5, "c1");
        wait_until(|| starter.sessions.load(Ordering::SeqCst) == 1);
        observer.check_replaced();
        thread::sleep(Duration::from_millis(50));
        assert_eq!(stops.load(Ordering::SeqCst), 0, "the period is still open");
        open.store(false, Ordering::SeqCst);
        observer.check_replaced();
        wait_until(|| stops.load(Ordering::SeqCst) == 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1, "drained and closed once");
        wait_until(|| starter.starts.load(Ordering::SeqCst) >= 2);
        assert!(
            starter.starts.load(Ordering::SeqCst) >= 2,
            "the lease is started again while the container runs"
        );
    }

    #[test]
    fn the_session_stops_only_when_the_lease_s_last_workload_ends() {
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![Step::Start(Arc::clone(&stops))]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 5, "c1");
        observer.running("w2", 5, "c1");
        wait_until(|| starter.starts.load(Ordering::SeqCst) >= 1);
        observer.ended("w1");
        thread::sleep(Duration::from_millis(50));
        assert_eq!(stops.load(Ordering::SeqCst), 0, "w2 still runs");
        observer.ended("w2");
        wait_until(|| stops.load(Ordering::SeqCst) == 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_workload_that_has_not_ended_keeps_its_one_session_running() {
        // A workload that has not ended is never reported as ended, so its one session keeps
        // running and is not started again.
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![Step::Start(Arc::clone(&stops))]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 5, "c1");
        wait_until(|| starter.sessions.load(Ordering::SeqCst) >= 1);
        thread::sleep(Duration::from_millis(50));
        assert_eq!(stops.load(Ordering::SeqCst), 0, "the workload still runs");
        assert_eq!(
            starter.starts.load(Ordering::SeqCst),
            1,
            "one session, not restarted"
        );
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
    fn a_refused_start_is_tried_again_while_the_container_runs() {
        // SG50: a refusal that may change is tried again while the container runs.
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![Step::Refuse, Step::Start(Arc::clone(&stops))]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 9, "c1");
        wait_until(|| starter.sessions.load(Ordering::SeqCst) == 1);
        assert_eq!(
            starter.starts.load(Ordering::SeqCst),
            2,
            "one refusal, then a start"
        );
        observer.ended("w1");
        wait_until(|| stops.load(Ordering::SeqCst) == 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_final_refusal_is_not_tried_again_for_its_container_but_a_new_one_is() {
        // SG50: a refusal that cannot change is final for its container; a new container tries again.
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![Step::Final, Step::Start(Arc::clone(&stops))]);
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
        wait_until(|| starter.sessions.load(Ordering::SeqCst) == 1);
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

    #[test]
    fn a_panicking_start_gives_its_ticket_back_and_is_tried_again() {
        // SG51: a start that panics frees the lease's ticket and is tried again while the container runs.
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![Step::Panic, Step::Start(Arc::clone(&stops))]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 17, "c1");
        wait_until(|| starter.sessions.load(Ordering::SeqCst) == 1);
        assert_eq!(
            starter.starts.load(Ordering::SeqCst),
            2,
            "one panic, then a start"
        );
        observer.ended("w1");
        wait_until(|| stops.load(Ordering::SeqCst) == 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1);
    }

    /// SG50: when the container of the session ends while another workload of the lease runs, the session
    /// moves to that workload's container: the old session is drained, and a new one starts for it.
    #[test]
    fn the_session_moves_to_a_container_still_running() {
        let stops = Arc::new(AtomicUsize::new(0));
        let starter = FakeStarter::new(vec![
            Step::Start(Arc::clone(&stops)),
            Step::Start(Arc::new(AtomicUsize::new(0))),
        ]);
        let observer = LogObserver::new(starter.clone());
        observer.running("w1", 21, "c1");
        wait_until(|| starter.sessions.load(Ordering::SeqCst) == 1);
        observer.running("w2", 21, "c2");
        observer.ended("w1");
        wait_until(|| starter.sessions.load(Ordering::SeqCst) == 2);
        wait_until(|| stops.load(Ordering::SeqCst) == 1);
        assert_eq!(
            stops.load(Ordering::SeqCst),
            1,
            "the session of the ended container is drained"
        );
        assert_eq!(
            starter.sessions.load(Ordering::SeqCst),
            2,
            "a session starts for c2"
        );
    }
}
