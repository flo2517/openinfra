//! Where the driver's sends go (ADR-057 Amendment 8), one lane per mailbox.
//!
//! The driver keeps every sent copy in its spool before it submits anything. A lane belongs to one
//! mailbox and runs its sends alone, so a slow or silent mailbox holds back only its own lane:
//!
//! - A store ([`Job::Store`]) first checks, lowest sequence first, which of the lease's older copies
//!   the mailbox lacks, and sends those in order; then the new entry. An older copy the mailbox lost
//!   is therefore sent before the new one, so nothing overtakes it.
//! - A check ([`Job::Check`]) reads the lease's copies in order and sends the mailbox the copies from
//!   the first one it lacks. A healthy mailbox is sent nothing it holds.
//! - A mailbox that answers with a wait is retried after a wait that doubles per failure, up to a cap.
//!   Its lane sends nothing else meanwhile, and no other lane waits for it.
//!
//! [`LocalDispatch`] runs the lanes on the caller's thread: deterministic, and what the tests use.
//! [`MailboxDispatch`] runs each lane on its own worker thread with a bounded queue.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use agent_chain::return_channel::{PutAnswer, ReturnChannel};

use crate::driver::SENT_PER_LEASE;
use crate::return_record;

/// The largest body a held-entry read accepts. The mailbox refuses a return above 1 MiB, so a
/// longer answer cannot be the entry.
const MAX_RETURN_ENTRY: usize = 1 << 20;

/// What the driver asks of a lease's mailboxes.
pub enum Job {
    /// The new entry must reach every mailbox of the lease. `older` are the lease's sent copies
    /// before it, ascending; a mailbox that lacks any of them is sent those first.
    Store {
        lease: u64,
        sequence: u64,
        entry: Vec<u8>,
        older: Vec<(u64, Vec<u8>)>,
    },
    /// Each mailbox of the lease is asked for the copies, in order, and sent the ones it lacks.
    Check {
        lease: u64,
        copies: Vec<(u64, Vec<u8>)>,
    },
}

/// The final outcome of a store, once every mailbox of the lease has answered it finally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    /// Every mailbox took the entry.
    Complete,
    /// Some mailboxes took it and the others did not take it for good.
    Partial,
    /// No mailbox took it, and one holds a different entry at this sequence (409). The sent copy is kept.
    Held,
    /// Every mailbox refused it for good.
    Refused,
}

/// What one mailbox answered to a stored entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Put {
    Taken,
    Held,
    Refused,
}

/// The outcome of a check, once every mailbox has answered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// Every mailbox holds every copy.
    Held,
    /// Some mailbox lacked copies; its lane is sending them.
    Missing,
    /// No mailbox lacked a copy, but some did not answer.
    Unknown,
}

/// A completed job, as the driver applies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Done {
    Stored {
        lease: u64,
        sequence: u64,
        outcome: Stored,
    },
    Checked {
        lease: u64,
        outcome: Checked,
    },
}

/// Where sends go. Neither call waits for a mailbox to answer. `submit` may run sends at once when
/// the dispatch runs on the caller's thread.
pub trait Dispatch {
    fn submit(&mut self, job: Job, now: Instant);
    /// The lease has no copies left to send: its lanes drop what they hold for it.
    fn forget(&mut self, lease: u64, now: Instant);
    fn drain(&mut self, now: Instant) -> Vec<Done>;
}

/// One mailbox of a lease. Blocking: a lane calls it off the round's thread.
pub trait MailboxPort: Send + Sync {
    /// Whether the mailbox took the entry, refused it for good, or is waiting.
    fn put(&self, lease: u64, entry: &[u8]) -> PutAnswer;
    /// The entry the mailbox holds at this sequence, if any.
    fn held(&self, lease: u64, sequence: u64) -> Result<Option<Vec<u8>>, String>;
}

/// The mailboxes of a lease, each with the base URL its lane is named after.
pub type Mailboxes = Vec<(String, Arc<dyn MailboxPort>)>;

/// Resolves the mailboxes of a lease.
pub trait LeaseMailboxes {
    fn for_lease(&mut self, lease: u64) -> Result<Mailboxes, String>;
}

/// The first wait after a failed send, doubling per failure up to the cap.
pub const LANE_WAIT_BASE: Duration = Duration::from_secs(30);
pub const LANE_WAIT_CAP: Duration = Duration::from_secs(600);

/// A queued copy and the mailbox it is for.
#[derive(Clone)]
pub struct Item {
    entry: Arc<Vec<u8>>,
    port: Arc<dyn MailboxPort>,
}

/// A lane's work, as its mailbox's commands.
enum Command {
    /// The lease's window has closed; nothing queued for it is sent any more.
    Forget { lease: u64 },
    Store {
        lease: u64,
        sequence: u64,
        entry: Arc<Vec<u8>>,
        older: Vec<(u64, Arc<Vec<u8>>)>,
        port: Arc<dyn MailboxPort>,
    },
    Check {
        job: u64,
        lease: u64,
        copies: Vec<(u64, Arc<Vec<u8>>)>,
        port: Arc<dyn MailboxPort>,
    },
}

/// What a lane reports: a final answer to a store, or a check's verdict. `base` names the mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Put {
        base: String,
        lease: u64,
        sequence: u64,
        answer: PutAnswer,
    },
    Check {
        job: u64,
        base: String,
        verdict: Verdict,
    },
}

/// One mailbox's verdict on a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Holds,
    Lacks,
    Unknown,
}

#[derive(Clone, Copy)]
struct Wait {
    attempts: u32,
    next: Instant,
}

/// One mailbox's work. Each `step` does one unit: a command's reads, or one send. The caller decides
/// when to step, so tests can drive the timing.
pub struct Lane {
    base: String,
    commands: VecDeque<Command>,
    lacking: BTreeMap<(u64, u64), Item>,
    refused: BTreeSet<(u64, u64)>,
    waits: BTreeMap<u64, Wait>,
}

/// The lease a command is for.
fn command_lease(command: &Command) -> u64 {
    match command {
        Command::Forget { lease } | Command::Store { lease, .. } | Command::Check { lease, .. } => {
            *lease
        }
    }
}

/// Whether a mailbox's held bytes are the same copy as `expected`. The sealed manifest, the identity
/// and the storage must agree; the signing key may differ. A copy re-signed under a rotated key is the
/// same backup, and a mailbox refuses to replace a sequence it holds, so the Agent does not send the
/// new bytes for it: that would block every newer copy behind it.
fn same_copy(held: &[u8], expected: &[u8]) -> bool {
    if held == expected {
        return true;
    }
    match (
        return_record::decode_entry(held),
        return_record::decode_entry(expected),
    ) {
        (Ok((a, sealed_a)), Ok((b, sealed_b))) => {
            // A copy signed under an older provider key is not the copy held: it is sent again under the
            // present key, and a mailbox that holds it replaces it (the key id is what tells them apart).
            a.fields.provider_key_id == b.fields.provider_key_id
                && a.fields.identity == b.fields.identity
                && a.fields.sealed_manifest_hash == b.fields.sealed_manifest_hash
                && a.fields.bucket == b.fields.bucket
                && a.fields.storage == b.fields.storage
                && sealed_a == sealed_b
        }
        _ => false,
    }
}

impl Lane {
    pub fn new(base: &str) -> Self {
        Self {
            base: base.to_owned(),
            commands: VecDeque::new(),
            lacking: BTreeMap::new(),
            refused: BTreeSet::new(),
            waits: BTreeMap::new(),
        }
    }

    /// Queues a command. A forget applies at once, to what came before it: a copy of the same lease
    /// that comes after it stays.
    fn command(&mut self, command: Command) {
        match command {
            Command::Forget { lease } => self.forget(lease),
            command => self.commands.push_back(command),
        }
    }

    /// Queues a copy for sending. A copy refused for good is not queued again.
    fn want(
        &mut self,
        lease: u64,
        sequence: u64,
        entry: Arc<Vec<u8>>,
        port: &Arc<dyn MailboxPort>,
    ) {
        let key = (lease, sequence);
        if self.refused.contains(&key) {
            return;
        }
        self.lacking.insert(
            key,
            Item {
                entry,
                port: Arc::clone(port),
            },
        );
        self.trim(lease);
    }

    /// Keeps only the newest copies of a lease. The driver keeps no more than [`SENT_PER_LEASE`] per
    /// lease, so an older copy waiting here is one the lane would not be asked for again. This bounds the
    /// lane's memory whatever a mailbox does.
    fn trim(&mut self, lease: u64) {
        let waiting: Vec<u64> = self
            .lacking
            .range((lease, 0)..=(lease, u64::MAX))
            .map(|(&(_, sequence), _)| sequence)
            .collect();
        for sequence in waiting
            .iter()
            .take(waiting.len().saturating_sub(SENT_PER_LEASE))
        {
            self.lacking.remove(&(lease, *sequence));
        }
        let refused: Vec<u64> = self
            .refused
            .range((lease, 0)..=(lease, u64::MAX))
            .map(|&(_, sequence)| sequence)
            .collect();
        for sequence in refused
            .iter()
            .take(refused.len().saturating_sub(SENT_PER_LEASE))
        {
            self.refused.remove(&(lease, *sequence));
        }
    }

    /// Drops everything queued for a lease whose copies are all forgotten.
    fn forget(&mut self, lease: u64) {
        self.commands
            .retain(|command| command_lease(command) != lease);
        self.lacking.retain(|(l, _), _| *l != lease);
        self.refused.retain(|(l, _)| *l != lease);
        self.waits.remove(&lease);
    }

    /// Whether the lane has a command or a copy queued at all.
    pub fn is_idle(&self) -> bool {
        self.commands.is_empty() && self.lacking.is_empty()
    }

    /// How long until the lane has something to do: `None` when idle, zero when a send is due now.
    pub fn next_due(&self, now: Instant) -> Option<Duration> {
        if !self.commands.is_empty() {
            return Some(Duration::ZERO);
        }
        if self.lacking.is_empty() {
            return None;
        }
        let mut soonest: Option<Duration> = None;
        for &(lease, _) in self.lacking.keys() {
            let until = match self.waits.get(&lease) {
                Some(w) => w.next.saturating_duration_since(now),
                None => Duration::ZERO,
            };
            soonest = Some(soonest.map_or(until, |s| s.min(until)));
        }
        soonest
    }

    /// Runs one unit of work and pushes what it learned onto `out`. Returns false when there was
    /// nothing to do.
    pub fn step(&mut self, now: Instant, out: &mut Vec<Event>) -> bool {
        if let Some(command) = self.commands.pop_front() {
            self.run_command(command, out);
            return true;
        }
        // The head of each lease is its lowest lacking sequence; only a head is sent, and a lease
        // in a wait is skipped as a whole.
        let mut last_lease = None;
        let mut chosen = None;
        for (&(lease, sequence), item) in &self.lacking {
            if last_lease == Some(lease) {
                continue;
            }
            last_lease = Some(lease);
            if self.waits.get(&lease).is_none_or(|w| now >= w.next) {
                chosen = Some((lease, sequence, item.clone()));
                break;
            }
        }
        let Some((lease, sequence, item)) = chosen else {
            return false;
        };
        let answer = item.port.put(lease, &item.entry);
        match &answer {
            PutAnswer::Taken | PutAnswer::Held => {
                self.lacking.remove(&(lease, sequence));
                self.waits.remove(&lease);
            }
            PutAnswer::Refused(_) => {
                self.lacking.remove(&(lease, sequence));
                self.refused.insert((lease, sequence));
                self.waits.remove(&lease);
            }
            PutAnswer::Later(_) => {
                let attempts = self.waits.get(&lease).map_or(0, |w| w.attempts) + 1;
                let factor = 1u32 << (attempts - 1).min(10);
                let wait = LANE_WAIT_BASE.saturating_mul(factor).min(LANE_WAIT_CAP);
                self.waits.insert(
                    lease,
                    Wait {
                        attempts,
                        next: now + wait,
                    },
                );
            }
        }
        out.push(Event::Put {
            base: self.base.clone(),
            lease,
            sequence,
            answer,
        });
        true
    }

    fn run_command(&mut self, command: Command, out: &mut Vec<Event>) {
        match command {
            Command::Forget { lease } => self.forget(lease),
            Command::Store {
                lease,
                sequence,
                entry,
                older,
                port,
            } => {
                // Older copies first, from the first one this mailbox lacks.
                let mut from = None;
                for (copy_sequence, copy) in &older {
                    match port.held(lease, *copy_sequence) {
                        Ok(Some(held)) if same_copy(&held, copy) => {}
                        _ => {
                            from = Some(*copy_sequence);
                            break;
                        }
                    }
                }
                if let Some(from) = from {
                    for (copy_sequence, copy) in older.into_iter().filter(|(s, _)| *s >= from) {
                        self.want(lease, copy_sequence, copy, &port);
                    }
                }
                self.want(lease, sequence, entry, &port);
            }
            Command::Check {
                job,
                lease,
                copies,
                port,
            } => {
                let mut verdict = Verdict::Holds;
                let mut from = None;
                for (copy_sequence, copy) in &copies {
                    match port.held(lease, *copy_sequence) {
                        Ok(Some(held)) if same_copy(&held, copy) => {}
                        Ok(_) => {
                            verdict = Verdict::Lacks;
                            from = Some(*copy_sequence);
                            break;
                        }
                        Err(_) => {
                            verdict = Verdict::Unknown;
                            break;
                        }
                    }
                }
                if let Some(from) = from {
                    for (copy_sequence, copy) in copies.into_iter().filter(|(s, _)| *s >= from) {
                        self.want(lease, copy_sequence, copy, &port);
                    }
                }
                out.push(Event::Check {
                    job,
                    base: self.base.clone(),
                    verdict,
                });
            }
        }
    }
}

/// The mailboxes each lease was last submitted to. A mailbox that a lease no longer names leaves its lane
/// for that lease, so a mailbox the tenant removed is not tried any more.
#[derive(Default)]
struct Serving(BTreeMap<u64, BTreeSet<String>>);

impl Serving {
    /// Records the lease's current mailboxes, and returns those it had and no longer has.
    fn update(&mut self, lease: u64, bases: &[String]) -> Vec<String> {
        let now: BTreeSet<String> = bases.iter().cloned().collect();
        let removed = match self.0.get(&lease) {
            Some(before) => before.difference(&now).cloned().collect(),
            None => Vec::new(),
        };
        self.0.insert(lease, now);
        removed
    }

    fn forget(&mut self, lease: u64) {
        self.0.remove(&lease);
    }
}

/// What each mailbox has answered for one job, and how many mailboxes the job waits for.
struct Pending<T> {
    /// The mailboxes this job was sent to, by name. Only these are waited for.
    expected: BTreeSet<String>,
    answers: BTreeMap<String, T>,
    /// Set once a mailbox is taken off the wait list. The mailboxes not asked may hold the entry, so
    /// a refusal of the rest is not a refusal for good.
    partial: bool,
}

#[derive(Default)]
struct Tally {
    stores: BTreeMap<(u64, u64), Pending<Put>>,
    checks: BTreeMap<u64, (u64, Pending<Verdict>)>,
    done: Vec<Done>,
}

/// The most jobs the tally follows at once. The oldest are forgotten beyond it; the next check
/// asks the mailboxes again, so nothing is lost for good.
const TALLY_CAP: usize = 1024;

impl Tally {
    fn expect_store(&mut self, lease: u64, sequence: u64, bases: &[String]) {
        if self.stores.len() >= TALLY_CAP {
            self.stores.pop_first();
        }
        self.stores.insert(
            (lease, sequence),
            Pending {
                expected: bases.iter().cloned().collect(),
                answers: BTreeMap::new(),
                partial: false,
            },
        );
    }

    fn expect_check(&mut self, job: u64, lease: u64, bases: &[String]) {
        if self.checks.len() >= TALLY_CAP {
            self.checks.pop_first();
        }
        self.checks.insert(
            job,
            (
                lease,
                Pending {
                    expected: bases.iter().cloned().collect(),
                    answers: BTreeMap::new(),
                    partial: false,
                },
            ),
        );
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Put {
                base,
                lease,
                sequence,
                answer,
            } => {
                let put = match answer {
                    PutAnswer::Taken => Put::Taken,
                    PutAnswer::Held => Put::Held,
                    PutAnswer::Refused(_) => Put::Refused,
                    PutAnswer::Later(_) => return,
                };
                if let Some(pending) = self.stores.get_mut(&(lease, sequence)) {
                    if pending.expected.contains(&base) {
                        pending.answers.entry(base).or_insert(put);
                    }
                }
            }
            Event::Check { job, base, verdict } => {
                if let Some((_, pending)) = self.checks.get_mut(&job) {
                    if pending.expected.contains(&base) {
                        pending.answers.entry(base).or_insert(verdict);
                    }
                }
            }
        }
        self.finish_ready();
    }

    /// A store that never reached one of its mailboxes stops waiting for it. The next check finds the
    /// copy missing there and sends it again. Other jobs still wait for that mailbox.
    fn unsend_store(&mut self, lease: u64, sequence: u64, base: &str) {
        if let Some(pending) = self.stores.get_mut(&(lease, sequence)) {
            if pending.expected.remove(base) {
                pending.partial = true;
            }
            pending.answers.remove(base);
        }
        self.finish_ready();
    }

    /// A mailbox the lease no longer names is no longer waited for by its pending jobs.
    fn drop_base(&mut self, lease: u64, base: &str) {
        for ((l, _), pending) in self.stores.iter_mut() {
            if *l == lease && pending.expected.remove(base) {
                pending.partial = true;
                pending.answers.remove(base);
            }
        }
        for (l, pending) in self.checks.values_mut() {
            if *l == lease && pending.expected.remove(base) {
                pending.partial = true;
                pending.answers.remove(base);
            }
        }
        self.finish_ready();
    }

    /// Reports every job that has all the answers it waits for. A job that waits for no mailbox at all
    /// is dropped without a report.
    fn finish_ready(&mut self) {
        let stores: Vec<(u64, u64)> = self
            .stores
            .iter()
            .filter(|(_, p)| p.expected.iter().all(|b| p.answers.contains_key(b)))
            .map(|(key, _)| *key)
            .collect();
        for (lease, sequence) in stores {
            let Some(pending) = self.stores.remove(&(lease, sequence)) else {
                continue;
            };
            if pending.expected.is_empty() {
                continue;
            }
            // Not every mailbox the entry went to was asked, so a refusal of those asked does not mean
            // the entry is refused everywhere. The sent copy stays, and no outcome is reported.
            if pending.partial && pending.answers.values().all(|put| *put == Put::Refused) {
                continue;
            }
            let outcome = if pending.answers.values().all(|put| *put == Put::Taken) {
                Stored::Complete
            } else if pending.answers.values().all(|put| *put == Put::Refused) {
                Stored::Refused
            } else if pending.answers.values().any(|put| *put == Put::Taken) {
                Stored::Partial
            } else {
                Stored::Held
            };
            self.done.push(Done::Stored {
                lease,
                sequence,
                outcome,
            });
        }
        let checks: Vec<u64> = self
            .checks
            .iter()
            .filter(|(_, (_, p))| p.expected.iter().all(|b| p.answers.contains_key(b)))
            .map(|(job, _)| *job)
            .collect();
        for job in checks {
            let Some((lease, pending)) = self.checks.remove(&job) else {
                continue;
            };
            if pending.expected.is_empty() {
                continue;
            }
            let outcome = if pending.answers.values().any(|v| *v == Verdict::Lacks) {
                Checked::Missing
            } else if pending.answers.values().any(|v| *v == Verdict::Unknown) {
                Checked::Unknown
            } else {
                Checked::Held
            };
            self.done.push(Done::Checked { lease, outcome });
        }
    }

    /// Drops the jobs of a lease that is forgotten; a job the lanes never answer is left to the cap.
    fn forget_lease(&mut self, lease: u64) {
        self.stores.retain(|(l, _), _| *l != lease);
        self.checks.retain(|_, (l, _)| *l != lease);
    }

    fn take(&mut self) -> Vec<Done> {
        std::mem::take(&mut self.done)
    }
}

/// Runs the lanes on the caller's thread. A submit runs the lanes that are due until none is, so a
/// test sees each send at the time it is due.
pub struct LocalDispatch<'a> {
    mailboxes: Box<dyn LeaseMailboxes + 'a>,
    lanes: BTreeMap<String, Lane>,
    tally: Tally,
    serving: Serving,
    next_job: u64,
}

impl<'a> LocalDispatch<'a> {
    pub fn new(mailboxes: Box<dyn LeaseMailboxes + 'a>) -> Self {
        Self {
            mailboxes,
            lanes: BTreeMap::new(),
            tally: Tally::default(),
            serving: Serving::default(),
            next_job: 0,
        }
    }

    fn pump(&mut self, now: Instant) {
        loop {
            let mut ran = false;
            let mut events = Vec::new();
            for lane in self.lanes.values_mut() {
                while lane.step(now, &mut events) {
                    ran = true;
                }
            }
            for event in events {
                self.tally.apply(event);
            }
            if !ran {
                break;
            }
        }
    }
}

impl Dispatch for LocalDispatch<'_> {
    fn submit(&mut self, job: Job, now: Instant) {
        let lease = match &job {
            Job::Store { lease, .. } | Job::Check { lease, .. } => *lease,
        };
        let mailboxes = self.mailboxes.for_lease(lease).unwrap_or_else(|error| {
            tracing::warn!(lease, error = %error, "the lease's mailboxes could not be read; its lanes forget them until they can be");
            Vec::new()
        });
        let bases: Vec<String> = mailboxes.iter().map(|(base, _)| base.clone()).collect();
        for base in self.serving.update(lease, &bases) {
            if let Some(lane) = self.lanes.get_mut(&base) {
                lane.command(Command::Forget { lease });
            }
            self.tally.drop_base(lease, &base);
        }
        if mailboxes.is_empty() {
            self.pump(now);
            return;
        }
        match job {
            Job::Store {
                lease,
                sequence,
                entry,
                older,
            } => {
                self.tally.expect_store(lease, sequence, &bases);
                let entry = Arc::new(entry);
                let older: Vec<(u64, Arc<Vec<u8>>)> =
                    older.into_iter().map(|(s, e)| (s, Arc::new(e))).collect();
                for (base, port) in mailboxes {
                    self.lanes
                        .entry(base.clone())
                        .or_insert_with(|| Lane::new(&base))
                        .command(Command::Store {
                            lease,
                            sequence,
                            entry: Arc::clone(&entry),
                            older: older.clone(),
                            port,
                        });
                }
            }
            Job::Check { lease, copies } => {
                let job = self.next_job;
                self.next_job += 1;
                self.tally.expect_check(job, lease, &bases);
                let copies: Vec<(u64, Arc<Vec<u8>>)> =
                    copies.into_iter().map(|(s, e)| (s, Arc::new(e))).collect();
                for (base, port) in mailboxes {
                    self.lanes
                        .entry(base.clone())
                        .or_insert_with(|| Lane::new(&base))
                        .command(Command::Check {
                            job,
                            lease,
                            copies: copies.clone(),
                            port,
                        });
                }
            }
        }
        self.pump(now);
    }

    fn forget(&mut self, lease: u64, now: Instant) {
        self.tally.forget_lease(lease);
        self.serving.forget(lease);
        for lane in self.lanes.values_mut() {
            lane.command(Command::Forget { lease });
        }
        self.pump(now);
    }

    fn drain(&mut self, now: Instant) -> Vec<Done> {
        self.pump(now);
        self.tally.take()
    }
}

/// The most commands a lane's worker queues. A full queue leaves that mailbox to the next check.
const WORKER_QUEUE_CAP: usize = 16;

/// A lease's mailboxes are read from the chain again after this long, so a mailbox the tenant removed
/// leaves the lanes.
const CHANNEL_TTL: Duration = Duration::from_secs(60);

/// The chain's view of a lease's mailboxes, opened once per lease and read again after [`CHANNEL_TTL`].
pub struct ChannelMailboxes {
    verifier: Arc<dyn agent_chain::verifier::ChainVerifier>,
    operator: Vec<String>,
    options: agent_chain::delivery::DeliveryOptions,
    handle: tokio::runtime::Handle,
    channels: BTreeMap<u64, Opened>,
}

/// One lease's channel, as it was last read.
struct Opened {
    channel: Arc<ReturnChannel>,
    /// The account whose lease it is. Leases whose record is gone from the chain count as one tenant.
    tenant: [u8; 32],
    at: Instant,
}

impl ChannelMailboxes {
    /// The lease's tenant, and whether the mailbox is one of the operator's own. The lease's channel
    /// is the one [`LeaseMailboxes::for_lease`] last gave.
    fn sender(&self, lease: u64, base: &str) -> Result<([u8; 32], bool), String> {
        let opened = self
            .channels
            .get(&lease)
            .ok_or("the lease's mailboxes were not read")?;
        Ok((opened.tenant, opened.channel.is_operator(base)))
    }
}

/// One mailbox of a lease's channel, by its index in the channel.
struct ChannelPort {
    channel: Arc<ReturnChannel>,
    index: usize,
    handle: tokio::runtime::Handle,
}

impl MailboxPort for ChannelPort {
    fn put(&self, lease: u64, entry: &[u8]) -> PutAnswer {
        self.handle
            .block_on(self.channel.put_at(self.index, lease, entry))
    }

    fn held(&self, lease: u64, sequence: u64) -> Result<Option<Vec<u8>>, String> {
        self.handle.block_on(
            self.channel
                .held_at(self.index, lease, sequence, MAX_RETURN_ENTRY),
        )
    }
}

impl LeaseMailboxes for ChannelMailboxes {
    fn for_lease(&mut self, lease: u64) -> Result<Mailboxes, String> {
        let fresh = self
            .channels
            .get(&lease)
            .filter(|opened| opened.at.elapsed() < CHANNEL_TTL)
            .map(|opened| Arc::clone(&opened.channel));
        let channel = match fresh {
            Some(channel) => channel,
            None => {
                let opened = self
                    .handle
                    .block_on(ReturnChannel::open(
                        Arc::clone(&self.verifier),
                        &self.operator,
                        self.options.clone(),
                        lease,
                    ))
                    .map(Arc::new)?;
                let tenant = self
                    .handle
                    .block_on(self.verifier.read_lease(lease))
                    .map_err(|error| error.to_string())?
                    .map_or([0; 32], |record| record.consumer);
                if self.channels.len() >= 4096 {
                    self.channels.clear();
                }
                self.channels.insert(
                    lease,
                    Opened {
                        channel: Arc::clone(&opened),
                        tenant,
                        at: Instant::now(),
                    },
                );
                opened
            }
        };
        Ok(channel
            .bases()
            .into_iter()
            .enumerate()
            .map(|(index, base)| {
                (
                    base,
                    Arc::new(ChannelPort {
                        channel: Arc::clone(&channel),
                        index,
                        handle: self.handle.clone(),
                    }) as Arc<dyn MailboxPort>,
                )
            })
            .collect())
    }
}

/// One mailbox's worker: owns its lane, runs it off the caller's thread, and reports each event.
fn lane_worker(base: String, rx: Receiver<Command>, events: Sender<Event>, idle: Duration) {
    let mut lane = Lane::new(&base);
    let mut out = Vec::new();
    let mut last = Instant::now();
    loop {
        let wait = lane.next_due(Instant::now()).unwrap_or(idle);
        match rx.recv_timeout(wait) {
            Ok(command) => {
                lane.command(command);
                last = Instant::now();
            }
            Err(RecvTimeoutError::Timeout) => {
                if lane.is_idle() && last.elapsed() >= idle {
                    // A command queued while the wait ended is taken before the worker ends.
                    match rx.try_recv() {
                        Ok(command) => {
                            lane.command(command);
                            last = Instant::now();
                        }
                        Err(_) => return,
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
        while let Ok(command) = rx.try_recv() {
            lane.command(command);
            last = Instant::now();
        }
        while lane.step(Instant::now(), &mut out) {
            for event in out.drain(..) {
                if events.send(event).is_err() {
                    return;
                }
            }
        }
    }
}

/// The mailboxes' dispatch: one worker thread per mailbox, each with its own bounded queue.
pub struct MailboxDispatch {
    mailboxes: ChannelMailboxes,
    lanes: Lanes,
    events_rx: Receiver<Event>,
    tally: Tally,
    serving: Serving,
    next_job: u64,
    _runtime: tokio::runtime::Runtime,
}

/// The most lane workers at once for the mailboxes that tenants name. The operator's own mailboxes
/// always get a worker: there are only as many as its configuration names.
const MAX_LANE_WORKERS: usize = 64;
/// The most of those lanes that one tenant's leases use at once, whatever their mailboxes do.
const MAX_LANES_PER_TENANT: usize = 8;
/// A lane worker with nothing to do for this long ends. The next command starts it again.
const LANE_IDLE: Duration = Duration::from_secs(300);

/// Whom a command is sent for.
#[derive(Clone, Copy)]
struct Origin {
    lease: u64,
    tenant: [u8; 32],
    /// Whether the mailbox is one of the operator's own.
    operator: bool,
}

/// One running lane worker.
struct Worker {
    tx: SyncSender<Command>,
    thread: std::thread::JoinHandle<()>,
    operator: bool,
    /// The leases the lane may hold something for, each with its tenant.
    leases: BTreeMap<u64, [u8; 32]>,
    /// The leases whose forget the lane has not taken yet: its queue was full. Always among `leases`.
    forgets: BTreeSet<u64>,
}

impl Worker {
    /// Queues the lease's pending forget, if there is one. False when the queue has no room.
    fn deliver_forget(&mut self, lease: u64) -> bool {
        if !self.forgets.contains(&lease) {
            return true;
        }
        match self.tx.try_send(Command::Forget { lease }) {
            Err(TrySendError::Full(_)) => false,
            // A lane that ended holds nothing for the lease.
            Ok(()) | Err(TrySendError::Disconnected(_)) => {
                self.forgets.remove(&lease);
                self.leases.remove(&lease);
                true
            }
        }
    }
}

/// The running lanes, by mailbox.
struct Lanes {
    workers: BTreeMap<String, Worker>,
    events: Sender<Event>,
    idle: Duration,
}

impl Lanes {
    fn new(events: Sender<Event>, idle: Duration) -> Self {
        Self {
            workers: BTreeMap::new(),
            events,
            idle,
        }
    }

    /// Hands a command to the mailbox's lane, starting its worker when there is none. An error leaves
    /// the mailbox to the next check. A pending forget of the lease goes first, so it never drops a
    /// copy that was sent after it.
    fn send(&mut self, base: &str, from: Origin, command: Command) -> Result<(), String> {
        self.workers
            .retain(|_, worker| !worker.thread.is_finished());
        if !from.operator && !self.has_share(base, &from.tenant) {
            return Err("the tenant's leases already use their share of the lanes".to_owned());
        }
        let command = match self.workers.get_mut(base) {
            None => command,
            Some(worker) => {
                if !worker.deliver_forget(from.lease) {
                    return Err("the mailbox's queue is full".to_owned());
                }
                match worker.tx.try_send(command) {
                    Ok(()) => {
                        worker.leases.insert(from.lease, from.tenant);
                        return Ok(());
                    }
                    Err(TrySendError::Full(_)) => {
                        return Err("the mailbox's queue is full".to_owned())
                    }
                    // It ended while idle: the command is taken back and given to a new worker.
                    Err(TrySendError::Disconnected(command)) => {
                        self.workers.remove(base);
                        command
                    }
                }
            }
        };
        let tenants_lanes = self.workers.values().filter(|w| !w.operator).count();
        if !from.operator && tenants_lanes >= MAX_LANE_WORKERS {
            return Err("too many mailboxes are being served at once".to_owned());
        }
        let (tx, rx) = mpsc::sync_channel(WORKER_QUEUE_CAP);
        tx.try_send(command)
            .map_err(|_| "the mailbox's worker stopped".to_owned())?;
        let (events, idle, name) = (self.events.clone(), self.idle, base.to_owned());
        let thread = std::thread::spawn(move || lane_worker(name, rx, events, idle));
        self.workers.insert(
            base.to_owned(),
            Worker {
                tx,
                thread,
                operator: from.operator,
                leases: BTreeMap::from([(from.lease, from.tenant)]),
                forgets: BTreeSet::new(),
            },
        );
        Ok(())
    }

    /// Whether the tenant may use the mailbox's lane: it already does, or its leases use fewer lanes
    /// than its share.
    fn has_share(&self, base: &str, tenant: &[u8; 32]) -> bool {
        let used: Vec<&String> = self
            .workers
            .iter()
            .filter(|(_, w)| !w.operator && w.leases.values().any(|t| t == tenant))
            .map(|(name, _)| name)
            .collect();
        used.len() < MAX_LANES_PER_TENANT || used.iter().any(|name| *name == base)
    }

    /// The mailbox's lane drops what it holds for the lease.
    fn forget_at(&mut self, base: &str, lease: u64) {
        if let Some(worker) = self.workers.get_mut(base) {
            if worker.leases.contains_key(&lease) {
                worker.forgets.insert(lease);
                worker.deliver_forget(lease);
            }
        }
    }

    /// Every lane that may hold something for the lease drops it. The other lanes are sent nothing.
    fn forget(&mut self, lease: u64) {
        for worker in self.workers.values_mut() {
            if worker.leases.contains_key(&lease) {
                worker.forgets.insert(lease);
                worker.deliver_forget(lease);
            }
        }
    }

    /// Sends the forgets that found a full queue, each to its own lane: nothing else would send them,
    /// because their lease has no copies left to be forgotten by.
    fn deliver_forgets(&mut self) {
        for worker in self.workers.values_mut() {
            for lease in worker.forgets.clone() {
                if !worker.deliver_forget(lease) {
                    break;
                }
            }
        }
    }
}

impl MailboxDispatch {
    /// The dispatch for the operator's mailboxes. An error when its runtime cannot start.
    pub fn new(
        verifier: Arc<dyn agent_chain::verifier::ChainVerifier>,
        operator: Vec<String>,
        options: agent_chain::delivery::DeliveryOptions,
    ) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let (events_tx, events_rx) = mpsc::channel();
        Ok(Self {
            mailboxes: ChannelMailboxes {
                verifier,
                operator,
                options,
                handle: runtime.handle().clone(),
                channels: BTreeMap::new(),
            },
            lanes: Lanes::new(events_tx, LANE_IDLE),
            events_rx,
            tally: Tally::default(),
            serving: Serving::default(),
            next_job: 0,
            _runtime: runtime,
        })
    }

    /// Hands a command of the lease to the mailbox's lane.
    fn send(&mut self, base: &str, lease: u64, command: Command) -> Result<(), String> {
        let (tenant, operator) = self.mailboxes.sender(lease, base)?;
        self.lanes.send(
            base,
            Origin {
                lease,
                tenant,
                operator,
            },
            command,
        )
    }
}

impl Dispatch for MailboxDispatch {
    fn submit(&mut self, job: Job, _now: Instant) {
        let lease = match &job {
            Job::Store { lease, .. } | Job::Check { lease, .. } => *lease,
        };
        let mailboxes = self.mailboxes.for_lease(lease).unwrap_or_else(|error| {
            tracing::warn!(lease, error = %error, "the lease's mailboxes could not be read; its lanes forget them until they can be");
            Vec::new()
        });
        let bases: Vec<String> = mailboxes.iter().map(|(base, _)| base.clone()).collect();
        for base in self.serving.update(lease, &bases) {
            self.lanes.forget_at(&base, lease);
            self.tally.drop_base(lease, &base);
        }
        if mailboxes.is_empty() {
            return;
        }
        match job {
            Job::Store {
                lease,
                sequence,
                entry,
                older,
            } => {
                self.tally.expect_store(lease, sequence, &bases);
                let entry = Arc::new(entry);
                let older: Vec<(u64, Arc<Vec<u8>>)> =
                    older.into_iter().map(|(s, e)| (s, Arc::new(e))).collect();
                for (base, port) in mailboxes {
                    let command = Command::Store {
                        lease,
                        sequence,
                        entry: Arc::clone(&entry),
                        older: older.clone(),
                        port,
                    };
                    if self.send(&base, lease, command).is_err() {
                        self.tally.unsend_store(lease, sequence, &base);
                    }
                }
            }
            Job::Check { lease, copies } => {
                let job = self.next_job;
                self.next_job += 1;
                self.tally.expect_check(job, lease, &bases);
                let copies: Vec<(u64, Arc<Vec<u8>>)> =
                    copies.into_iter().map(|(s, e)| (s, Arc::new(e))).collect();
                for (base, port) in mailboxes {
                    let command = Command::Check {
                        job,
                        lease,
                        copies: copies.clone(),
                        port,
                    };
                    if let Err(_reason) = self.send(&base, lease, command) {
                        self.tally.apply(Event::Check {
                            job,
                            base,
                            verdict: Verdict::Unknown,
                        });
                    }
                }
            }
        }
    }

    fn forget(&mut self, lease: u64, _now: Instant) {
        self.tally.forget_lease(lease);
        self.serving.forget(lease);
        self.lanes.forget(lease);
    }

    fn drain(&mut self, _now: Instant) -> Vec<Done> {
        self.lanes.deliver_forgets();
        while let Ok(event) = self.events_rx.try_recv() {
            self.tally.apply(event);
        }
        self.tally.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::sync::Mutex;

    /// A mailbox that answers wait for lease 1 and taken for every other lease.
    struct StuckOnLeaseOne;

    impl MailboxPort for StuckOnLeaseOne {
        fn put(&self, lease: u64, _entry: &[u8]) -> PutAnswer {
            if lease == 1 {
                PutAnswer::Later("stuck".into())
            } else {
                PutAnswer::Taken
            }
        }

        fn held(&self, _lease: u64, _sequence: u64) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
    }

    /// Copies waiting on a stuck lease must not stop another lease's copy from being sent.
    #[test]
    fn a_lane_full_of_copies_waiting_on_one_lease_still_sends_another_lease() {
        let port: Arc<dyn MailboxPort> = Arc::new(StuckOnLeaseOne);
        let mut lane = Lane::new("m");
        for sequence in 1..=70u64 {
            lane.command(Command::Store {
                lease: 1,
                sequence,
                entry: Arc::new(vec![sequence as u8]),
                older: Vec::new(),
                port: Arc::clone(&port),
            });
        }
        lane.command(Command::Store {
            lease: 2,
            sequence: 1,
            entry: Arc::new(vec![9]),
            older: Vec::new(),
            port: Arc::clone(&port),
        });
        let now = Instant::now();
        let mut out = Vec::new();
        for _ in 0..500 {
            if !lane.step(now, &mut out) {
                break;
            }
        }
        assert!(
            out.iter().any(|event| matches!(
                event,
                Event::Put {
                    lease: 2,
                    answer: PutAnswer::Taken,
                    ..
                }
            )),
            "the other lease's copy was never sent: {out:?}"
        );
    }

    /// A mailbox that takes every copy, or never answers.
    enum Behaviour {
        Taken,
        Silent,
    }

    impl MailboxPort for Behaviour {
        fn put(&self, _lease: u64, _entry: &[u8]) -> PutAnswer {
            match self {
                Behaviour::Taken => PutAnswer::Taken,
                Behaviour::Silent => PutAnswer::Later("silent".into()),
            }
        }

        fn held(&self, _lease: u64, _sequence: u64) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
    }

    /// A tenant's list of mailboxes that the test can change.
    struct Listed(Arc<Mutex<Mailboxes>>);

    impl LeaseMailboxes for Listed {
        fn for_lease(&mut self, _lease: u64) -> Result<Mailboxes, String> {
            Ok(self.0.lock().unwrap().clone())
        }
    }

    /// A silent mailbox keeps no more than the three newest copies of a lease. Older copies are not
    /// held in memory without limit, so 300 passes with no answer leave three.
    #[test]
    fn a_silent_mailbox_keeps_only_the_three_newest_copies_per_lease() {
        let port: Arc<dyn MailboxPort> = Arc::new(Behaviour::Silent);
        let mut lane = Lane::new("m");
        for sequence in 1..=300u64 {
            lane.command(Command::Store {
                lease: 1,
                sequence,
                entry: Arc::new(vec![sequence as u8]),
                older: Vec::new(),
                port: Arc::clone(&port),
            });
        }
        let now = Instant::now();
        let mut out = Vec::new();
        for _ in 0..5000 {
            if !lane.step(now, &mut out) {
                break;
            }
        }
        let kept: Vec<u64> = lane
            .lacking
            .range((1, 0)..=(1, u64::MAX))
            .map(|(&(_, sequence), _)| sequence)
            .collect();
        assert_eq!(kept, vec![298, 299, 300]);
    }

    /// A mailbox the tenant removes from a lease leaves that lease's work in its lane, and a copy that
    /// was waiting on it completes on the mailboxes that remain.
    #[test]
    fn a_mailbox_removed_from_a_lease_leaves_the_lanes_and_the_pending_copy_completes() {
        let taken: Arc<dyn MailboxPort> = Arc::new(Behaviour::Taken);
        let silent: Arc<dyn MailboxPort> = Arc::new(Behaviour::Silent);
        let listed = Arc::new(Mutex::new(vec![
            ("a".to_string(), Arc::clone(&taken)),
            ("b".to_string(), Arc::clone(&silent)),
        ]));
        let mut dispatch = LocalDispatch::new(Box::new(Listed(Arc::clone(&listed))));
        let now = Instant::now();
        dispatch.submit(
            Job::Store {
                lease: 1,
                sequence: 1,
                entry: vec![1],
                older: Vec::new(),
            },
            now,
        );
        assert!(dispatch.lanes["b"].lacking.contains_key(&(1, 1)));
        assert!(dispatch.drain(now).is_empty(), "b has not answered yet");

        listed.lock().unwrap().retain(|(base, _)| base != "b");
        dispatch.submit(
            Job::Store {
                lease: 1,
                sequence: 2,
                entry: vec![2],
                older: Vec::new(),
            },
            now,
        );
        assert!(
            dispatch.lanes["b"]
                .lacking
                .range((1, 0)..=(1, u64::MAX))
                .next()
                .is_none(),
            "b still holds copies of a lease it no longer serves"
        );
        let done = dispatch.drain(now);
        assert!(
            done.iter().any(|d| matches!(
                d,
                Done::Stored {
                    lease: 1,
                    sequence: 1,
                    outcome: Stored::Complete,
                }
            )),
            "the copy waiting on b never completed: {done:?}"
        );
    }

    /// A mailbox list the test can break: `None` makes the lease's mailboxes unreadable.
    struct Flaky(Arc<Mutex<Option<Mailboxes>>>);

    impl LeaseMailboxes for Flaky {
        fn for_lease(&mut self, _lease: u64) -> Result<Mailboxes, String> {
            self.0
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| "the chain could not be read".to_string())
        }
    }

    /// A lease whose mailboxes cannot be read forgets the lease's work in its lanes, so the lanes do not
    /// keep trying a mailbox the lease may no longer name.
    #[test]
    fn a_lease_whose_mailboxes_cannot_be_read_leaves_the_lanes() {
        let silent: Arc<dyn MailboxPort> = Arc::new(Behaviour::Silent);
        let state = Arc::new(Mutex::new(Some(vec![(
            "a".to_string(),
            Arc::clone(&silent),
        )])));
        let mut dispatch = LocalDispatch::new(Box::new(Flaky(Arc::clone(&state))));
        let now = Instant::now();
        dispatch.submit(
            Job::Store {
                lease: 1,
                sequence: 1,
                entry: vec![1],
                older: Vec::new(),
            },
            now,
        );
        assert!(dispatch.lanes["a"].lacking.contains_key(&(1, 1)));
        *state.lock().unwrap() = None;
        dispatch.submit(
            Job::Check {
                lease: 1,
                copies: Vec::new(),
            },
            now,
        );
        assert!(
            dispatch.lanes["a"]
                .lacking
                .range((1, 0)..=(1, u64::MAX))
                .next()
                .is_none(),
            "the lane still holds copies for a lease whose mailboxes cannot be read"
        );
    }

    /// A job waits for the mailboxes it was sent to, by name. A mailbox added after the job is not
    /// waited for, and removing one leaves the others waited for.
    #[test]
    fn a_job_waits_for_the_names_it_was_sent_to() {
        let mut tally = Tally::default();
        tally.expect_store(1, 1, &["a".to_string(), "b".to_string()]);
        tally.apply(Event::Put {
            base: "a".into(),
            lease: 1,
            sequence: 1,
            answer: PutAnswer::Refused(400),
        });
        // "c" was added after the job and removed again: the job never waited for it.
        tally.drop_base(1, "c");
        assert!(tally.take().is_empty(), "the job still waits for b");
        tally.apply(Event::Put {
            base: "b".into(),
            lease: 1,
            sequence: 1,
            answer: PutAnswer::Taken,
        });
        assert!(
            tally.take().iter().any(|d| matches!(
                d,
                Done::Stored {
                    lease: 1,
                    sequence: 1,
                    outcome: Stored::Partial,
                }
            )),
            "a refused by b's taken copy is not partial"
        );
    }

    /// A store whose send to one mailbox fails stops waiting for that mailbox only; the other jobs
    /// still wait for it.
    #[test]
    fn a_store_that_never_reached_a_mailbox_stops_waiting_for_it_alone() {
        let mut tally = Tally::default();
        tally.expect_store(1, 1, &["a".to_string(), "b".to_string()]);
        tally.expect_store(1, 2, &["a".to_string(), "b".to_string()]);
        tally.unsend_store(1, 1, "b");
        tally.apply(Event::Put {
            base: "a".into(),
            lease: 1,
            sequence: 1,
            answer: PutAnswer::Taken,
        });
        assert!(
            tally.take().iter().any(|d| matches!(
                d,
                Done::Stored {
                    lease: 1,
                    sequence: 1,
                    outcome: Stored::Complete,
                }
            )),
            "the store that never reached b did not complete on a"
        );
        tally.apply(Event::Put {
            base: "a".into(),
            lease: 1,
            sequence: 2,
            answer: PutAnswer::Taken,
        });
        assert!(
            tally.take().is_empty(),
            "the second store still waits for b"
        );
    }

    /// A mailbox that answers nothing until the test opens it, and counts the copies it took.
    #[derive(Default)]
    struct Gate {
        open: Mutex<bool>,
        opened: std::sync::Condvar,
        taken: Mutex<Vec<(u64, u8)>>,
    }

    impl Gate {
        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }

        fn taken(&self) -> Vec<(u64, u8)> {
            self.taken.lock().unwrap().clone()
        }
    }

    impl MailboxPort for Gate {
        fn put(&self, lease: u64, entry: &[u8]) -> PutAnswer {
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.opened.wait(open).unwrap();
            }
            self.taken.lock().unwrap().push((lease, entry[0]));
            PutAnswer::Taken
        }

        fn held(&self, _lease: u64, _sequence: u64) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
    }

    fn store(lease: u64, byte: u8, port: &Arc<dyn MailboxPort>) -> Command {
        Command::Store {
            lease,
            sequence: u64::from(byte),
            entry: Arc::new(vec![byte]),
            older: Vec::new(),
            port: Arc::clone(port),
        }
    }

    fn from(lease: u64, tenant: u8) -> Origin {
        Origin {
            lease,
            tenant: [tenant; 32],
            operator: false,
        }
    }

    fn lanes(idle: Duration) -> (Lanes, Receiver<Event>) {
        let (events, rx) = mpsc::channel();
        (Lanes::new(events, idle), rx)
    }

    /// Fills the lane's queue with stores of the lease, while its worker waits on the mailbox.
    fn fill(lanes: &mut Lanes, base: &str, lease: u64, port: &Arc<dyn MailboxPort>) {
        lanes
            .send(base, from(lease, 1), store(lease, 200, port))
            .unwrap();
        // The worker takes the first command and blocks in the mailbox, then the queue fills.
        std::thread::sleep(Duration::from_millis(200));
        while lanes
            .send(base, from(lease, 1), store(lease, 201, port))
            .is_ok()
        {}
    }

    fn wait_for(what: &str, done: impl Fn() -> bool) {
        let until = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < until, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A forget goes once, and only to the lanes that hold something for the lease. One that finds a
    /// full queue waits for that lane alone.
    #[test]
    fn a_forget_goes_once_to_each_lane_that_serves_the_lease() {
        let (mut lanes, _rx) = lanes(LANE_IDLE);
        let slow = Arc::new(Gate::default());
        let slow_port: Arc<dyn MailboxPort> = slow.clone();
        let quick: Arc<dyn MailboxPort> = Arc::new(Behaviour::Taken);
        fill(&mut lanes, "slow", 1, &slow_port);
        lanes
            .send("quick", from(1, 1), store(1, 1, &quick))
            .unwrap();
        lanes
            .send("other", from(2, 1), store(2, 1, &quick))
            .unwrap();

        lanes.forget(1);
        assert!(lanes.workers["slow"].forgets.contains(&1), "it is kept");
        assert!(lanes.workers["quick"].forgets.is_empty());
        assert!(!lanes.workers["quick"].leases.contains_key(&1));
        assert!(lanes.workers["other"].leases.contains_key(&2));
        lanes.deliver_forgets();
        assert!(lanes.workers["slow"].forgets.contains(&1));

        // The healthy lane gets a new copy of the lease, and nothing drops it.
        let healthy = Arc::new(Gate::default());
        healthy.open();
        let healthy_port: Arc<dyn MailboxPort> = healthy.clone();
        lanes
            .send("quick", from(1, 1), store(1, 7, &healthy_port))
            .unwrap();
        lanes.deliver_forgets();
        wait_for("the new copy is sent", || healthy.taken() == [(1, 7)]);
        assert!(lanes.workers["quick"].leases.contains_key(&1));

        slow.open();
        wait_for("the slow lane has room", || {
            lanes.workers["slow"]
                .tx
                .try_send(Command::Forget { lease: 99 })
                .is_ok()
        });
        lanes.deliver_forgets();
        assert!(lanes.workers["slow"].forgets.is_empty());
        assert!(!lanes.workers["slow"].leases.contains_key(&1));
    }

    /// A copy sent to a lane that still owes the lease a forget goes behind that forget, or not at all.
    #[test]
    fn a_new_copy_never_goes_before_a_forget_of_its_lease() {
        let (mut lanes, _rx) = lanes(LANE_IDLE);
        let slow = Arc::new(Gate::default());
        let port: Arc<dyn MailboxPort> = slow.clone();
        fill(&mut lanes, "m", 1, &port);
        lanes.forget(1);
        assert!(lanes.send("m", from(1, 1), store(1, 7, &port)).is_err());
        assert!(lanes.workers["m"].forgets.contains(&1));
        slow.open();
        wait_for("the new copy is taken once there is room", || {
            slow.taken().contains(&(1, 200))
        });
        let until = Instant::now() + Duration::from_secs(10);
        while lanes.send("m", from(1, 1), store(1, 7, &port)).is_err() {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(lanes.workers["m"].forgets.is_empty());
        wait_for("the new copy is sent", || slow.taken().contains(&(1, 7)));
    }

    /// One tenant's silent mailboxes leave places for the others, and the operator's own mailbox gets
    /// its lane whatever the tenants use.
    #[test]
    fn a_tenant_has_a_share_of_the_lanes_and_the_operator_always_gets_one() {
        let (mut lanes, _rx) = lanes(LANE_IDLE);
        let silent: Arc<dyn MailboxPort> = Arc::new(Behaviour::Silent);
        let send = |lanes: &mut Lanes, base: &str, origin: Origin| {
            lanes.send(base, origin, store(origin.lease, 1, &silent))
        };
        let mut lease = 0;
        for tenant in 0..(MAX_LANE_WORKERS / MAX_LANES_PER_TENANT) as u8 {
            for lane in 0..MAX_LANES_PER_TENANT {
                lease += 1;
                send(
                    &mut lanes,
                    &format!("t{tenant}-{lane}"),
                    from(lease, tenant),
                )
                .unwrap();
            }
            let refused = send(&mut lanes, &format!("t{tenant}-more"), from(lease, tenant));
            assert!(refused.is_err(), "tenant {tenant} used more than its share");
            // Its own lanes still take its commands, another tenant's lane doesn't.
            send(
                &mut lanes,
                &format!("t{tenant}-0"),
                from(lease + 1000, tenant),
            )
            .unwrap();
            if tenant > 0 {
                assert!(send(&mut lanes, "t0-0", from(lease, tenant)).is_err());
            }
        }
        assert!(
            send(&mut lanes, "new", from(5000, 250)).is_err(),
            "all are used"
        );
        let own = Origin {
            operator: true,
            ..from(5000, 0)
        };
        send(&mut lanes, "own", own).unwrap();

        // The operator's lane costs a tenant nothing, and a forgotten lease gives its places back.
        assert!(!lanes.has_share("t0-more", &[0; 32]));
        lanes.forget(1);
        assert!(lanes.workers["t0-0"].leases.contains_key(&1008));
        assert!(!lanes.has_share("t0-more", &[0; 32]));
        lanes.forget(1008);
        lanes.forget(8);
        assert!(lanes.has_share("t0-more", &[0; 32]));
    }

    /// A lane worker with nothing to do ends after its idle period, and a worker that has ended does
    /// not take commands any more, so the next command starts a new one.
    #[test]
    fn a_command_sent_after_an_idle_worker_ended_starts_a_new_one() {
        let (mut lanes, _rx) = lanes(Duration::from_millis(30));
        let gate = Arc::new(Gate::default());
        gate.open();
        let port: Arc<dyn MailboxPort> = gate.clone();
        lanes.send("m", from(1, 1), store(1, 1, &port)).unwrap();
        wait_for("the idle worker ends", || {
            lanes.workers["m"].thread.is_finished()
        });
        lanes.send("m", from(2, 1), store(2, 2, &port)).unwrap();
        wait_for("the command is not lost", || {
            gate.taken() == [(1, 1), (2, 2)]
        });
        assert!(
            !lanes.workers["m"].leases.contains_key(&1),
            "the new lane holds nothing for the first lease"
        );
    }

    #[test]
    fn a_refusal_is_not_a_refusal_for_good_while_a_mailbox_was_never_asked() {
        let mut tally = Tally::default();
        tally.expect_store(1, 1, &["a".to_owned(), "b".to_owned()]);
        tally.apply(Event::Put {
            base: "a".into(),
            lease: 1,
            sequence: 1,
            answer: PutAnswer::Refused(410),
        });
        tally.unsend_store(1, 1, "b");
        assert!(tally.take().is_empty(), "unsent: nothing is reported");

        let mut tally = Tally::default();
        tally.expect_store(1, 1, &["a".to_owned(), "b".to_owned()]);
        tally.apply(Event::Put {
            base: "a".into(),
            lease: 1,
            sequence: 1,
            answer: PutAnswer::Refused(410),
        });
        tally.drop_base(1, "b");
        assert!(
            tally.take().is_empty(),
            "dropped from the list: nothing is reported"
        );
    }

    #[test]
    fn a_mailbox_that_holds_a_different_entry_is_reported_held_not_complete() {
        let mut tally = Tally::default();
        tally.expect_store(1, 1, &["a".to_owned()]);
        tally.apply(Event::Put {
            base: "a".into(),
            lease: 1,
            sequence: 1,
            answer: PutAnswer::Held,
        });
        assert_eq!(
            tally.take(),
            vec![Done::Stored {
                lease: 1,
                sequence: 1,
                outcome: Stored::Held,
            }]
        );
    }

    #[test]
    fn a_refusal_by_every_mailbox_asked_is_still_a_refusal_for_good() {
        let mut tally = Tally::default();
        tally.expect_store(1, 1, &["a".to_owned(), "b".to_owned()]);
        for base in ["a", "b"] {
            tally.apply(Event::Put {
                base: base.into(),
                lease: 1,
                sequence: 1,
                answer: PutAnswer::Refused(410),
            });
        }
        assert_eq!(
            tally.take(),
            vec![Done::Stored {
                lease: 1,
                sequence: 1,
                outcome: Stored::Refused,
            }]
        );
    }

    #[test]
    fn an_idle_lane_worker_ends() {
        let (events_tx, _events_rx) = mpsc::channel();
        let (tx, rx) = mpsc::sync_channel(WORKER_QUEUE_CAP);
        let handle = std::thread::spawn(move || {
            lane_worker("m".into(), rx, events_tx, Duration::from_millis(30))
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(handle.is_finished(), "the idle worker is still running");
        assert!(matches!(
            tx.try_send(Command::Forget { lease: 1 }),
            Err(TrySendError::Disconnected(_))
        ));
    }

    #[test]
    fn a_copy_under_a_rotated_key_is_not_the_copy_held() {
        use crate::return_record::{self, Identity, Storage};
        use agent_core::composite::{CompositeKeyPair, ParamSet};
        let identity = Identity {
            chain_genesis: [0x41; 32],
            lease_id: 4,
            snapshot_id: [0x51; 32],
            order_sequence: 1,
        };
        let (sealed, bucket) =
            return_record::seal_manifest(&[0x11; 32], &identity, &[7u8; 40]).unwrap();
        let hash: [u8; 32] = Sha256::digest(&sealed).into();
        let old = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x55; 64]).unwrap();
        let new = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x44; 64]).unwrap();
        let under_old = return_record::encode_entry(
            &return_record::sign(identity, hash, bucket, Storage::Inline, &old).unwrap(),
            Some(&sealed),
        )
        .unwrap();
        let under_new = return_record::encode_entry(
            &return_record::sign(identity, hash, bucket, Storage::Inline, &new).unwrap(),
            Some(&sealed),
        )
        .unwrap();
        assert_ne!(under_old, under_new);
        assert!(
            !same_copy(&under_old, &under_new),
            "the held copy is under an older key"
        );
        assert!(same_copy(&under_new, &under_new));
        let mut other = identity;
        other.order_sequence = 2;
        let different = return_record::encode_entry(
            &return_record::sign(other, hash, bucket, Storage::Inline, &new).unwrap(),
            Some(&sealed),
        )
        .unwrap();
        assert!(!same_copy(&under_old, &different));
    }
}
