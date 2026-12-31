//! One round of the snapshot order loop (ADR-057), over injected parts. Off by default: the driver
//! starts only when it is enabled and has a dispatch, so no pass runs whose manifest has nowhere to go
//! (Amendment 8, rule 8).
//!
//! A sent entry is kept in the spool before it is handed to the dispatch, and kept until its mailbox
//! window closes. The dispatch's lanes send it to each mailbox that lacks it; the driver never waits
//! for a send. Once a round, one lease's copies are checked with its mailboxes, so a mailbox that
//! lost copies is sent them again.

use crate::dispatch::{Checked, Dispatch, Done, Job, Stored};
use crate::order_loop::{
    pass_may_continue, HeadTracker, LoopSettings, OrderIntervals, SettingsError, StopSignal,
    TenantQueue,
};
use crate::return_record::{self, Identity, Storage};
use agent_core::composite::{self, CompositeKeyPair};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Keeps sent return entries until their mailbox window closes. The entry carries the signed record
/// and the sealed manifest, never the DEK, so it may be kept on disk. A copy is stored before it is
/// sent, so a restart sends it again instead of losing it.
pub trait ReturnSpool: Sync {
    /// The sent entries kept, as (lease, sequence, the finalized head they were sent at), ascending.
    fn sent(&self) -> Result<Vec<(u64, u64, u64)>, String>;
    fn load_sent(&self, lease_id: u64, sequence: u64) -> Result<Option<Vec<u8>>, String>;
    fn store_sent(
        &self,
        lease_id: u64,
        sequence: u64,
        sent_at: u64,
        entry: &[u8],
    ) -> Result<(), String>;
    fn forget_sent(&self, lease_id: u64, sequence: u64) -> Result<(), String>;
}

/// One pass's output before the summary is sealed. The DEK is the snapshot's own key.
/// `summary` is the encoded pass summary (ADR-057 Amendment 9); the tenant's client builds and signs the manifest.
pub struct ReturnedPass {
    pub identity: Identity,
    pub dek: [u8; 32],
    pub summary: Vec<u8>,
}

/// Runs one pass for a lease's order. An error means the pass discarded what it sealed.
pub trait PassRunner: Sync {
    /// Whether a pass for this lease can return its manifest inline. Asked before a pass runs, so a
    /// volume that cannot fit spends no sequence and no order interval.
    fn fits_inline(&self, lease_id: u64) -> bool;
    fn run(&self, lease_id: u64) -> Result<ReturnedPass, String>;
}

/// The mailbox keeps a return record this many blocks past its lease's end (ADR-057 Amendment 8).
pub const MAILBOX_RETENTION_BLOCKS: u64 = 201_600;

/// Sent copies kept per lease: the mailbox keeps no more than this many per lease, so an older copy
/// could not be given back to it anyway.
pub const SENT_PER_LEASE: usize = 3;

/// A lease's sent copies are checked with its mailboxes at most this often.
const SENT_CHECK_INTERVAL: Duration = Duration::from_secs(600);

/// The chain's longest lease, in blocks (`MaxLeaseDuration` in the runtime).
pub const MAX_LEASE_BLOCKS: u64 = 1_000_000;

/// With a lease's end unreadable, a sent copy is forgotten this many finalized blocks after it was
/// sent. A copy is sent while its lease runs, so the lease ends within [`MAX_LEASE_BLOCKS`] of the
/// send, and its window closes within this bound whatever the end is.
pub const UNREADABLE_END_BLOCKS: u64 = MAX_LEASE_BLOCKS + MAILBOX_RETENTION_BLOCKS;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    #[error(
        "the snapshot loop is off; it starts only when OPENINFRA_AGENT_SNAPSHOTS_ENABLED is set"
    )]
    Disabled,
    #[error("the snapshot loop has no mailbox dispatch, so it does not start")]
    NoDispatch,
    #[error(transparent)]
    Settings(#[from] SettingsError),
}

/// The loop's state between rounds.
pub struct Driver<'a> {
    spool: &'a dyn ReturnSpool,
    runner: &'a dyn PassRunner,
    key: &'a CompositeKeyPair,
    settings: LoopSettings,
    max_inline: usize,
    heads: HeadTracker,
    queue: TenantQueue,
    intervals: OrderIntervals,
    stop: StopSignal,
    dispatch: Box<dyn Dispatch + 'a>,
    /// When each lease's sent copies were last submitted for a check.
    checked: BTreeMap<u64, Instant>,
    /// Sent copies whose lease end was logged as unreadable, so the log says so once.
    unreadable_logged: BTreeSet<(u64, u64)>,
}

impl<'a> Driver<'a> {
    /// Builds the driver. Refused when the loop is disabled, when there is no dispatch, or when the
    /// settings are not valid. `max_inline` is the largest sealed manifest the entry carries inline;
    /// a larger one is not sent.
    pub fn start(
        enabled: bool,
        dispatch: Option<Box<dyn Dispatch + 'a>>,
        spool: &'a dyn ReturnSpool,
        runner: &'a dyn PassRunner,
        key: &'a CompositeKeyPair,
        settings: LoopSettings,
        max_inline: usize,
    ) -> Result<Self, StartError> {
        if !enabled {
            return Err(StartError::Disabled);
        }
        let dispatch = dispatch.ok_or(StartError::NoDispatch)?;
        let settings = settings.checked()?;
        Ok(Self {
            spool,
            runner,
            key,
            settings,
            max_inline,
            heads: HeadTracker::default(),
            queue: TenantQueue::default(),
            intervals: OrderIntervals::default(),
            stop: StopSignal::default(),
            dispatch,
            checked: BTreeMap::new(),
            unreadable_logged: BTreeSet::new(),
        })
    }

    /// Records a finalized head read. See [`HeadTracker::observe`].
    pub fn observe_head(&mut self, number: u64, now: Instant) {
        self.heads.observe(number, now);
    }

    /// Asks the loop to stop. A pass that is running checks the same signal at its checkpoints.
    pub fn stop(&self) -> StopSignal {
        self.stop.clone()
    }

    /// One round. Applies the outcomes the mailboxes have reached, forgets the copies whose windows
    /// have closed, checks one lease's copies with its mailboxes, and then runs one new pass for the
    /// lease the tenant queue picks among `ready` (tenant account, lease id). A pass runs only when the
    /// head is fresh, the loop is not stopped, the lease has not ended at the tracked finalized head,
    /// its order interval has passed, and its volume fits inline. Returns the lease served, or `None`.
    pub fn round(
        &mut self,
        ready: &[([u8; 32], u64)],
        lease_end: &dyn Fn(u64) -> Option<u64>,
        now: Instant,
    ) -> Result<Option<u64>, String> {
        let fresh = self.heads.is_fresh(now, self.settings.round_period);
        let Some(finalized) = self.heads.number() else {
            self.settle(now);
            return Ok(None);
        };
        self.settle(now);
        if self.stop.stopped() || !fresh {
            return Ok(None);
        }
        self.prune_sent(finalized, lease_end, now);
        self.check_one_lease(finalized, lease_end, now);
        let eligible: Vec<([u8; 32], u64)> = ready
            .iter()
            .copied()
            .filter(|&(_, lease)| {
                self.intervals
                    .may_order(lease, now, self.settings.min_order_interval)
                    && lease_end(lease)
                        .is_some_and(|end| pass_may_continue(&self.stop, fresh, finalized, end))
                    && self.runner.fits_inline(lease)
            })
            .collect();
        let Some(lease) = self.queue.next(&eligible) else {
            return Ok(None);
        };
        // Recorded before the pass, so a failed pass waits its interval too.
        self.intervals.record(lease, now);
        let mut pass = self.runner.run(lease)?;
        let sequence = pass.identity.order_sequence;
        let entry = self.seal(lease, &pass);
        pass.dek.zeroize();
        pass.summary.zeroize();
        let entry = entry?;
        // Kept before it is handed on, so a copy that is not sent is still there to be sent again.
        self.spool
            .store_sent(lease, sequence, finalized, &entry)
            .map_err(|e| format!("the entry was not kept, so this pass's output is lost: {e}"))?;
        let older = self.copies_of(lease, Some(sequence));
        self.dispatch.submit(
            Job::Store {
                lease,
                sequence,
                entry,
                older,
            },
            now,
        );
        // Trimmed after the store is handed over: the lanes hold the older copies they may still
        // need, and the spool keeps only what the mailbox could be given back.
        self.keep_per_lease(lease, now);
        Ok(Some(lease))
    }

    /// Applies what the dispatch has finished since the last round. A store refused by every mailbox
    /// is forgotten: no mailbox takes it.
    fn settle(&mut self, now: Instant) {
        for done in self.dispatch.drain(now) {
            match done {
                Done::Stored {
                    outcome: Stored::Complete,
                    ..
                } => {}
                Done::Stored {
                    lease,
                    sequence,
                    outcome: Stored::Partial,
                } => {
                    tracing::warn!(
                        lease,
                        sequence,
                        "some mailboxes did not take the entry; the others took it"
                    );
                }
                Done::Stored {
                    lease,
                    sequence,
                    outcome: Stored::Held,
                } => {
                    tracing::warn!(
                        lease,
                        sequence,
                        "a mailbox holds a different entry at this sequence; the sent copy is kept"
                    );
                }
                Done::Stored {
                    lease,
                    sequence,
                    outcome: Stored::Refused,
                } => {
                    tracing::warn!(
                        lease,
                        sequence,
                        "every mailbox refused the entry for good; the sent copy is forgotten"
                    );
                    self.forget(lease, sequence, now);
                }
                Done::Checked {
                    outcome: Checked::Held,
                    ..
                } => {}
                Done::Checked {
                    lease,
                    outcome: Checked::Missing,
                } => {
                    tracing::warn!(
                        lease,
                        "a mailbox lacked sent copies; its lane sends them again"
                    );
                }
                Done::Checked {
                    lease,
                    outcome: Checked::Unknown,
                } => {
                    tracing::warn!(
                        lease,
                        "a mailbox did not answer the check; it is checked again later"
                    );
                }
            }
        }
    }

    /// Forgets one sent copy. When the lease has none left, the dispatch drops what its lanes hold for it.
    fn forget(&mut self, lease: u64, sequence: u64, now: Instant) {
        if let Err(e) = self.spool.forget_sent(lease, sequence) {
            tracing::warn!(lease, sequence, error = %e, "a sent return entry could not be removed");
        }
        self.unreadable_logged.remove(&(lease, sequence));
        let lease_has_copies = self
            .spool
            .sent()
            .map_or(true, |sent| sent.iter().any(|(l, _, _)| *l == lease));
        if !lease_has_copies {
            self.dispatch.forget(lease, now);
        }
    }

    /// Forgets the sent copies whose mailbox window has closed. The window closes a retention after the
    /// lease ends. With the lease end unreadable, a copy is kept, logged once, and forgotten once
    /// [`UNREADABLE_END_BLOCKS`] have passed since it was sent: by then its window has closed.
    fn prune_sent(&mut self, finalized: u64, lease_end: &dyn Fn(u64) -> Option<u64>, now: Instant) {
        let sent = match self.spool.sent() {
            Ok(sent) => sent,
            Err(e) => {
                tracing::warn!(error = %e, "sent return entries could not be listed; none pruned this round");
                return;
            }
        };
        let mut kept = BTreeSet::new();
        for (lease, sequence, sent_at) in sent {
            let expired = match lease_end(lease) {
                Some(end) => finalized >= end.saturating_add(MAILBOX_RETENTION_BLOCKS),
                None => {
                    let bound = sent_at.saturating_add(UNREADABLE_END_BLOCKS);
                    if finalized >= bound {
                        tracing::warn!(
                            lease,
                            sequence,
                            "the lease end cannot be read and the bound has passed; the sent copy is forgotten"
                        );
                        true
                    } else {
                        if self.unreadable_logged.insert((lease, sequence)) {
                            tracing::warn!(
                                lease,
                                sequence,
                                "the lease end cannot be read; the sent copy is kept until {bound} finalized blocks"
                            );
                        }
                        false
                    }
                }
            };
            if expired {
                self.forget(lease, sequence, now);
            } else {
                kept.insert(lease);
            }
        }
        self.checked.retain(|lease, _| kept.contains(lease));
    }

    /// Keeps at most [`SENT_PER_LEASE`] sent copies of the lease: the oldest go first. The mailbox keeps
    /// no more than that per lease either. Called after a store is handed over, so the copies before
    /// the new one are still sent with it.
    fn keep_per_lease(&mut self, lease: u64, now: Instant) {
        let sent = match self.spool.sent() {
            Ok(sent) => sent,
            Err(e) => {
                tracing::warn!(lease, error = %e, "sent return entries could not be listed; none trimmed");
                return;
            }
        };
        let sequences: Vec<u64> = sent
            .into_iter()
            .filter(|(l, _, _)| *l == lease)
            .map(|(_, s, _)| s)
            .collect();
        let excess = sequences.len().saturating_sub(SENT_PER_LEASE);
        for sequence in sequences.into_iter().take(excess) {
            self.forget(lease, sequence, now);
        }
    }

    /// Submits one lease's sent copies for a check with its mailboxes: the lease checked longest ago,
    /// or one never checked. A lease whose end is unknown is not checked.
    fn check_one_lease(
        &mut self,
        finalized: u64,
        lease_end: &dyn Fn(u64) -> Option<u64>,
        now: Instant,
    ) {
        let sent = match self.spool.sent() {
            Ok(sent) => sent,
            Err(e) => {
                tracing::warn!(error = %e, "sent return entries could not be listed; none checked this round");
                return;
            }
        };
        let leases: BTreeSet<u64> = sent.into_iter().map(|(lease, _, _)| lease).collect();
        let candidate = leases
            .into_iter()
            .filter(|&lease| {
                lease_end(lease)
                    .is_some_and(|end| finalized < end.saturating_add(MAILBOX_RETENTION_BLOCKS))
            })
            .filter(|lease| {
                self.checked
                    .get(lease)
                    .is_none_or(|at| now >= *at + SENT_CHECK_INTERVAL)
            })
            .min_by_key(|lease| self.checked.get(lease).copied());
        let Some(lease) = candidate else {
            return;
        };
        let copies = self.copies_of(lease, None);
        if copies.is_empty() {
            return;
        }
        self.checked.insert(lease, now);
        self.dispatch.submit(Job::Check { lease, copies }, now);
    }

    /// The lease's sent copies, ascending, as they are sent now. `exclude` leaves one out.
    fn copies_of(&self, lease: u64, exclude: Option<u64>) -> Vec<(u64, Vec<u8>)> {
        let sent = match self.spool.sent() {
            Ok(sent) => sent,
            Err(e) => {
                tracing::warn!(lease, error = %e, "sent return entries could not be listed; none sent");
                return Vec::new();
            }
        };
        let mut copies = Vec::new();
        for (l, sequence, sent_at) in sent {
            if l != lease || Some(sequence) == exclude {
                continue;
            }
            match self.spool.load_sent(l, sequence) {
                Ok(Some(entry)) => match self.fresh_copy(lease, sequence, sent_at, &entry) {
                    Ok(entry) => copies.push((sequence, entry)),
                    Err(e) => {
                        tracing::warn!(lease, sequence, error = %e, "a sent copy could not be signed under the present key; it is not sent")
                    }
                },
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(lease, sequence, error = %e, "a sent return entry is unreadable; not sent")
                }
            }
        }
        copies
    }

    /// A sent copy as it is sent now. A copy signed under a key the Agent no longer uses is signed again
    /// under the present key, and the new bytes are kept before they are sent. The fields and the sealed
    /// manifest stay the same, so the tenant opens the same snapshot.
    fn fresh_copy(
        &self,
        lease: u64,
        sequence: u64,
        sent_at: u64,
        entry: &[u8],
    ) -> Result<Vec<u8>, String> {
        let (record, sealed) = return_record::decode_entry(entry).map_err(|e| e.to_string())?;
        let present = composite::short_id(&self.key.public_key());
        if record.fields.provider_key_id == present {
            return Ok(entry.to_vec());
        }
        let signed = return_record::sign(
            record.fields.identity,
            record.fields.sealed_manifest_hash,
            record.fields.bucket,
            record.fields.storage,
            self.key,
        )
        .map_err(|e| e.to_string())?;
        let fresh =
            return_record::encode_entry(&signed, sealed.as_deref()).map_err(|e| e.to_string())?;
        if let Err(e) = self.spool.store_sent(lease, sequence, sent_at, &fresh) {
            tracing::warn!(lease, sequence, error = %e, "the re-signed copy could not be kept; it is signed again next time");
        }
        Ok(fresh)
    }

    /// Seals the manifest, signs the record that names it, and encodes the entry.
    fn seal(&self, lease: u64, pass: &ReturnedPass) -> Result<Vec<u8>, String> {
        if pass.identity.lease_id != lease {
            return Err(format!(
                "the pass returned lease {} for lease {lease}; nothing is sent",
                pass.identity.lease_id
            ));
        }
        let (sealed, bucket) =
            return_record::seal_manifest(&pass.dek, &pass.identity, &pass.summary)
                .map_err(|e| e.to_string())?;
        if sealed.len() > self.max_inline {
            return Err(format!(
                "the sealed manifest is {} bytes, above the {} byte inline limit; the blob path is not wired, so the snapshot has no manifest",
                sealed.len(),
                self.max_inline
            ));
        }
        let hash: [u8; 32] = Sha256::digest(&sealed).into();
        let record = return_record::sign(pass.identity, hash, bucket, Storage::Inline, self.key)
            .map_err(|e| e.to_string())?;
        return_record::encode_entry(&record, Some(&sealed)).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::{LeaseMailboxes, LocalDispatch, MailboxPort};
    use agent_chain::return_channel::PutAnswer;
    use agent_core::composite::ParamSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const GENESIS: [u8; 32] = [0x41; 32];
    const SNAP: [u8; 32] = [0x51; 32];
    const DEK: [u8; 32] = [0x11; 32];
    const TENANT_A: [u8; 32] = [0xa0; 32];
    const TENANT_B: [u8; 32] = [0xb0; 32];

    fn key() -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x44; 64]).unwrap()
    }

    fn sequence_of(entry: &[u8]) -> u64 {
        return_record::decode_entry(entry)
            .unwrap()
            .0
            .fields
            .identity
            .order_sequence
    }

    /// A pass whose sequence is the number of passes run so far, and which can be made to fail, to
    /// return a manifest too big to fit inline, to report a volume that does not fit, or to return
    /// another lease's output.
    struct Fake {
        runs: AtomicUsize,
        fail: AtomicBool,
        manifest_len: AtomicUsize,
        fits: AtomicBool,
        wrong_lease: AtomicBool,
    }

    impl Fake {
        fn ok() -> Self {
            Self {
                runs: AtomicUsize::new(0),
                fail: AtomicBool::new(false),
                manifest_len: AtomicUsize::new(40),
                fits: AtomicBool::new(true),
                wrong_lease: AtomicBool::new(false),
            }
        }
    }

    impl PassRunner for Fake {
        fn fits_inline(&self, _lease_id: u64) -> bool {
            self.fits.load(Ordering::SeqCst)
        }

        fn run(&self, lease_id: u64) -> Result<ReturnedPass, String> {
            let run = self.runs.fetch_add(1, Ordering::SeqCst) as u64 + 1;
            if self.fail.load(Ordering::SeqCst) {
                return Err("the pass failed".into());
            }
            let returned = if self.wrong_lease.load(Ordering::SeqCst) {
                lease_id + 99
            } else {
                lease_id
            };
            Ok(ReturnedPass {
                identity: Identity {
                    chain_genesis: GENESIS,
                    lease_id: returned,
                    snapshot_id: SNAP,
                    order_sequence: run,
                },
                dek: DEK,
                summary: vec![7u8; self.manifest_len.load(Ordering::SeqCst)],
            })
        }
    }

    /// Each sent copy by (lease, sequence): the head it was sent at, and its bytes.
    type SentCopies = BTreeMap<(u64, u64), (u64, Vec<u8>)>;

    /// The spool of sent copies, in memory. A copy listed in `broken` is listed but cannot be read.
    #[derive(Default)]
    struct MemSpool {
        sent: Mutex<SentCopies>,
        broken: Mutex<Vec<(u64, u64)>>,
    }

    impl ReturnSpool for MemSpool {
        fn sent(&self) -> Result<Vec<(u64, u64, u64)>, String> {
            Ok(self
                .sent
                .lock()
                .unwrap()
                .iter()
                .map(|(&(lease, sequence), &(sent_at, _))| (lease, sequence, sent_at))
                .collect())
        }

        fn load_sent(&self, lease_id: u64, sequence: u64) -> Result<Option<Vec<u8>>, String> {
            if self.broken.lock().unwrap().contains(&(lease_id, sequence)) {
                return Err("the sent copy cannot be read".into());
            }
            Ok(self
                .sent
                .lock()
                .unwrap()
                .get(&(lease_id, sequence))
                .map(|(_, e)| e.clone()))
        }

        fn store_sent(
            &self,
            lease_id: u64,
            sequence: u64,
            sent_at: u64,
            entry: &[u8],
        ) -> Result<(), String> {
            self.sent
                .lock()
                .unwrap()
                .insert((lease_id, sequence), (sent_at, entry.to_vec()));
            Ok(())
        }

        fn forget_sent(&self, lease_id: u64, sequence: u64) -> Result<(), String> {
            self.sent.lock().unwrap().remove(&(lease_id, sequence));
            Ok(())
        }
    }

    /// A mailbox as the protocol describes it: it keeps the highest sequence per lease and refuses a
    /// sequence at or below it that it does not hold; it answers identical bytes as taken. `attempts`
    /// is every PUT it received, in order, so the tests count the sends.
    #[derive(Default)]
    struct Mailbox {
        held: Mutex<BTreeMap<(u64, u64), Vec<u8>>>,
        highest: Mutex<BTreeMap<u64, u64>>,
        attempts: Mutex<Vec<u64>>,
        taken: Mutex<Vec<u64>>,
        off: AtomicBool,
        refuse_all: AtomicBool,
    }

    impl Mailbox {
        /// The mailbox restarts: it loses what it held, and its logs start again.
        fn restart(&self) {
            self.held.lock().unwrap().clear();
            self.highest.lock().unwrap().clear();
            self.attempts.lock().unwrap().clear();
            self.taken.lock().unwrap().clear();
        }

        fn set_off(&self, off: bool) {
            self.off.store(off, Ordering::SeqCst);
        }

        fn attempts(&self) -> Vec<u64> {
            self.attempts.lock().unwrap().clone()
        }

        fn taken(&self) -> Vec<u64> {
            self.taken.lock().unwrap().clone()
        }

        fn held_entry(&self, lease: u64, sequence: u64) -> Option<Vec<u8>> {
            self.held.lock().unwrap().get(&(lease, sequence)).cloned()
        }
    }

    impl MailboxPort for Mailbox {
        fn put(&self, lease: u64, entry: &[u8]) -> PutAnswer {
            let sequence = sequence_of(entry);
            self.attempts.lock().unwrap().push(sequence);
            if self.off.load(Ordering::SeqCst) {
                return PutAnswer::Later("silent".into());
            }
            if self.refuse_all.load(Ordering::SeqCst) {
                return PutAnswer::Refused(410);
            }
            let mut held = self.held.lock().unwrap();
            if held.get(&(lease, sequence)).is_some_and(|h| h == entry) {
                return PutAnswer::Taken;
            }
            let mut highest = self.highest.lock().unwrap();
            if highest.get(&lease).is_some_and(|h| sequence <= *h) {
                return PutAnswer::Held;
            }
            held.insert((lease, sequence), entry.to_vec());
            highest.insert(lease, sequence);
            self.taken.lock().unwrap().push(sequence);
            PutAnswer::Taken
        }

        fn held(&self, lease: u64, sequence: u64) -> Result<Option<Vec<u8>>, String> {
            if self.off.load(Ordering::SeqCst) {
                return Err("silent".into());
            }
            Ok(self.held_entry(lease, sequence))
        }
    }

    /// The same mailboxes for every lease, each under its base name.
    struct Set(Vec<(String, Arc<Mailbox>)>);

    impl LeaseMailboxes for Set {
        fn for_lease(
            &mut self,
            _lease: u64,
        ) -> Result<Vec<(String, Arc<dyn MailboxPort>)>, String> {
            Ok(self
                .0
                .iter()
                .map(|(base, mailbox)| (base.clone(), Arc::clone(mailbox) as Arc<dyn MailboxPort>))
                .collect())
        }
    }

    fn named(list: &[(&str, &Arc<Mailbox>)]) -> Set {
        Set(list
            .iter()
            .map(|(base, mailbox)| ((*base).to_owned(), Arc::clone(mailbox)))
            .collect())
    }

    fn dispatch_for<'a>(set: Set) -> Option<Box<dyn Dispatch + 'a>> {
        Some(Box::new(LocalDispatch::new(Box::new(set))))
    }

    fn settings(min_interval: Duration) -> LoopSettings {
        LoopSettings {
            round_period: Duration::from_secs(60),
            min_order_interval: min_interval,
            size_limit: 1 << 30,
        }
    }

    /// A driver whose head advanced at `t0`, so it is fresh for a round period after it.
    fn driver<'a>(
        spool: &'a MemSpool,
        runner: &'a Fake,
        key: &'a CompositeKeyPair,
        dispatch: Option<Box<dyn Dispatch + 'a>>,
        min_interval: Duration,
        t0: Instant,
    ) -> Driver<'a> {
        let mut d = Driver::start(
            true,
            dispatch,
            spool,
            runner,
            key,
            settings(min_interval),
            64 * 1024,
        )
        .unwrap();
        d.observe_head(9, t0);
        d.observe_head(10, t0);
        d
    }

    fn end_far(_: u64) -> Option<u64> {
        Some(1_000_000)
    }

    /// One round at `now`, with the head advanced to `head` so the loop is fresh.
    fn tick(d: &mut Driver, head: u64, now: Instant, ready: &[([u8; 32], u64)]) -> Option<u64> {
        d.observe_head(head, now);
        d.round(ready, &end_far, now).unwrap()
    }

    const LEASE: u64 = 4;

    #[test]
    fn a_refused_start_runs_no_pass_and_sends_nothing() {
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let m = Arc::new(Mailbox::default());
        let off = Driver::start(
            false,
            dispatch_for(named(&[("m", &m)])),
            &spool,
            &runner,
            &key,
            settings(Duration::ZERO),
            1024,
        );
        assert!(matches!(off, Err(StartError::Disabled)));
        let none = Driver::start(
            true,
            None,
            &spool,
            &runner,
            &key,
            settings(Duration::ZERO),
            1024,
        );
        assert!(matches!(none, Err(StartError::NoDispatch)));
        assert_eq!(runner.runs.load(Ordering::SeqCst), 0, "no pass ran");
        assert!(m.attempts().is_empty(), "nothing was sent");
        assert!(spool.sent().unwrap().is_empty());
    }

    #[test]
    fn the_loop_refuses_to_start_when_it_is_off_or_has_no_dispatch() {
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let m = Arc::new(Mailbox::default());
        let off = Driver::start(
            false,
            dispatch_for(named(&[("m", &m)])),
            &spool,
            &runner,
            &key,
            settings(Duration::ZERO),
            1024,
        );
        assert!(matches!(off, Err(StartError::Disabled)));
        let none = Driver::start(
            true,
            None,
            &spool,
            &runner,
            &key,
            settings(Duration::ZERO),
            1024,
        );
        assert!(matches!(none, Err(StartError::NoDispatch)));
    }

    #[test]
    fn a_round_serves_one_lease_and_its_copy_is_kept_and_taken() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        assert_eq!(tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]), Some(LEASE));
        assert_eq!(m.taken(), vec![1]);
        assert_eq!(spool.sent().unwrap(), vec![(LEASE, 1, 10)]);
    }

    #[test]
    fn a_lease_at_or_after_its_end_is_not_served() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        d.observe_head(10, t0);
        let ended = |_: u64| Some(10u64);
        assert_eq!(d.round(&[(TENANT_A, LEASE)], &ended, t0).unwrap(), None);
        assert!(m.attempts().is_empty());
    }

    #[test]
    fn a_failed_pass_sends_nothing_and_still_waits_its_interval() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        runner.fail.store(true, Ordering::SeqCst);
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::from_secs(60),
            t0,
        );
        d.observe_head(10, t0);
        assert!(d.round(&[(TENANT_A, LEASE)], &end_far, t0).is_err());
        assert_eq!(
            tick(
                &mut d,
                11,
                t0 + Duration::from_secs(10),
                &[(TENANT_A, LEASE)]
            ),
            None
        );
        assert_eq!(runner.runs.load(Ordering::SeqCst), 1);
        assert!(m.attempts().is_empty());
        assert!(spool.sent().unwrap().is_empty());
    }

    #[test]
    fn a_manifest_above_the_inline_limit_is_not_sent() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        runner.manifest_len.store(70_000, Ordering::SeqCst);
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        d.observe_head(10, t0);
        assert!(d.round(&[(TENANT_A, LEASE)], &end_far, t0).is_err());
        assert!(m.attempts().is_empty());
        assert!(spool.sent().unwrap().is_empty());
    }

    #[test]
    fn a_copy_every_mailbox_refuses_for_good_is_forgotten() {
        let m = Arc::new(Mailbox::default());
        m.refuse_all.store(true, Ordering::SeqCst);
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]);
        assert_eq!(spool.sent().unwrap().len(), 1);
        tick(&mut d, 11, t0 + Duration::from_secs(60), &[]);
        assert!(spool.sent().unwrap().is_empty());
    }

    /// Scenario: a mailbox that restarts loses its copies, and the next entry must
    /// not overtake them. The mailbox receives the three newest copies, 2, 3, 4, in that order,
    /// and nothing is refused. Copy 1 has left the driver's window of three, so the lane drops it too.
    #[test]
    fn a_restarted_mailbox_gets_its_copies_lowest_first_before_a_new_entry() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        for k in 0..3u64 {
            tick(
                &mut d,
                10 + k,
                t0 + Duration::from_secs(60 * k),
                &[(TENANT_A, LEASE)],
            );
        }
        assert_eq!(m.taken(), vec![1, 2, 3]);
        m.restart();
        let now = t0 + Duration::from_secs(240);
        assert_eq!(tick(&mut d, 13, now, &[(TENANT_A, LEASE)]), Some(LEASE));
        assert_eq!(
            m.attempts(),
            vec![2, 3, 4],
            "copies in order, no refusal, no overtaking"
        );
        assert_eq!(m.taken(), vec![2, 3, 4]);
    }

    /// Scenario: a healthy mailbox takes each entry once; a mailbox that never answers
    /// gets sends only on growing waits, and nothing is sent to the healthy one again. When the silent
    /// mailbox comes back, it gets its copy, and the healthy one still gets nothing more.
    #[test]
    fn a_silent_mailbox_gets_growing_waits_and_the_healthy_one_is_sent_each_entry_once() {
        let a = Arc::new(Mailbox::default());
        let b = Arc::new(Mailbox::default());
        b.set_off(true);
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("a", &a), ("b", &b)])),
            Duration::ZERO,
            t0,
        );
        assert_eq!(tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]), Some(LEASE));
        // Many rounds with nothing new to order: only the lane and the checks run.
        for k in 1..=360u64 {
            tick(&mut d, 10 + k, t0 + Duration::from_secs(5 * k), &[]);
        }
        assert_eq!(
            a.attempts(),
            vec![1],
            "the healthy mailbox is sent the entry once"
        );
        let silent_sends = b.attempts().len();
        assert!(
            (2..=8).contains(&silent_sends),
            "the silent mailbox got {silent_sends} sends in 30 minutes"
        );
        b.set_off(false);
        for k in 361..=600u64 {
            tick(&mut d, 10 + k, t0 + Duration::from_secs(5 * k), &[]);
        }
        assert_eq!(
            b.taken(),
            vec![1],
            "the mailbox that came back gets its copy"
        );
        assert_eq!(
            a.attempts(),
            vec![1],
            "the healthy mailbox still gets nothing more"
        );
    }

    /// A mailbox that loses one copy gets it again on the lease's check; the healthy one gets nothing.
    #[test]
    fn a_mailbox_that_lost_a_copy_gets_it_again_and_the_healthy_one_gets_nothing() {
        let a = Arc::new(Mailbox::default());
        let b = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("a", &a), ("b", &b)])),
            Duration::ZERO,
            t0,
        );
        tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]);
        tick(&mut d, 11, t0 + Duration::from_secs(60), &[]);
        b.restart();
        for k in 2..=12u64 {
            tick(&mut d, 10 + k, t0 + Duration::from_secs(60 * k), &[]);
        }
        assert_eq!(b.taken(), vec![1]);
        assert_eq!(a.attempts(), vec![1]);
    }

    /// A copy signed under a key the Agent no longer uses is signed again, kept, and sent under the
    /// present key; the mailbox then holds the new bytes.
    #[test]
    fn a_copy_signed_under_a_rotated_key_is_signed_again_and_kept_before_it_is_sent() {
        let old = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x55; 64]).unwrap();
        let identity = Identity {
            chain_genesis: GENESIS,
            lease_id: LEASE,
            snapshot_id: SNAP,
            order_sequence: 1,
        };
        let (sealed, bucket) = return_record::seal_manifest(&DEK, &identity, &[7u8; 40]).unwrap();
        let hash: [u8; 32] = Sha256::digest(&sealed).into();
        let record = return_record::sign(identity, hash, bucket, Storage::Inline, &old).unwrap();
        let entry = return_record::encode_entry(&record, Some(&sealed)).unwrap();
        let spool = MemSpool::default();
        spool.store_sent(LEASE, 1, 10, &entry).unwrap();

        let m = Arc::new(Mailbox::default());
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        tick(&mut d, 10, t0, &[]);
        let present = composite::short_id(&key.public_key());
        let sent = m.held_entry(LEASE, 1).expect("the mailbox holds the copy");
        assert_eq!(
            return_record::decode_entry(&sent)
                .unwrap()
                .0
                .fields
                .provider_key_id,
            present
        );
        let kept = spool.load_sent(LEASE, 1).unwrap().unwrap();
        assert_eq!(kept, sent, "the spool keeps the bytes that were sent");
    }

    #[test]
    fn at_most_three_sent_copies_are_kept_per_lease_and_the_oldest_go_first() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        for k in 0..4u64 {
            tick(
                &mut d,
                10 + k,
                t0 + Duration::from_secs(60 * k),
                &[(TENANT_A, LEASE)],
            );
        }
        let kept: Vec<u64> = spool
            .sent()
            .unwrap()
            .into_iter()
            .map(|(_, s, _)| s)
            .collect();
        assert_eq!(kept, vec![2, 3, 4]);
    }

    #[test]
    fn a_copy_is_forgotten_once_its_window_closes() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]);
        assert_eq!(spool.sent().unwrap().len(), 1);
        d.observe_head(
            10 + 100 + MAILBOX_RETENTION_BLOCKS + 1,
            t0 + Duration::from_secs(60),
        );
        let ended = |_: u64| Some(100u64);
        d.round(&[], &ended, t0 + Duration::from_secs(60)).unwrap();
        assert!(spool.sent().unwrap().is_empty());
    }

    /// The same mailboxes, until `readable` is cleared: then the list cannot be read.
    struct Unreadable {
        readable: Arc<AtomicBool>,
        set: Set,
    }

    impl LeaseMailboxes for Unreadable {
        fn for_lease(&mut self, lease: u64) -> Result<Vec<(String, Arc<dyn MailboxPort>)>, String> {
            if !self.readable.load(Ordering::SeqCst) {
                return Err("the mailbox list cannot be read".to_owned());
            }
            self.set.for_lease(lease)
        }
    }

    #[test]
    fn an_unreadable_mailbox_list_leaves_the_sent_copies_on_disk() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let readable = Arc::new(AtomicBool::new(true));
        let dispatch: Option<Box<dyn Dispatch + '_>> =
            Some(Box::new(LocalDispatch::new(Box::new(Unreadable {
                readable: Arc::clone(&readable),
                set: named(&[("m", &m)]),
            }))));
        let mut d = driver(&spool, &runner, &key, dispatch, Duration::ZERO, t0);
        tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]);
        let sent = spool.sent().unwrap();
        assert_eq!(sent.len(), 1, "the first copy is sent and kept");
        let bytes = spool.load_sent(LEASE, sent[0].1).unwrap();
        let attempts = m.attempts();

        readable.store(false, Ordering::SeqCst);
        for k in 1..=5u64 {
            let now = t0 + Duration::from_secs(60 * k);
            tick(&mut d, 10 + k, now, &[]);
        }
        assert_eq!(
            spool.sent().unwrap(),
            sent,
            "an unreadable list must not change the sent entries"
        );
        assert_eq!(spool.load_sent(LEASE, sent[0].1).unwrap(), bytes);
        assert_eq!(
            m.attempts(),
            attempts,
            "nothing is sent while the list is unreadable"
        );

        readable.store(true, Ordering::SeqCst);
        let now = t0 + Duration::from_secs(60 * 6);
        tick(&mut d, 16, now, &[(TENANT_A, LEASE)]);
        assert_eq!(
            spool.load_sent(LEASE, sent[0].1).unwrap(),
            bytes,
            "the copy is still on disk once the list is readable again"
        );
    }

    /// The mailboxes named for a lease, which a test can change between rounds.
    struct Changing(Arc<Mutex<Set>>);

    impl LeaseMailboxes for Changing {
        fn for_lease(&mut self, lease: u64) -> Result<Vec<(String, Arc<dyn MailboxPort>)>, String> {
            self.0.lock().unwrap().for_lease(lease)
        }
    }

    /// One mailbox refuses the copy and another does not answer it. The second then leaves the list.
    /// The refusal alone must not make the copy refused for good: the copy stays on disk.
    fn a_refusal_beside_a_silent_mailbox_that_leaves_keeps_the_copy(refuser_first: bool) {
        let refuses = Arc::new(Mailbox::default());
        refuses.refuse_all.store(true, Ordering::SeqCst);
        let silent = Arc::new(Mailbox::default());
        silent.set_off(true);
        let both = if refuser_first {
            named(&[("r", &refuses), ("s", &silent)])
        } else {
            named(&[("s", &silent), ("r", &refuses)])
        };
        let names = Arc::new(Mutex::new(both));
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let dispatch: Option<Box<dyn Dispatch + '_>> = Some(Box::new(LocalDispatch::new(
            Box::new(Changing(Arc::clone(&names))),
        )));
        let mut d = driver(&spool, &runner, &key, dispatch, Duration::ZERO, t0);
        tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]);
        let sent = spool.sent().unwrap();
        assert_eq!(sent.len(), 1, "the copy is sent and kept");
        let bytes = spool.load_sent(LEASE, sent[0].1).unwrap();

        // The next pass is submitted, so the lease's list is read again and the silent mailbox is dropped.
        *names.lock().unwrap() = named(&[("r", &refuses)]);
        tick(
            &mut d,
            11,
            t0 + Duration::from_secs(60),
            &[(TENANT_A, LEASE)],
        );
        // The outcomes of that submit are read at the next round.
        tick(&mut d, 12, t0 + Duration::from_secs(120), &[]);
        assert_eq!(
            spool.load_sent(LEASE, sent[0].1).unwrap(),
            bytes,
            "a refusal alone does not forget the copy"
        );
    }

    #[test]
    fn a_refusal_beside_a_silent_mailbox_keeps_the_copy_refuser_named_first() {
        a_refusal_beside_a_silent_mailbox_that_leaves_keeps_the_copy(true);
    }

    #[test]
    fn a_refusal_beside_a_silent_mailbox_keeps_the_copy_silent_named_first() {
        a_refusal_beside_a_silent_mailbox_that_leaves_keeps_the_copy(false);
    }

    #[test]
    fn tenants_take_turns_and_each_lease_is_served_in_its_turn() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        let ready = [(TENANT_A, 4u64), (TENANT_B, 5u64)];
        let first = tick(&mut d, 10, t0, &ready).unwrap();
        let second = tick(&mut d, 11, t0 + Duration::from_secs(60), &ready).unwrap();
        let mut served = vec![first, second];
        served.sort_unstable();
        assert_eq!(served, vec![4, 5]);
    }

    /// A mailbox that holds a copy under the old key still takes the next backup: the copy is sent again
    /// under the present key, a mailbox that does not replace it answers 409, and the new entry is not
    /// held behind it.
    #[test]
    fn a_mailbox_holding_a_copy_under_an_old_key_takes_the_next_backup() {
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let old = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x55; 64]).unwrap();
        let new = key();
        let m = Arc::new(Mailbox::default());
        let t0 = Instant::now();
        {
            let mut d = driver(
                &spool,
                &runner,
                &old,
                dispatch_for(named(&[("m", &m)])),
                Duration::ZERO,
                t0,
            );
            tick(&mut d, 11, t0, &[(TENANT_A, LEASE)]);
        }
        assert_eq!(m.taken(), vec![1]);
        {
            let later = t0 + Duration::from_secs(60);
            let mut d = driver(
                &spool,
                &runner,
                &new,
                dispatch_for(named(&[("m", &m)])),
                Duration::ZERO,
                later,
            );
            tick(&mut d, 12, later, &[(TENANT_A, LEASE)]);
        }
        assert_eq!(m.taken(), vec![1, 2], "the next backup reaches the mailbox");
        // The copy under the old key is sent again under the present key. This mailbox answers 409 to it,
        // and the next backup is sent after those answers, not held behind them.
        let attempts = m.attempts();
        assert_eq!(attempts.first(), Some(&1));
        assert_eq!(
            attempts.last(),
            Some(&2),
            "the next backup is not held behind the 409s: {attempts:?}"
        );
    }

    /// Once every copy of a lease is forgotten, its lanes drop what they hold: a mailbox that comes back
    /// after the window closed gets nothing for the lease.
    #[test]
    fn a_lease_whose_copies_are_all_forgotten_leaves_no_work_in_the_lanes() {
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let m = Arc::new(Mailbox::default());
        m.set_off(true);
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        tick(&mut d, 11, t0, &[(TENANT_A, LEASE)]);
        assert_eq!(spool.sent().unwrap().len(), 1);
        let ended = |_: u64| Some(100u64);
        let closed = t0 + Duration::from_secs(60);
        d.observe_head(100 + MAILBOX_RETENTION_BLOCKS + 1, closed);
        d.round(&[], &ended, closed).unwrap();
        assert!(
            spool.sent().unwrap().is_empty(),
            "the copy's window has closed"
        );
        let before = m.attempts();
        m.set_off(false);
        for k in 1..=10u64 {
            let now = closed + Duration::from_secs(60 * k);
            d.observe_head(100 + MAILBOX_RETENTION_BLOCKS + 1 + k, now);
            d.round(&[], &ended, now).unwrap();
        }
        assert_eq!(m.attempts(), before, "no send for the forgotten lease");
        assert!(m.taken().is_empty());
    }

    #[test]
    fn a_volume_that_cannot_fit_inline_spends_no_pass_and_no_interval() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::from_secs(3600),
            t0,
        );
        runner.fits.store(false, Ordering::SeqCst);
        assert_eq!(tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]), None);
        assert_eq!(runner.runs.load(Ordering::SeqCst), 0, "no pass ran");
        // The same instant, once the volume fits: the lease is served, so no interval was spent.
        runner.fits.store(true, Ordering::SeqCst);
        assert_eq!(
            tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]),
            Some(LEASE),
            "the lease is served as soon as its volume fits"
        );
        assert_eq!(runner.runs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_pass_for_another_lease_is_refused_when_it_is_sealed() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        runner.wrong_lease.store(true, Ordering::SeqCst);
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        let err = d
            .round(&[(TENANT_A, LEASE)], &end_far, t0)
            .expect_err("a pass for another lease is an error");
        assert!(err.contains("nothing is sent"), "{err}");
        assert!(spool.sent().unwrap().is_empty(), "nothing is kept");
    }

    #[test]
    fn a_wrong_lease_pass_puts_nothing_to_any_mailbox() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        runner.wrong_lease.store(true, Ordering::SeqCst);
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        assert!(d.round(&[(TENANT_A, LEASE)], &end_far, t0).is_err());
        assert!(m.attempts().is_empty(), "the wrong pass reached no mailbox");
        // The next pass for the lease is the first thing a mailbox sees.
        runner.wrong_lease.store(false, Ordering::SeqCst);
        assert_eq!(
            tick(
                &mut d,
                11,
                t0 + Duration::from_secs(60),
                &[(TENANT_A, LEASE)]
            ),
            Some(LEASE)
        );
        assert_eq!(m.attempts(), vec![2]);
    }

    #[test]
    fn an_unreadable_sent_copy_is_skipped_and_the_round_goes_on() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        let ready = [(TENANT_A, LEASE)];
        assert_eq!(tick(&mut d, 10, t0, &ready), Some(LEASE));
        assert_eq!(
            tick(&mut d, 11, t0 + Duration::from_secs(60), &ready),
            Some(LEASE)
        );
        spool.broken.lock().unwrap().push((LEASE, 1));
        assert_eq!(
            tick(&mut d, 12, t0 + Duration::from_secs(120), &ready),
            Some(LEASE),
            "the lease is served although its first copy cannot be read"
        );
        assert_eq!(m.taken(), vec![1, 2, 3]);
        assert!(spool.sent().unwrap().iter().any(|&(_, s, _)| s == 3));
    }

    #[test]
    fn a_copy_of_an_ended_lease_inside_its_retention_window_is_still_checked() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        let ends_at_100 = |_: u64| Some(100u64);
        assert_eq!(
            d.round(&[(TENANT_A, LEASE)], &ends_at_100, t0).unwrap(),
            Some(LEASE)
        );
        assert_eq!(m.taken(), vec![1]);
        m.restart();
        // The lease ended at block 100, and its window runs well past block 101.
        let later = t0 + Duration::from_secs(60);
        d.observe_head(101, later);
        assert_eq!(d.round(&[], &ends_at_100, later).unwrap(), None);
        assert_eq!(
            m.taken(),
            vec![1],
            "the mailbox that lost the ended lease's copy is sent it again"
        );
    }

    #[test]
    fn a_lease_whose_end_is_unknown_gets_no_new_pass_and_its_copy_is_kept_unchecked() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        assert_eq!(tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]), Some(LEASE));
        m.restart();
        let unknown = |_: u64| None;
        let later = t0 + Duration::from_secs(60);
        d.observe_head(12, later);
        assert_eq!(
            d.round(&[(TENANT_A, LEASE)], &unknown, later).unwrap(),
            None
        );
        assert_eq!(runner.runs.load(Ordering::SeqCst), 1, "no new pass");
        assert_eq!(spool.sent().unwrap().len(), 1, "the copy is kept");
        assert!(m.taken().is_empty(), "and it is not checked, so not resent");
        // Once the bound on an unknown end has passed, the copy is forgotten.
        let bound = t0 + Duration::from_secs(120);
        d.observe_head(10 + UNREADABLE_END_BLOCKS, bound);
        d.round(&[], &unknown, bound).unwrap();
        assert!(spool.sent().unwrap().is_empty());
    }

    #[test]
    fn a_silent_mailbox_on_check_is_not_sent_the_copy() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        assert_eq!(tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]), Some(LEASE));
        m.set_off(true);
        assert_eq!(tick(&mut d, 11, t0 + Duration::from_secs(60), &[]), None);
        assert_eq!(
            m.attempts(),
            vec![1],
            "a check that gets no answer sends nothing"
        );
        assert_eq!(spool.sent().unwrap().len(), 1, "the copy is kept");
    }

    #[test]
    fn a_lease_sent_copies_are_checked_at_most_once_per_interval() {
        let m = Arc::new(Mailbox::default());
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let key = key();
        let t0 = Instant::now();
        let mut d = driver(
            &spool,
            &runner,
            &key,
            dispatch_for(named(&[("m", &m)])),
            Duration::ZERO,
            t0,
        );
        assert_eq!(tick(&mut d, 10, t0, &[(TENANT_A, LEASE)]), Some(LEASE));
        // The first check, a minute later, finds the copy missing and sends it again.
        m.restart();
        tick(&mut d, 11, t0 + Duration::from_secs(60), &[]);
        assert_eq!(m.taken(), vec![1]);
        // The next check is not before the interval (600 s after the first) has passed.
        m.restart();
        tick(&mut d, 12, t0 + Duration::from_secs(659), &[]);
        assert!(
            m.taken().is_empty(),
            "not checked again before the interval"
        );
        tick(&mut d, 13, t0 + Duration::from_secs(660), &[]);
        assert_eq!(
            m.taken(),
            vec![1],
            "checked again once the interval has passed"
        );
    }
}
