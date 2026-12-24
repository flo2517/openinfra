//! One round of the snapshot order loop (ADR-057), over injected parts. Off by
//! default: the driver starts only when it is enabled, and only with a return route,
//! so no pass runs whose manifest has nowhere to go (Amendment 8, rule 8).
//!
//! The pass, the lease reads and the mailbox are injected. The round's rules are
//! tested here without Docker, the chain or a mailbox; the production pass and route
//! are wired in a later change.

use crate::order_loop::{
    pass_may_continue, HeadTracker, LoopSettings, OrderIntervals, SettingsError, StopSignal,
    TenantQueue,
};
use crate::return_record::{self, Identity, Storage};
use agent_core::composite::CompositeKeyPair;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Why the mailbox did not take a return entry. `Refused` is for good: sending the same bytes
/// again will not help (for example, a key rotated since the record was signed). `Later` is a
/// wait: a full store, a rate limit, or a mailbox that cannot be reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutError {
    Refused(String),
    Later(String),
}

/// Where a signed return record and its sealed manifest go: the lease's mailboxes.
pub trait ReturnRoute: Sync {
    fn put(&self, lease_id: u64, entry: &[u8]) -> Result<(), PutError>;
    /// The entry the mailbox holds at this lease and sequence, if any. A refused send is checked
    /// against it: an entry the mailbox already holds was taken, and only its answer was lost.
    fn held(&self, lease_id: u64, sequence: u64) -> Result<Option<Vec<u8>>, String>;
}

/// Holds a signed return entry until a mailbox takes it. The entry carries the signed record
/// and the sealed manifest, never the DEK, so it may be kept on disk. It is stored before the
/// route is tried, so a refused or interrupted send is sent again instead of lost.
pub trait ReturnSpool: Sync {
    fn leases(&self) -> Result<Vec<u64>, String>;
    fn load(&self, lease_id: u64) -> Result<Option<Vec<u8>>, String>;
    fn store(&self, lease_id: u64, entry: &[u8]) -> Result<(), String>;
    fn clear(&self, lease_id: u64) -> Result<(), String>;
    /// The sent entries kept for their mailbox window, as (lease, sequence, the finalized head they
    /// were sent at).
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

/// One pass's output before the manifest is sealed. The DEK is the snapshot's own key.
pub struct ReturnedPass {
    pub identity: Identity,
    pub dek: [u8; 32],
    pub manifest: Vec<u8>,
}

/// Runs one pass for a lease's order. An error means the pass discarded what it sealed.
pub trait PassRunner: Sync {
    /// Whether a pass for this lease can return its manifest inline. It is asked before a pass
    /// runs, so a volume that cannot fit spends no sequence and no order interval.
    fn fits_inline(&self, lease_id: u64) -> bool;
    fn run(&self, lease_id: u64) -> Result<ReturnedPass, String>;
}

/// The mailbox keeps a return record this many blocks past its lease's end. The same window as
/// the mailbox's retention (ADR-057 Amendment 8).
pub const MAILBOX_RETENTION_BLOCKS: u64 = 201_600;

/// A held entry waits at least this long between sends, doubling after each wait up to the cap.
const RESEND_BACKOFF_BASE: Duration = Duration::from_secs(30);
const RESEND_BACKOFF_CAP: Duration = Duration::from_secs(600);

/// Sent entries kept per lease: the mailbox keeps no more than this many per lease, so an older
/// sent entry could not be given back to it anyway.
pub const SENT_PER_LEASE: usize = 3;

/// A sent entry is checked with its mailbox at most this often, and at most one is checked a round.
const SENT_AUDIT_INTERVAL: Duration = Duration::from_secs(600);

/// A waiting entry is tried this many times, then kept as a sent copy, so it stops holding back the
/// new passes of its lease. The copy is then checked with the mailboxes like any other.
const PENDING_ATTEMPT_LIMIT: u32 = 5;

/// The chain's longest lease, in blocks (`MaxLeaseDuration` in the runtime).
pub const MAX_LEASE_BLOCKS: u64 = 1_000_000;

/// With a lease's end unreadable, a sent copy is forgotten this many finalized blocks after it was
/// sent. A copy is sent while its lease runs, so the lease ends within [`MAX_LEASE_BLOCKS`] of the
/// send, and its window closes within this bound whatever the end is.
pub const UNREADABLE_END_BLOCKS: u64 = MAX_LEASE_BLOCKS + MAILBOX_RETENTION_BLOCKS;

#[derive(Debug, Clone, Copy)]
struct Backoff {
    attempts: u32,
    next: Instant,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    #[error(
        "the snapshot loop is off; it starts only when OPENINFRA_AGENT_SNAPSHOTS_ENABLED is set"
    )]
    Disabled,
    #[error("the snapshot loop has no return route, so it does not start")]
    NoReturnRoute,
    #[error(transparent)]
    Settings(#[from] SettingsError),
}

/// The loop's state between rounds.
pub struct Driver<'a> {
    route: &'a dyn ReturnRoute,
    spool: &'a dyn ReturnSpool,
    runner: &'a dyn PassRunner,
    key: &'a CompositeKeyPair,
    settings: LoopSettings,
    max_inline: usize,
    heads: HeadTracker,
    queue: TenantQueue,
    intervals: OrderIntervals,
    stop: StopSignal,
    backoff: BTreeMap<u64, Backoff>,
    /// When each sent entry was last checked with its mailbox, by (lease, sequence).
    audited: BTreeMap<(u64, u64), Instant>,
    /// The finalized head of the round in progress: what a copy sent now records.
    round_head: u64,
    /// Sent copies whose lease end was logged as unreadable, so the log says so once.
    unreadable_logged: BTreeSet<(u64, u64)>,
}

impl<'a> Driver<'a> {
    /// Builds the driver. Refused when the loop is disabled, when there is no return
    /// route, or when the settings are not valid. `max_inline` is the largest sealed
    /// manifest the mailbox entry carries inline; a larger one is not sent.
    pub fn start(
        enabled: bool,
        route: Option<&'a dyn ReturnRoute>,
        spool: &'a dyn ReturnSpool,
        runner: &'a dyn PassRunner,
        key: &'a CompositeKeyPair,
        settings: LoopSettings,
        max_inline: usize,
    ) -> Result<Self, StartError> {
        if !enabled {
            return Err(StartError::Disabled);
        }
        let route = route.ok_or(StartError::NoReturnRoute)?;
        let settings = settings.checked()?;
        Ok(Self {
            route,
            spool,
            runner,
            key,
            settings,
            max_inline,
            heads: HeadTracker::default(),
            queue: TenantQueue::default(),
            intervals: OrderIntervals::default(),
            stop: StopSignal::default(),
            backoff: BTreeMap::new(),
            audited: BTreeMap::new(),
            round_head: 0,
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

    /// One round. At most one held entry is sent again, and a failed send does not end the
    /// round: a new pass may still run for another lease. A held entry, once it is due, comes
    /// before any new pass for its lease. Serves the lease the tenant queue picks among `ready`
    /// (tenant account, lease id) when the head is fresh, the loop is not stopped, the lease has
    /// not ended at the tracked finalized head, its order interval has passed, and its volume fits
    /// inline. Returns the lease served, or `None` when nothing ran. The interval is recorded when
    /// a pass starts, so a failed pass waits its interval too.
    pub fn round(
        &mut self,
        ready: &[([u8; 32], u64)],
        lease_end: &dyn Fn(u64) -> Option<u64>,
        now: Instant,
    ) -> Result<Option<u64>, String> {
        let fresh = self.heads.is_fresh(now, self.settings.round_period);
        let Some(finalized) = self.heads.number() else {
            return Ok(None);
        };
        self.round_head = finalized;
        if self.stop.stopped() || !fresh {
            return Ok(None);
        }
        self.prune_sent(finalized, lease_end);
        self.audit_one_sent(finalized, lease_end, now);
        let held = self.held_leases(finalized, lease_end);
        // The due entry that has waited longest goes first: one never sent, then the earliest
        // wait. A fixed order would let the lowest lease take every round.
        let due = held
            .iter()
            .copied()
            .filter(|lease| self.due(*lease, now))
            .min_by_key(|lease| self.backoff.get(lease).map(|b| b.next));
        if let Some(lease) = due {
            if let Some(entry) = self.load_held(lease) {
                if self.resend(lease, &entry, now) {
                    return Ok(Some(lease));
                }
            }
        }
        let eligible: Vec<([u8; 32], u64)> = ready
            .iter()
            .copied()
            .filter(|&(_, lease)| {
                !held.contains(&lease)
                    && self
                        .intervals
                        .may_order(lease, now, self.settings.min_order_interval)
                    && lease_end(lease)
                        .is_some_and(|end| pass_may_continue(&self.stop, fresh, finalized, end))
                    && self.runner.fits_inline(lease)
            })
            .collect();
        let Some(lease) = self.queue.next(&eligible) else {
            return Ok(None);
        };
        self.intervals.record(lease, now);
        let mut pass = self.runner.run(lease)?;
        let entry = self.seal(lease, &pass);
        pass.dek.zeroize();
        pass.manifest.zeroize();
        let entry = entry?;
        // Held before the route is tried, so a refused send is sent again. If the hold itself
        // fails, the entry is not held and the pass's output is lost; the error says so.
        self.spool
            .store(lease, &entry)
            .map_err(|e| format!("the entry was not held, so this pass's output is lost: {e}"))?;
        self.try_send(lease, &entry, now);
        Ok(Some(lease))
    }

    /// The leases with a held entry, lowest first. An entry past the mailbox's retention is
    /// dropped here: no mailbox takes it after that. A lease whose end is unknown (`None`) keeps
    /// its entry. An unreadable entry is skipped with a log line, so it does not end the round.
    fn held_leases(&mut self, finalized: u64, lease_end: &dyn Fn(u64) -> Option<u64>) -> Vec<u64> {
        let leases = match self.spool.leases() {
            Ok(leases) => leases,
            Err(e) => {
                tracing::warn!(error = %e, "held return entries could not be listed; none sent this round");
                return Vec::new();
            }
        };
        let mut held = Vec::new();
        for lease in leases {
            match self.spool.load(lease) {
                Ok(Some(_)) => match lease_end(lease) {
                    Some(end) if finalized >= end.saturating_add(MAILBOX_RETENTION_BLOCKS) => {
                        tracing::warn!(
                            lease,
                            "a held return entry is dropped: the mailbox no longer takes it"
                        );
                        self.drop_held(lease);
                    }
                    // The chain cannot give the end, so nothing says the mailbox has stopped
                    // taking the entry: it is kept.
                    _ => held.push(lease),
                },
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(lease, error = %e, "a held return entry is unreadable; skipped this round");
                }
            }
        }
        held
    }

    fn due(&self, lease: u64, now: Instant) -> bool {
        self.backoff.get(&lease).is_none_or(|b| now >= b.next)
    }

    fn load_held(&self, lease: u64) -> Option<Vec<u8>> {
        match self.spool.load(lease) {
            Ok(entry) => entry,
            Err(e) => {
                tracing::warn!(lease, error = %e, "a held return entry is unreadable; skipped this round");
                None
            }
        }
    }

    /// Sends a held entry again. Returns whether the entry is taken (and cleared).
    fn resend(&mut self, lease: u64, entry: &[u8], now: Instant) -> bool {
        match return_record::decode_entry(entry) {
            Ok((record, _)) => {
                let sequence = record.fields.identity.order_sequence;
                let signed_from = entry;
                let entry = match self.current_entry(entry) {
                    Ok(entry) => entry,
                    Err(e) => {
                        self.wait(
                            lease,
                            now,
                            &format!("the entry could not be signed under the present key: {e}"),
                        );
                        return false;
                    }
                };
                // A re-signed entry is held before it is sent, so a lost answer is checked against the
                // bytes that were sent, not against a second signature.
                if entry != signed_from {
                    if let Err(e) = self.spool.store(lease, &entry) {
                        self.wait(
                            lease,
                            now,
                            &format!("the re-signed entry could not be held: {e}"),
                        );
                        return false;
                    }
                }
                let sent = self.try_send_checked(lease, &entry, sequence, now);
                if !sent
                    && self
                        .backoff
                        .get(&lease)
                        .is_some_and(|b| b.attempts >= PENDING_ATTEMPT_LIMIT)
                {
                    self.demote(lease, sequence, &entry);
                }
                sent
            }
            Err(e) => {
                tracing::warn!(lease, error = %e, "a held return entry is not a valid entry; dropped");
                self.drop_held(lease);
                false
            }
        }
    }

    /// Sends a new entry once. A taken entry is cleared; a waiting one is kept with a backoff; a
    /// refused one is cleared, unless the mailbox holds it already.
    fn try_send(&mut self, lease: u64, entry: &[u8], now: Instant) {
        match return_record::decode_entry(entry) {
            Ok((record, _)) => {
                self.try_send_checked(lease, entry, record.fields.identity.order_sequence, now);
            }
            Err(e) => {
                tracing::warn!(lease, error = %e, "a new return entry does not decode; dropped");
                self.drop_held(lease);
            }
        }
    }

    fn try_send_checked(&mut self, lease: u64, entry: &[u8], sequence: u64, now: Instant) -> bool {
        match self.route.put(lease, entry) {
            Ok(()) => {
                self.taken(lease, sequence, entry);
                true
            }
            Err(PutError::Later(e)) => {
                self.wait(lease, now, &e);
                false
            }
            Err(PutError::Refused(e)) => match self.route.held(lease, sequence) {
                Ok(Some(bytes)) if bytes == entry => {
                    // Taken before, and only the answer was lost.
                    self.taken(lease, sequence, entry);
                    true
                }
                Ok(_) => {
                    tracing::warn!(lease, reason = %e, "a return entry is refused for good; dropped");
                    self.drop_held(lease);
                    false
                }
                Err(check) => {
                    self.wait(
                        lease,
                        now,
                        &format!("{e}; checking the mailbox failed: {check}"),
                    );
                    false
                }
            },
        }
    }

    /// The entry is with the mailbox, so it is no longer held. A copy is kept for the mailbox's
    /// window, so a mailbox that later loses it can be sent it again.
    fn taken(&mut self, lease: u64, sequence: u64, entry: &[u8]) {
        if let Err(e) = self.keep_sent(lease, sequence, entry) {
            tracing::warn!(lease, sequence, error = %e, "a sent return entry could not be kept; a mailbox that loses it is not sent it again");
        }
        if let Err(e) = self.spool.clear(lease) {
            tracing::warn!(lease, error = %e, "a sent return entry could not be cleared; it is sent again");
        }
        self.backoff.remove(&lease);
    }

    /// The entry as it is sent now. An entry signed under a key the Agent no longer uses (the key was
    /// rotated while it waited) is signed again under the present key. The fields and the sealed
    /// manifest stay the same, so the tenant opens the same snapshot under the key the chain names.
    /// The mailbox decides when the new key is accepted; until then it refuses with a wait.
    fn current_entry(&self, entry: &[u8]) -> Result<Vec<u8>, String> {
        let (record, sealed) = return_record::decode_entry(entry).map_err(|e| e.to_string())?;
        let present = agent_core::composite::short_id(&self.key.public_key());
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
        return_record::encode_entry(&signed, sealed.as_deref()).map_err(|e| e.to_string())
    }

    /// The waiting entry is kept as a sent copy, so the lease's new passes are no longer held behind
    /// it. The copy is checked with its mailboxes like any other sent copy.
    fn demote(&mut self, lease: u64, sequence: u64, entry: &[u8]) {
        tracing::warn!(
            lease,
            sequence,
            "a return entry has waited {PENDING_ATTEMPT_LIMIT} attempts; it is kept as a sent copy and the lease's new passes may run"
        );
        // The waiting entry stays until its copy is kept: an entry nobody holds is not dropped.
        if let Err(e) = self.keep_sent(lease, sequence, entry) {
            tracing::warn!(lease, sequence, error = %e, "a demoted return entry could not be kept; it stays waiting");
            return;
        }
        if let Err(e) = self.spool.clear(lease) {
            tracing::warn!(lease, error = %e, "a demoted return entry could not be removed from the waiting slot");
        }
        self.backoff.remove(&lease);
    }

    /// Sends every sent copy of the lease again, lowest sequence first. A mailbox refuses a sequence
    /// that is not above its highest, so the copies must arrive in order. A copy a mailbox already
    /// holds is taken again with the same bytes.
    fn repair_lease(&mut self, lease: u64) {
        let sent = match self.spool.sent() {
            Ok(sent) => sent,
            Err(e) => {
                tracing::warn!(lease, error = %e, "sent return entries could not be listed; the lease is not repaired this round");
                return;
            }
        };
        let mut sequences: Vec<u64> = sent
            .into_iter()
            .filter(|(l, _, _)| *l == lease)
            .map(|(_, s, _)| s)
            .collect();
        sequences.sort_unstable();
        for sequence in sequences {
            match self.spool.load_sent(lease, sequence) {
                Ok(Some(entry)) => self.resend_sent(lease, sequence, &entry),
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(lease, sequence, error = %e, "a sent return entry is unreadable; not sent again");
                }
            }
        }
    }

    /// Sends a sent copy again to the lease's mailboxes, after a check found it missing. It is not
    /// held as a waiting entry, so it does not hold back the lease's new passes.
    fn resend_sent(&mut self, lease: u64, sequence: u64, entry: &[u8]) {
        let entry = match self.current_entry(entry) {
            Ok(entry) => entry,
            Err(e) => {
                tracing::warn!(lease, sequence, error = %e, "a sent return entry could not be signed under the present key");
                return;
            }
        };
        match self.route.put(lease, &entry) {
            Ok(()) => {
                if let Err(e) = self.keep_sent(lease, sequence, &entry) {
                    tracing::warn!(lease, sequence, error = %e, "a sent return entry could not be kept");
                }
            }
            Err(PutError::Later(reason)) => {
                tracing::warn!(lease, sequence, reason, "a mailbox does not hold a sent return entry and did not take it again; checked again later");
            }
            Err(PutError::Refused(reason)) => {
                tracing::warn!(
                    lease,
                    sequence,
                    reason,
                    "a sent return entry is refused for good; forgotten"
                );
                if let Err(e) = self.spool.forget_sent(lease, sequence) {
                    tracing::warn!(lease, sequence, error = %e, "a refused sent return entry could not be removed");
                }
                self.audited.remove(&(lease, sequence));
            }
        }
    }

    /// Keeps a sent copy, and forgets the oldest of the lease's copies beyond [`SENT_PER_LEASE`].
    fn keep_sent(&mut self, lease: u64, sequence: u64, entry: &[u8]) -> Result<(), String> {
        self.spool
            .store_sent(lease, sequence, self.round_head, entry)?;
        let mut sequences: Vec<u64> = self
            .spool
            .sent()?
            .into_iter()
            .filter(|(l, _, _)| *l == lease)
            .map(|(_, s, _)| s)
            .collect();
        sequences.sort_unstable();
        let excess = sequences.len().saturating_sub(SENT_PER_LEASE);
        for old in sequences.into_iter().take(excess) {
            self.spool.forget_sent(lease, old)?;
            self.audited.remove(&(lease, old));
        }
        Ok(())
    }

    /// Forgets the sent copies whose mailbox window has closed. The window closes a retention
    /// after the lease ends. With the lease end unreadable, a copy is kept, logged once, and forgotten
    /// once [`UNREADABLE_END_BLOCKS`] have passed since it was sent: by then its window has closed.
    fn prune_sent(&mut self, finalized: u64, lease_end: &dyn Fn(u64) -> Option<u64>) {
        let sent = match self.spool.sent() {
            Ok(sent) => sent,
            Err(e) => {
                tracing::warn!(error = %e, "sent return entries could not be listed; none pruned this round");
                return;
            }
        };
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
            if !expired {
                continue;
            }
            if let Err(e) = self.spool.forget_sent(lease, sequence) {
                tracing::warn!(lease, sequence, error = %e, "a sent return entry could not be removed");
            }
            self.audited.remove(&(lease, sequence));
            self.unreadable_logged.remove(&(lease, sequence));
        }
    }

    /// Checks one sent entry with its mailboxes: the one checked longest ago, or one never checked.
    /// A mailbox that does not hold it (it may have restarted) gets it again. A lease whose end is
    /// unknown is not checked.
    fn audit_one_sent(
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
        let candidate = sent
            .into_iter()
            .map(|(lease, sequence, _)| (lease, sequence))
            .filter(|&(lease, _)| {
                lease_end(lease)
                    .is_some_and(|end| finalized < end.saturating_add(MAILBOX_RETENTION_BLOCKS))
            })
            .filter(|key| {
                self.audited
                    .get(key)
                    .is_none_or(|at| now >= *at + SENT_AUDIT_INTERVAL)
            })
            .min_by_key(|key| self.audited.get(key).copied());
        let Some((lease, sequence)) = candidate else {
            return;
        };
        self.audited.insert((lease, sequence), now);
        let entry = match self.spool.load_sent(lease, sequence) {
            Ok(Some(entry)) => entry,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(lease, sequence, error = %e, "a sent return entry is unreadable; not checked");
                return;
            }
        };
        match self.route.held(lease, sequence) {
            Ok(Some(held)) if held == entry => {}
            Ok(Some(_)) => {
                tracing::warn!(lease, sequence, "a mailbox holds other bytes for a sent return entry; the lease's copies are sent again");
                self.repair_lease(lease);
            }
            Ok(None) => {
                tracing::warn!(lease, sequence, "a mailbox does not hold a sent return entry; the lease's copies are sent again");
                self.repair_lease(lease);
            }
            Err(e) => {
                tracing::warn!(lease, sequence, error = %e, "checking a sent return entry failed; it is checked again later");
            }
        }
    }

    fn drop_held(&mut self, lease: u64) {
        if let Err(e) = self.spool.clear(lease) {
            tracing::warn!(lease, error = %e, "a dropped return entry could not be removed");
        }
        self.backoff.remove(&lease);
    }

    /// The entry waits: the next send of this lease is after a doubling wait, up to the cap.
    fn wait(&mut self, lease: u64, now: Instant, reason: &str) {
        let attempts = self.backoff.get(&lease).map_or(0, |b| b.attempts) + 1;
        let factor = 1u32 << (attempts - 1).min(10);
        let wait = RESEND_BACKOFF_BASE
            .saturating_mul(factor)
            .min(RESEND_BACKOFF_CAP);
        self.backoff.insert(
            lease,
            Backoff {
                attempts,
                next: now + wait,
            },
        );
        tracing::warn!(
            lease,
            reason,
            "a return entry is held; it is sent again after {wait:?}"
        );
    }

    /// Seals the manifest, signs the record that names it, and encodes the entry for the route.
    fn seal(&self, lease: u64, pass: &ReturnedPass) -> Result<Vec<u8>, String> {
        if pass.identity.lease_id != lease {
            return Err(format!(
                "the pass returned lease {} for lease {lease}; nothing is sent",
                pass.identity.lease_id
            ));
        }
        let (sealed, bucket) =
            return_record::seal_manifest(&pass.dek, &pass.identity, &pass.manifest)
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
    use agent_core::composite::ParamSet;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    const GENESIS: [u8; 32] = [0x41; 32];
    const SNAP: [u8; 32] = [0x51; 32];
    const DEK: [u8; 32] = [0x11; 32];
    const TENANT_A: [u8; 32] = [0xa0; 32];
    const TENANT_B: [u8; 32] = [0xb0; 32];
    const TENANT_C: [u8; 32] = [0xc0; 32];

    fn key() -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x44; 64]).unwrap()
    }

    /// A pass that returns a fixed manifest, or fails, and counts its runs.
    struct Fake {
        runs: AtomicUsize,
        fail: bool,
        manifest_len: usize,
        fits: AtomicBool,
        /// When set, each pass takes the next sequence (1, 2, ...) instead of sequence 3.
        varying: bool,
    }

    impl Fake {
        fn ok() -> Self {
            Self {
                runs: AtomicUsize::new(0),
                fail: false,
                manifest_len: 40,
                fits: AtomicBool::new(true),
                varying: false,
            }
        }
    }

    impl PassRunner for Fake {
        fn fits_inline(&self, _lease_id: u64) -> bool {
            self.fits.load(Ordering::SeqCst)
        }

        fn run(&self, lease_id: u64) -> Result<ReturnedPass, String> {
            let run = self.runs.fetch_add(1, Ordering::SeqCst) as u64 + 1;
            if self.fail {
                return Err("the pass failed".into());
            }
            Ok(ReturnedPass {
                identity: Identity {
                    chain_genesis: GENESIS,
                    lease_id,
                    snapshot_id: SNAP,
                    order_sequence: if self.varying { run } else { 3 },
                },
                dek: DEK,
                manifest: vec![7u8; self.manifest_len],
            })
        }
    }

    #[derive(Default)]
    struct Route {
        puts: Mutex<Vec<(u64, Vec<u8>)>>,
        /// Every send fails with this error, or only the sends to `refuse_only` when it is set.
        refuse: Option<PutError>,
        refuse_only: Option<u64>,
        /// What the mailbox holds, as the check after a refused send sees it.
        holds: Mutex<Option<Vec<u8>>>,
        /// When set, every check of what the mailbox holds fails with this error.
        held_error: Option<String>,
        /// Set when the mailbox has lost what it held (a restart): every check finds nothing.
        lost: AtomicBool,
        attempts: AtomicUsize,
    }

    impl ReturnRoute for Route {
        fn put(&self, lease_id: u64, entry: &[u8]) -> Result<(), PutError> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            if let Some(error) = &self.refuse {
                if self.refuse_only.is_none_or(|only| only == lease_id) {
                    return Err(error.clone());
                }
            }
            self.puts.lock().unwrap().push((lease_id, entry.to_vec()));
            Ok(())
        }

        fn held(&self, _lease_id: u64, sequence: u64) -> Result<Option<Vec<u8>>, String> {
            if let Some(error) = &self.held_error {
                return Err(error.clone());
            }
            if self.lost.load(Ordering::SeqCst) {
                return Ok(None);
            }
            if let Some(holds) = self.holds.lock().unwrap().clone() {
                return Ok(Some(holds));
            }
            // Unless a test says what the mailbox holds, it holds the entry it was given at this sequence.
            Ok(self
                .puts
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|(_, entry)| sequence_of(entry) == sequence)
                .map(|(_, entry)| entry.clone()))
        }
    }

    /// A route that refuses (later) the leases listed, and takes every other one.
    #[derive(Default)]
    struct TwoRefused {
        refused: Vec<u64>,
    }

    impl ReturnRoute for TwoRefused {
        fn put(&self, lease_id: u64, _entry: &[u8]) -> Result<(), PutError> {
            if self.refused.contains(&lease_id) {
                return Err(PutError::Later("the store is full".into()));
            }
            Ok(())
        }

        fn held(&self, _lease_id: u64, _sequence: u64) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
    }

    /// The sent copies by (lease, sequence): the head each was sent at, and the entry.
    type SentCopies = BTreeMap<(u64, u64), (u64, Vec<u8>)>;

    /// A spool that lives as long as the test holds it, like the directory a restart reopens.
    /// A lease in `broken` is listed, but its entry cannot be read.
    #[derive(Default)]
    struct MemSpool {
        entries: Mutex<BTreeMap<u64, Vec<u8>>>,
        broken: Mutex<Vec<u64>>,
        sent: Mutex<SentCopies>,
        /// When set, keeping a sent copy fails (a full disk, say).
        refuse_sent: AtomicBool,
    }

    impl ReturnSpool for MemSpool {
        fn leases(&self) -> Result<Vec<u64>, String> {
            Ok(self.entries.lock().unwrap().keys().copied().collect())
        }

        fn load(&self, lease_id: u64) -> Result<Option<Vec<u8>>, String> {
            if self.broken.lock().unwrap().contains(&lease_id) {
                return Err("the file cannot be read".into());
            }
            Ok(self.entries.lock().unwrap().get(&lease_id).cloned())
        }

        fn store(&self, lease_id: u64, entry: &[u8]) -> Result<(), String> {
            self.entries
                .lock()
                .unwrap()
                .insert(lease_id, entry.to_vec());
            Ok(())
        }

        fn clear(&self, lease_id: u64) -> Result<(), String> {
            self.entries.lock().unwrap().remove(&lease_id);
            Ok(())
        }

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
            Ok(self
                .sent
                .lock()
                .unwrap()
                .get(&(lease_id, sequence))
                .map(|(_, entry)| entry.clone()))
        }

        fn store_sent(
            &self,
            lease_id: u64,
            sequence: u64,
            sent_at: u64,
            entry: &[u8],
        ) -> Result<(), String> {
            if self.refuse_sent.load(Ordering::SeqCst) {
                return Err("the disk is full".into());
            }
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

    fn settings(min_interval: Duration) -> LoopSettings {
        LoopSettings {
            round_period: Duration::from_secs(60),
            min_order_interval: min_interval,
            size_limit: 1 << 30,
        }
    }

    /// A driver whose head has just advanced at `t0`, so it is fresh for a minute.
    fn fresh<'a>(
        route: &'a dyn ReturnRoute,
        spool: &'a dyn ReturnSpool,
        runner: &'a dyn PassRunner,
        key: &'a CompositeKeyPair,
        min_interval: Duration,
        t0: Instant,
    ) -> Driver<'a> {
        let mut d = Driver::start(
            true,
            Some(route),
            spool,
            runner,
            key,
            settings(min_interval),
            64 * 1024,
        )
        .unwrap();
        d.observe_head(10, t0);
        d.observe_head(11, t0);
        d
    }

    fn end_far(_: u64) -> Option<u64> {
        Some(1_000_000)
    }

    #[test]
    fn the_loop_refuses_to_start_when_it_is_off_or_has_no_return_route() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let off = Driver::start(
            false,
            Some(&route),
            &spool,
            &runner,
            &k,
            settings(Duration::ZERO),
            1,
        );
        assert!(matches!(off, Err(StartError::Disabled)));
        let no_route = Driver::start(true, None, &spool, &runner, &k, settings(Duration::ZERO), 1);
        assert!(matches!(no_route, Err(StartError::NoReturnRoute)));
        let bad = LoopSettings {
            round_period: Duration::ZERO,
            ..settings(Duration::ZERO)
        };
        let bad_settings = Driver::start(true, Some(&route), &spool, &runner, &k, bad, 1);
        assert!(matches!(
            bad_settings,
            Err(StartError::Settings(SettingsError::RoundPeriod))
        ));
        assert_eq!(runner.runs.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn nothing_runs_until_the_head_advances_and_stays_fresh() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = Driver::start(
            true,
            Some(&route),
            &spool,
            &runner,
            &k,
            settings(Duration::ZERO),
            64 * 1024,
        )
        .unwrap();
        d.observe_head(10, t0); // a baseline is not an advance
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), None);
        d.observe_head(11, t0);
        let later = t0 + Duration::from_secs(120);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, later).unwrap(), None);
        assert_eq!(runner.runs.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_fresh_head_serves_one_lease_and_the_route_gets_a_record_that_opens() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        let served = d
            .round(&[(TENANT_A, 1)], &end_far, t0 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(served, Some(1));
        let puts = route.puts.lock().unwrap();
        assert_eq!(puts.len(), 1);
        let (lease, entry) = &puts[0];
        assert_eq!(*lease, 1);
        let (record, sealed) = return_record::decode_entry(entry).unwrap();
        return_record::verify(&record, &k.public_key()).unwrap();
        let sealed = sealed.expect("the sealed manifest is inline");
        let opened = return_record::open_verified(
            &record,
            &k.public_key(),
            &record.fields.identity,
            &DEK,
            &sealed,
        )
        .unwrap();
        assert_eq!(opened, vec![7u8; 40]);
    }

    #[test]
    fn a_stopped_loop_runs_nothing() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        d.stop().stop();
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), None);
        assert_eq!(runner.runs.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_lease_at_or_after_its_end_is_not_served() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        let ended = |_: u64| Some(11);
        assert_eq!(d.round(&[(TENANT_A, 1)], &ended, t0).unwrap(), None);
        assert_eq!(runner.runs.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_lease_whose_end_is_unknown_keeps_its_held_entry_and_gets_no_new_pass() {
        let route = Route {
            refuse: Some(PutError::Later("the mailbox is busy".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        assert!(
            spool.load(1).unwrap().is_some(),
            "the waiting entry is held"
        );
        // Far past the retention of a lease that ended at block 11, but the chain cannot say when
        // this lease ended: the held entry is neither dropped nor sent by a new pass.
        let unknown = |_: u64| None;
        let later = t0 + Duration::from_secs(3600);
        d.observe_head(MAILBOX_RETENTION_BLOCKS + 100, later);
        assert_eq!(d.round(&[(TENANT_B, 2)], &unknown, later).unwrap(), None);
        assert!(
            spool.load(1).unwrap().is_some(),
            "the held entry is not dropped while its end is unknown"
        );
        assert_eq!(
            runner.runs.load(Ordering::SeqCst),
            1,
            "a lease whose end is unknown gets no new pass"
        );
    }

    /// The entry the spool keeps for a taken send, read back from the spool.
    fn only_sent(spool: &MemSpool) -> (u64, u64, Vec<u8>) {
        let (lease, sequence, _) = spool.sent().unwrap()[0];
        let entry = spool.load_sent(lease, sequence).unwrap().unwrap();
        (lease, sequence, entry)
    }

    #[test]
    fn a_taken_entry_is_kept_for_its_window_and_nothing_stays_held() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        assert_eq!(spool.sent().unwrap(), vec![(1, 3, 11)]);
        assert!(spool.load(1).unwrap().is_none());
    }

    #[test]
    fn a_mailbox_that_lost_a_taken_entry_gets_it_again() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        // The mailbox holds nothing (it restarted). The check after the interval finds the entry
        // missing, holds it again, and sends it.
        route.lost.store(true, Ordering::SeqCst);
        let later = t0 + Duration::from_secs(60);
        d.observe_head(12, later);
        assert_eq!(d.round(&[], &end_far, later).unwrap(), None);
        let puts = route.puts.lock().unwrap();
        assert_eq!(puts.len(), 2, "the lost entry is sent again");
        assert_eq!(puts[0].1, puts[1].1, "with the same bytes");
        assert_eq!(spool.sent().unwrap().len(), 1, "and kept as a sent copy");
        assert!(spool.load(1).unwrap().is_none(), "nothing waits for it");
    }

    #[test]
    fn a_mailbox_that_still_holds_a_taken_entry_gets_nothing_more() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        let (_, _, entry) = only_sent(&spool);
        *route.holds.lock().unwrap() = Some(entry);
        let later = t0 + Duration::from_secs(60);
        d.observe_head(12, later);
        assert_eq!(d.round(&[], &end_far, later).unwrap(), None);
        assert_eq!(route.puts.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_silent_check_of_a_taken_entry_sends_nothing() {
        let route = Route {
            held_error: Some("the mailbox is silent".into()),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        let later = t0 + Duration::from_secs(60);
        d.observe_head(12, later);
        assert_eq!(d.round(&[], &end_far, later).unwrap(), None);
        assert_eq!(route.puts.lock().unwrap().len(), 1);
        assert_eq!(spool.sent().unwrap().len(), 1, "the copy is kept");
    }

    #[test]
    fn a_taken_entry_is_checked_at_most_once_per_interval() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        // The mailbox lost the entry. The first check finds nothing and sends it again; that resend
        // is taken and cleared.
        route.lost.store(true, Ordering::SeqCst);
        let first = t0 + Duration::from_secs(60);
        d.observe_head(12, first);
        assert_eq!(d.round(&[], &end_far, first).unwrap(), None);
        // A minute later the copy is checked again only after the interval, so the mailbox
        // is not asked every round.
        let soon = first + Duration::from_secs(60);
        d.observe_head(13, soon);
        assert_eq!(d.round(&[], &end_far, soon).unwrap(), None);
        assert_eq!(route.attempts.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_lease_whose_end_is_unknown_keeps_its_taken_entry_unchecked() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        let unknown = |_: u64| None;
        let later = t0 + Duration::from_secs(3600);
        d.observe_head(MAILBOX_RETENTION_BLOCKS + 100, later);
        assert_eq!(d.round(&[], &unknown, later).unwrap(), None);
        assert_eq!(
            spool.sent().unwrap().len(),
            1,
            "kept while the end is unknown"
        );
        assert_eq!(route.attempts.load(Ordering::SeqCst), 1, "and not checked");
    }

    #[test]
    fn a_taken_entry_is_forgotten_once_its_window_closes() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        let ended = |_: u64| Some(11);
        let closed = t0 + Duration::from_secs(3600);
        d.observe_head(MAILBOX_RETENTION_BLOCKS + 11, closed);
        assert_eq!(d.round(&[], &ended, closed).unwrap(), None);
        assert!(spool.sent().unwrap().is_empty());
    }

    #[test]
    fn at_most_three_taken_entries_are_kept_per_lease() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake {
            varying: true,
            ..Fake::ok()
        };
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        let mut first = None;
        for i in 0..4u64 {
            let at = t0 + Duration::from_secs(60 * i);
            if i > 0 {
                d.observe_head(12 + i, at);
            }
            assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, at).unwrap(), Some(1));
            first.get_or_insert(spool.sent().unwrap()[0]);
        }
        let sent = spool.sent().unwrap();
        assert_eq!(sent.len(), SENT_PER_LEASE);
        assert!(
            !sent.contains(&first.unwrap()),
            "the oldest copy is the one forgotten"
        );
    }

    #[test]
    fn a_waiting_entry_signed_under_a_rotated_key_is_signed_again_before_it_is_sent() {
        let refusing = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let old = key();
        let t0 = Instant::now();
        let mut d = fresh(&refusing, &spool, &runner, &old, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        let original = spool.load(1).unwrap().unwrap();
        // The key rotates while the entry waits. The next driver has the present key.
        let rotated = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x55; 64]).unwrap();
        let taking = Route::default();
        let mut later = fresh(&taking, &spool, &runner, &rotated, Duration::ZERO, t0);
        assert_eq!(later.round(&[], &end_far, t0).unwrap(), Some(1));
        let puts = taking.puts.lock().unwrap();
        let (sent, _) = return_record::decode_entry(&puts[0].1).unwrap();
        let (before, sealed_before) = return_record::decode_entry(&original).unwrap();
        assert_eq!(
            sent.fields.provider_key_id,
            agent_core::composite::short_id(&rotated.public_key()),
            "signed under the present key"
        );
        assert_eq!(sent.fields.identity, before.fields.identity);
        assert_eq!(
            sent.fields.sealed_manifest_hash,
            before.fields.sealed_manifest_hash
        );
        let (_, sealed_sent) = return_record::decode_entry(&puts[0].1).unwrap();
        assert_eq!(
            sealed_sent, sealed_before,
            "the sealed manifest is unchanged"
        );
    }

    #[test]
    fn a_waiting_entry_stops_holding_back_new_passes_after_its_limit() {
        let route = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        for i in 1..=6u64 {
            let at = t0 + Duration::from_secs(600 * i);
            d.observe_head(12 + i, at);
            d.round(&[], &end_far, at).unwrap();
        }
        assert!(
            spool.load(1).unwrap().is_none(),
            "the waiting entry is no longer waiting"
        );
        assert_eq!(spool.sent().unwrap().len(), 1, "it is kept as a sent copy");
        let at = t0 + Duration::from_secs(600 * 7);
        d.observe_head(30, at);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, at).unwrap(), Some(1));
        assert_eq!(runner.runs.load(Ordering::SeqCst), 2, "a new pass ran");
    }

    #[test]
    fn an_unreadable_lease_end_keeps_a_sent_copy_until_the_bound_then_forgets_it() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        let unreadable = |_: u64| None;
        let before = t0 + Duration::from_secs(60);
        d.observe_head(11 + UNREADABLE_END_BLOCKS - 1, before);
        d.round(&[], &unreadable, before).unwrap();
        assert_eq!(
            spool.sent().unwrap().len(),
            1,
            "kept one block before the bound"
        );
        let at_bound = t0 + Duration::from_secs(120);
        d.observe_head(11 + UNREADABLE_END_BLOCKS, at_bound);
        d.round(&[], &unreadable, at_bound).unwrap();
        assert!(
            spool.sent().unwrap().is_empty(),
            "forgotten once the bound has passed"
        );
    }

    /// The order sequence of an entry the route was given.
    fn sequence_of(entry: &[u8]) -> u64 {
        return_record::decode_entry(entry)
            .unwrap()
            .0
            .fields
            .identity
            .order_sequence
    }

    #[test]
    fn a_lost_lease_is_sent_again_lowest_sequence_first() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake {
            varying: true,
            ..Fake::ok()
        };
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        let t1 = t0 + Duration::from_secs(60);
        d.observe_head(12, t1);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t1).unwrap(), Some(1));
        assert_eq!(spool.sent().unwrap().len(), 2);
        // The mailbox restarts. The check after the interval finds the newest copy missing, and the
        // lease's copies go back lowest first, since the mailbox refuses a sequence below its highest.
        route.lost.store(true, Ordering::SeqCst);
        let t2 = t0 + Duration::from_secs(120);
        d.observe_head(13, t2);
        assert_eq!(d.round(&[], &end_far, t2).unwrap(), None);
        let puts = route.puts.lock().unwrap();
        let resent: Vec<u64> = puts[2..]
            .iter()
            .map(|(_, entry)| sequence_of(entry))
            .collect();
        assert_eq!(resent, vec![1, 2], "the lost copies, lowest sequence first");
    }

    #[test]
    fn a_mailbox_holding_other_bytes_gets_the_copies_again() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        *route.holds.lock().unwrap() = Some(b"another entry".to_vec());
        let later = t0 + Duration::from_secs(60);
        d.observe_head(12, later);
        assert_eq!(d.round(&[], &end_far, later).unwrap(), None);
        assert_eq!(
            route.puts.lock().unwrap().len(),
            2,
            "the copy is sent again"
        );
    }

    #[test]
    fn a_re_signed_waiting_entry_is_held_before_it_is_sent() {
        let refusing = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let old = key();
        let t0 = Instant::now();
        let mut d = fresh(&refusing, &spool, &runner, &old, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        let rotated = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x55; 64]).unwrap();
        let still_refusing = Route {
            refuse: Some(PutError::Later("the key is not active yet".into())),
            ..Route::default()
        };
        let mut later = fresh(
            &still_refusing,
            &spool,
            &runner,
            &rotated,
            Duration::ZERO,
            t0,
        );
        assert_eq!(later.round(&[], &end_far, t0).unwrap(), None);
        let held = spool.load(1).unwrap().unwrap();
        assert_eq!(
            return_record::decode_entry(&held)
                .unwrap()
                .0
                .fields
                .provider_key_id,
            agent_core::composite::short_id(&rotated.public_key()),
            "the held entry is the re-signed one, so a later check compares what was sent"
        );
        assert_eq!(still_refusing.puts.lock().unwrap().len(), 0);
    }

    #[test]
    fn a_waiting_entry_is_not_dropped_when_its_copy_cannot_be_kept() {
        let route = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        spool.refuse_sent.store(true, Ordering::SeqCst);
        for i in 1..=6u64 {
            let at = t0 + Duration::from_secs(600 * i);
            d.observe_head(12 + i, at);
            d.round(&[], &end_far, at).unwrap();
        }
        assert!(
            spool.load(1).unwrap().is_some(),
            "the entry still waits: nobody holds it"
        );
        assert!(spool.sent().unwrap().is_empty());
    }

    #[test]
    fn an_order_interval_must_pass_between_passes_of_one_lease() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::from_secs(3600), t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        let soon = t0 + Duration::from_secs(30);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, soon).unwrap(), None);
        // An hour later the head must advance again to be fresh; the interval has then passed.
        let later = t0 + Duration::from_secs(3600);
        d.observe_head(12, later);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, later).unwrap(), Some(1));
        assert_eq!(runner.runs.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_failed_pass_sends_nothing_and_still_waits_its_interval() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake {
            fail: true,
            ..Fake::ok()
        };
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::from_secs(3600), t0);
        assert!(d.round(&[(TENANT_A, 1)], &end_far, t0).is_err());
        assert!(route.puts.lock().unwrap().is_empty());
        let soon = t0 + Duration::from_secs(30);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, soon).unwrap(), None);
        assert_eq!(runner.runs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_manifest_above_the_inline_limit_is_not_sent() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake {
            manifest_len: 5000,
            ..Fake::ok()
        };
        let k = key();
        let t0 = Instant::now();
        let mut d = Driver::start(
            true,
            Some(&route),
            &spool,
            &runner,
            &k,
            settings(Duration::ZERO),
            4096,
        )
        .unwrap();
        d.observe_head(10, t0);
        d.observe_head(11, t0);
        let err = d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap_err();
        assert!(err.contains("inline limit"), "{err}");
        assert!(route.puts.lock().unwrap().is_empty());
        assert!(
            spool.load(1).unwrap().is_none(),
            "nothing is held for a send that cannot happen"
        );
    }

    #[test]
    fn a_full_route_holds_the_entry_and_starts_no_new_pass_for_it() {
        let route = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        assert!(spool.load(1).unwrap().is_some(), "the entry is held");
        assert_eq!(runner.runs.load(Ordering::SeqCst), 1);
        // Inside the backoff the held entry is not sent, and no new pass starts for its lease.
        let soon = t0 + Duration::from_secs(1);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, soon).unwrap(), None);
        assert_eq!(runner.runs.load(Ordering::SeqCst), 1);
        assert_eq!(route.attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_held_entry_is_sent_before_any_new_pass_and_is_cleared_once_taken() {
        // Simulates a restart: a new driver, the same spool, and a route that takes the entry.
        let refusing = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut first = fresh(&refusing, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(
            first.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(),
            Some(1)
        );
        drop(first);

        let accepting = Route::default();
        let mut restarted = fresh(&accepting, &spool, &runner, &k, Duration::ZERO, t0);
        let later = t0 + Duration::from_secs(1);
        assert_eq!(
            restarted.round(&[(TENANT_A, 1)], &end_far, later).unwrap(),
            Some(1)
        );
        assert_eq!(runner.runs.load(Ordering::SeqCst), 1, "no new pass ran");
        let puts = accepting.puts.lock().unwrap();
        assert_eq!(puts.len(), 1, "the held entry was sent");
        let (record, sealed) = return_record::decode_entry(&puts[0].1).unwrap();
        return_record::verify(&record, &k.public_key()).unwrap();
        assert!(sealed.is_some());
        assert!(spool.load(1).unwrap().is_none(), "taken, so cleared");
    }

    #[test]
    fn a_held_entry_of_an_ended_lease_is_sent_within_the_retention_window() {
        let refusing = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut first = fresh(&refusing, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(
            first.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(),
            Some(1)
        );
        drop(first);

        // The lease ended at block 11, the head is 11: the mailbox still takes the entry.
        let accepting = Route::default();
        let mut later_driver = fresh(&accepting, &spool, &runner, &k, Duration::ZERO, t0);
        let later = t0 + Duration::from_secs(1);
        let ended_at_head = |_: u64| Some(11);
        assert_eq!(
            later_driver.round(&[], &ended_at_head, later).unwrap(),
            Some(1)
        );
        assert_eq!(accepting.puts.lock().unwrap().len(), 1);
        assert!(spool.load(1).unwrap().is_none());
    }

    #[test]
    fn a_held_entry_is_dropped_only_after_the_mailbox_retention_window() {
        let refusing = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut first = fresh(&refusing, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(
            first.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(),
            Some(1)
        );
        drop(first);

        let accepting = Route::default();
        let mut later_driver = fresh(&accepting, &spool, &runner, &k, Duration::ZERO, t0);
        let later = t0 + Duration::from_secs(1);
        let ended_at_head = |_: u64| Some(11);
        // Past the retention window: the mailbox no longer takes it, so the entry is dropped.
        later_driver.observe_head(11 + MAILBOX_RETENTION_BLOCKS, later);
        assert_eq!(
            later_driver.round(&[], &ended_at_head, later).unwrap(),
            None
        );
        assert!(accepting.puts.lock().unwrap().is_empty());
        assert!(
            spool.load(1).unwrap().is_none(),
            "dropped at the window's end"
        );
    }

    #[test]
    fn a_refused_entry_the_mailbox_does_not_hold_is_dropped() {
        let route = Route {
            refuse: Some(PutError::Refused("the key was rotated".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
        assert!(
            spool.load(1).unwrap().is_none(),
            "refused for good, so not held"
        );
    }

    #[test]
    fn a_refused_send_the_mailbox_already_holds_was_taken() {
        // The entry was taken before the Agent stopped and only the answer was lost. The
        // mailbox answers 409 now; the check finds the same entry, so it is cleared.
        let refusing = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut first = fresh(&refusing, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(
            first.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(),
            Some(1)
        );
        drop(first);
        let held_entry = spool.load(1).unwrap().unwrap();

        let answering_409 = Route {
            refuse: Some(PutError::Refused("the entry is already held".into())),
            holds: Mutex::new(Some(held_entry)),
            ..Route::default()
        };
        let mut restarted = fresh(&answering_409, &spool, &runner, &k, Duration::ZERO, t0);
        let later = t0 + Duration::from_secs(1);
        assert_eq!(restarted.round(&[], &end_far, later).unwrap(), Some(1));
        assert!(spool.load(1).unwrap().is_none(), "taken, so cleared");
    }

    #[test]
    fn a_held_entry_that_keeps_failing_does_not_stop_another_lease() {
        // Lease 1's entry is held and the mailbox keeps refusing it. Its resend waits, and when it
        // is due again it fails again; the round still serves lease 2.
        let refusing_one = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            refuse_only: Some(1),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut first = fresh(&refusing_one, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(
            first.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(),
            Some(1)
        );
        drop(first);

        let mut second = fresh(&refusing_one, &spool, &runner, &k, Duration::ZERO, t0);
        // Inside the round period, so the head is still fresh.
        let later = t0 + Duration::from_secs(30);
        let ready = [(TENANT_A, 1), (TENANT_B, 2)];
        assert_eq!(second.round(&ready, &end_far, later).unwrap(), Some(2));
        assert!(spool.load(1).unwrap().is_some(), "lease 1 is still held");
        assert_eq!(
            refusing_one.puts.lock().unwrap().len(),
            1,
            "only lease 2 was taken"
        );
        assert_eq!(
            refusing_one.attempts.load(Ordering::SeqCst),
            3,
            "1 first send, 1 resend, 1 lease 2"
        );
    }

    #[test]
    fn a_lease_that_keeps_waiting_does_not_starve_the_others() {
        // Three held entries. Leases 1 and 2 are refused every time; lease 3 would be taken. With
        // the head advancing every 30 seconds, the lowest-first order gives lease 3 no turn, while
        // the longest-waiting order sends it at the third step.
        let all_held = Route {
            refuse: Some(PutError::Later("the store is full".into())),
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut first = fresh(&all_held, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(
            first.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(),
            Some(1)
        );
        let at_1s = t0 + Duration::from_secs(1);
        assert_eq!(
            first.round(&[(TENANT_B, 2)], &end_far, at_1s).unwrap(),
            Some(2)
        );
        let at_2s = t0 + Duration::from_secs(2);
        assert_eq!(
            first.round(&[(TENANT_C, 3)], &end_far, at_2s).unwrap(),
            Some(3)
        );
        drop(first);

        let refusing_one_and_two = TwoRefused {
            refused: vec![1, 2],
        };
        let mut d = fresh(
            &refusing_one_and_two,
            &spool,
            &runner,
            &k,
            Duration::ZERO,
            t0,
        );
        let ready = [(TENANT_A, 1), (TENANT_B, 2), (TENANT_C, 3)];
        let mut taken_at = None;
        for step in 0..4u64 {
            let now = t0 + Duration::from_secs(30 * step);
            d.observe_head(12 + step, now);
            if d.round(&ready, &end_far, now).unwrap() == Some(3) {
                taken_at = Some(step);
                break;
            }
        }
        assert_eq!(
            taken_at,
            Some(2),
            "lease 3 is sent at the third step, not starved"
        );
        assert!(spool.load(3).unwrap().is_none());
        assert!(spool.load(1).unwrap().is_some() && spool.load(2).unwrap().is_some());
    }

    #[test]
    fn an_unreadable_held_entry_does_not_end_the_round() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        spool.store(1, b"damaged").unwrap();
        spool.broken.lock().unwrap().push(1);
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        assert_eq!(
            d.round(&[(TENANT_B, 2)], &end_far, t0).unwrap(),
            Some(2),
            "lease 2 is served although lease 1's file cannot be read"
        );
    }

    #[test]
    fn a_volume_that_cannot_fit_inline_spends_no_pass_and_no_interval() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::from_secs(3600), t0);
        runner.fits.store(false, Ordering::SeqCst);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), None);
        assert_eq!(runner.runs.load(Ordering::SeqCst), 0, "no pass ran");
        // The same instant, once the volume fits: the lease is served, so no interval was spent.
        runner.fits.store(true, Ordering::SeqCst);
        assert_eq!(d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap(), Some(1));
    }

    #[test]
    fn a_pass_for_another_lease_is_not_sent() {
        struct Wrong;
        impl PassRunner for Wrong {
            fn fits_inline(&self, _lease_id: u64) -> bool {
                true
            }

            fn run(&self, _lease: u64) -> Result<ReturnedPass, String> {
                Ok(ReturnedPass {
                    identity: Identity {
                        chain_genesis: GENESIS,
                        lease_id: 99,
                        snapshot_id: SNAP,
                        order_sequence: 3,
                    },
                    dek: DEK,
                    manifest: vec![1; 8],
                })
            }
        }
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Wrong;
        let k = key();
        let t0 = Instant::now();
        let mut d = Driver::start(
            true,
            Some(&route),
            &spool,
            &runner,
            &k,
            settings(Duration::ZERO),
            64 * 1024,
        )
        .unwrap();
        d.observe_head(10, t0);
        d.observe_head(11, t0);
        assert!(d.round(&[(TENANT_A, 1)], &end_far, t0).is_err());
        assert!(route.puts.lock().unwrap().is_empty());
    }

    #[test]
    fn tenants_take_turns_and_each_lease_is_served_in_its_turn() {
        let route = Route::default();
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        let ready = [(TENANT_A, 1), (TENANT_B, 2)];
        let order: Vec<_> = (0..3)
            .map(|_| d.round(&ready, &end_far, t0).unwrap())
            .collect();
        assert_eq!(order, vec![Some(1), Some(2), Some(1)]);
    }
}
