//! The pieces of the snapshot order loop that do not touch Docker, the mailbox or the
//! chain (ADR-057). Off by default: nothing in the Agent calls
//! this module yet. The loop's wiring (lease discovery, the chain facts, the pause
//! runtime) comes in a later change, and its rules are fixed here first:
//!
//! - A head is fresh while its number advanced within one round period; a stale
//!   head starts no pass ([`HeadTracker`]).
//! - One pass at a time, and a fair turn between leases ([`FairQueue`]).
//! - A stop, or a lease that has ended, wins over a running pass
//!   ([`StopSignal`], [`pass_may_continue`]).
//! - Sealed chunks go to a private folder counted against the Agent's disk
//!   ([`FolderSink`]); the folder is emptied at every start ([`clear_spool`]).
//! - A named size limit, at most the archive's total limit. The sizes are summed
//!   before the pause and counted again while copying ([`check_before_pause`],
//!   [`CopyBudget`]).

use crate::archive::{ArchiveError, MAX_TOTAL};
use crate::seal::{ChunkInfo, ChunkSink};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The default round period.
pub const DEFAULT_ROUND_PERIOD: Duration = Duration::from_secs(60);
/// The default interval between two accepted orders of one lease.
pub const DEFAULT_MIN_ORDER_INTERVAL: Duration = Duration::from_secs(3600);
/// The default size limit of one snapshot: 1 GiB, never above `MAX_TOTAL`.
pub const DEFAULT_SIZE_LIMIT: u64 = 1 << 30;

/// The named settings of the loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopSettings {
    pub round_period: Duration,
    pub min_order_interval: Duration,
    pub size_limit: u64,
}

impl Default for LoopSettings {
    fn default() -> Self {
        Self {
            round_period: DEFAULT_ROUND_PERIOD,
            min_order_interval: DEFAULT_MIN_ORDER_INTERVAL,
            size_limit: DEFAULT_SIZE_LIMIT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SettingsError {
    #[error("the round period must be longer than zero")]
    RoundPeriod,
    #[error("the size limit must be above zero and at most {MAX_TOTAL} bytes")]
    SizeLimit,
}

impl LoopSettings {
    /// Refuses settings the loop cannot run with.
    pub fn checked(self) -> Result<Self, SettingsError> {
        if self.round_period.is_zero() {
            return Err(SettingsError::RoundPeriod);
        }
        if self.size_limit == 0 || self.size_limit > MAX_TOTAL {
            return Err(SettingsError::SizeLimit);
        }
        Ok(self)
    }
}

/// The head is judged by when its number last advanced, not by when it was read.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HeadTracker {
    number: Option<u64>,
    advanced_at: Option<Instant>,
}

impl HeadTracker {
    /// Records a finalized head read. A number above the one held advances it; the
    /// same number or a lower one changes nothing.
    pub fn observe(&mut self, number: u64, now: Instant) {
        match self.number {
            Some(held) if number <= held => {}
            _ => {
                self.number = Some(number);
                self.advanced_at = Some(now);
            }
        }
    }

    /// Whether the head is fresh: its number advanced within `round_period` of `now`.
    /// A head never seen is not fresh.
    pub fn is_fresh(&self, now: Instant, round_period: Duration) -> bool {
        self.advanced_at
            .is_some_and(|at| now.saturating_duration_since(at) <= round_period)
    }
}

/// A fair turn between leases. Each call takes the next ready lease after the one
/// served last, in lease id order, wrapping around.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FairQueue {
    last: Option<u64>,
}

impl FairQueue {
    /// The lease to serve next among `ready`, or `None` when none is ready.
    pub fn next(&mut self, ready: &[u64]) -> Option<u64> {
        let ids: BTreeSet<u64> = ready.iter().copied().collect();
        let pick = match self.last {
            Some(last) => ids
                .range(last.saturating_add(1)..)
                .next()
                .or_else(|| ids.iter().next())
                .copied(),
            None => ids.iter().next().copied(),
        };
        if let Some(id) = pick {
            self.last = Some(id);
        }
        pick
    }
}

/// The time of each lease's last accepted order, against the minimum interval.
#[derive(Debug, Default)]
pub struct OrderIntervals {
    last: HashMap<u64, Instant>,
}

impl OrderIntervals {
    /// Whether a lease may take a new order at `now`: none yet, or `min_interval` has
    /// passed since its last one.
    pub fn may_order(&self, lease_id: u64, now: Instant, min_interval: Duration) -> bool {
        self.last
            .get(&lease_id)
            .is_none_or(|at| now.saturating_duration_since(*at) >= min_interval)
    }

    pub fn record(&mut self, lease_id: u64, now: Instant) {
        self.last.insert(lease_id, now);
    }
}

/// A stop request. Shared by the loop and whatever asks it to stop.
#[derive(Debug, Default, Clone)]
pub struct StopSignal(Arc<AtomicBool>);

impl StopSignal {
    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn stopped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// A running pass checks this at each of its checkpoints. A stop, or a lease that
/// has ended (the finalized head reached its end), ends the pass.
pub fn pass_may_continue(stop: &StopSignal, finalized_head: u64, lease_end: u64) -> bool {
    !stop.stopped() && finalized_head < lease_end
}

/// The snapshot would be larger than the limit. The message names the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the snapshot is {total} bytes, above the size limit of {limit} bytes; it is refused")]
pub struct OverLimit {
    pub total: u64,
    pub limit: u64,
}

/// Before the pause: the sizes of the files are summed and refused above the limit.
pub fn check_before_pause(
    file_sizes: impl IntoIterator<Item = u64>,
    limit: u64,
) -> Result<u64, OverLimit> {
    let mut total: u64 = 0;
    for size in file_sizes {
        total = total.checked_add(size).ok_or(OverLimit {
            total: u64::MAX,
            limit,
        })?;
    }
    if total > limit {
        return Err(OverLimit { total, limit });
    }
    Ok(total)
}

/// While copying: the bytes copied so far are counted against the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyBudget {
    limit: u64,
    used: u64,
}

impl CopyBudget {
    pub fn new(limit: u64) -> Self {
        Self { limit, used: 0 }
    }

    /// Counts `bytes` more. Refused, with nothing counted, when the total would pass the limit.
    pub fn add(&mut self, bytes: u64) -> Result<(), OverLimit> {
        let total = self.used.checked_add(bytes).ok_or(OverLimit {
            total: u64::MAX,
            limit: self.limit,
        })?;
        if total > self.limit {
            return Err(OverLimit {
                total,
                limit: self.limit,
            });
        }
        self.used = total;
        Ok(())
    }

    pub fn used(&self) -> u64 {
        self.used
    }
}

/// Writes each sealed chunk to a file in a private folder. Every chunk counts
/// against the copy budget before it is written; a chunk over the limit is not written.
pub struct FolderSink<'a> {
    dir: PathBuf,
    budget: &'a mut CopyBudget,
}

impl<'a> FolderSink<'a> {
    pub fn new(dir: PathBuf, budget: &'a mut CopyBudget) -> Self {
        Self { dir, budget }
    }

    fn chunk_path(&self, index: u32) -> PathBuf {
        self.dir.join(format!("chunk-{index:010}.sealed"))
    }
}

impl ChunkSink for FolderSink<'_> {
    fn chunk(&mut self, info: ChunkInfo, ciphertext: &[u8]) -> Result<(), ArchiveError> {
        self.budget
            .add(ciphertext.len() as u64)
            .map_err(|_| ArchiveError::TooLarge)?;
        fs::write(self.chunk_path(info.index), ciphertext)?;
        Ok(())
    }
}

/// Empties the private folder at a start. Only its files are removed; the folder
/// stays. A folder that does not exist yet is created.
pub fn clear_spool(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch folder that is removed when the test ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("order-loop-{tag}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn default_settings_are_valid_and_the_size_limit_is_a_gibibyte() {
        let s = LoopSettings::default().checked().expect("valid");
        assert_eq!(s.size_limit, 1 << 30);
        assert_eq!(s.round_period, Duration::from_secs(60));
        assert_eq!(s.min_order_interval, Duration::from_secs(3600));
    }

    #[test]
    fn settings_outside_their_bounds_are_refused() {
        let zero_round = LoopSettings {
            round_period: Duration::ZERO,
            ..LoopSettings::default()
        };
        assert_eq!(zero_round.checked(), Err(SettingsError::RoundPeriod));
        for size in [0, MAX_TOTAL + 1] {
            let s = LoopSettings {
                size_limit: size,
                ..LoopSettings::default()
            };
            assert_eq!(s.checked(), Err(SettingsError::SizeLimit));
        }
        let at_max = LoopSettings {
            size_limit: MAX_TOTAL,
            ..LoopSettings::default()
        };
        assert!(at_max.checked().is_ok());
    }

    #[test]
    fn a_head_is_judged_by_when_its_number_last_advanced() {
        let base = Instant::now();
        let mut head = HeadTracker::default();
        assert!(!head.is_fresh(base, Duration::from_secs(60)), "never seen");
        head.observe(100, at(base, 0));
        assert!(head.is_fresh(at(base, 60), Duration::from_secs(60)));
        // Read again with the same number: the advance time does not move.
        head.observe(100, at(base, 50));
        assert!(!head.is_fresh(at(base, 61), Duration::from_secs(60)));
        // A lower number changes nothing; a higher one is fresh again.
        head.observe(99, at(base, 62));
        assert!(!head.is_fresh(at(base, 63), Duration::from_secs(60)));
        head.observe(101, at(base, 64));
        assert!(head.is_fresh(at(base, 65), Duration::from_secs(60)));
    }

    #[test]
    fn the_fair_queue_turns_between_ready_leases_and_wraps() {
        let mut q = FairQueue::default();
        assert_eq!(q.next(&[]), None);
        assert_eq!(q.next(&[7, 3, 9]), Some(3));
        assert_eq!(q.next(&[7, 3, 9]), Some(7));
        assert_eq!(q.next(&[7, 3, 9]), Some(9));
        assert_eq!(q.next(&[7, 3, 9]), Some(3), "wraps to the first");
        // A lease that is not ready is skipped; duplicates count once.
        assert_eq!(q.next(&[3, 3, 9]), Some(9));
        assert_eq!(q.next(&[3, 9]), Some(3));
    }

    #[test]
    fn a_lease_waits_out_the_minimum_interval_between_orders() {
        let base = Instant::now();
        let mut intervals = OrderIntervals::default();
        let hour = Duration::from_secs(3600);
        assert!(intervals.may_order(5, base, hour));
        intervals.record(5, base);
        assert!(!intervals.may_order(5, at(base, 3599), hour));
        assert!(intervals.may_order(5, at(base, 3600), hour));
        assert!(
            intervals.may_order(6, at(base, 1), hour),
            "other leases are not held"
        );
    }

    #[test]
    fn a_stop_or_a_lease_end_ends_a_pass_at_its_next_checkpoint() {
        let stop = StopSignal::default();
        assert!(pass_may_continue(&stop, 10, 20));
        assert!(!pass_may_continue(&stop, 20, 20), "the lease has ended");
        stop.stop();
        assert!(!pass_may_continue(&stop, 10, 20), "a stop wins");
        assert!(!pass_may_continue(&stop.clone(), 10, 20));
    }

    #[test]
    fn the_sizes_are_summed_before_the_pause_and_refused_with_the_limit() {
        assert_eq!(check_before_pause([10, 20, 30], 60), Ok(60));
        assert_eq!(
            check_before_pause([10, 20, 31], 60),
            Err(OverLimit {
                total: 61,
                limit: 60
            })
        );
        let message = check_before_pause([u64::MAX, 1], 60)
            .unwrap_err()
            .to_string();
        assert!(
            message.contains("60 bytes"),
            "the message names the limit: {message}"
        );
    }

    #[test]
    fn the_copy_budget_counts_up_to_the_limit_and_no_further() {
        let mut budget = CopyBudget::new(10);
        assert_eq!(budget.add(4), Ok(()));
        assert_eq!(budget.add(6), Ok(()), "exactly the limit is allowed");
        assert_eq!(
            budget.add(1),
            Err(OverLimit {
                total: 11,
                limit: 10
            })
        );
        assert_eq!(budget.used(), 10, "a refused add counts nothing");
        assert!(budget.add(u64::MAX).is_err());
    }

    #[test]
    fn the_folder_sink_writes_chunks_and_refuses_one_over_the_budget() {
        let dir = Scratch::new("sink");
        let spool = dir.0.join("spool");
        clear_spool(&spool).expect("create");
        let mut budget = CopyBudget::new(8);
        {
            let mut sink = FolderSink::new(spool.clone(), &mut budget);
            let info = |index| ChunkInfo {
                index,
                digest: [0; 32],
                len: 5,
            };
            sink.chunk(info(0), &[1, 2, 3, 4, 5]).expect("first chunk");
            assert!(matches!(
                sink.chunk(info(1), &[6, 7, 8, 9, 10]),
                Err(ArchiveError::TooLarge)
            ));
        }
        assert_eq!(budget.used(), 5);
        let files: Vec<_> = fs::read_dir(&spool)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1, "the refused chunk was not written");
        assert_eq!(fs::read(&files[0]).unwrap(), vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn a_start_empties_the_spool_and_keeps_the_folder() {
        let dir = Scratch::new("start");
        let spool = dir.0.join("spool");
        fs::create_dir_all(spool.join("nested")).unwrap();
        fs::write(spool.join("left-over.sealed"), b"old").unwrap();
        clear_spool(&spool).expect("clear");
        assert!(spool.is_dir());
        assert_eq!(fs::read_dir(&spool).unwrap().count(), 0);
    }
}
