//! Which rounds challenge which node, and when a node's commitments are in
//! force (ADR-080 §3). Plain arithmetic, no storage.

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use frame_support::{Blake2_256, StorageHasher};
use scale_info::TypeInfo;

/// Written at every block by a runtime built with `fast-challenges`, and by no
/// other: the Agent and the validator built for that clock refuse a chain
/// without it.
pub const FAST_CHALLENGES_KEY: &[u8] = b":openinfra:fast-challenges";
/// Consecutive rounds that make one challenge window.
pub const WINDOW_ROUNDS: u64 = 3;
/// A node is challenged in one window out of this many, on average. 1 with
/// the test-only `fast-challenges` feature.
pub const CHALLENGE_ONE_IN: u64 = if cfg!(feature = "fast-challenges") {
    1
} else {
    12
};
/// Rounds in a day: 28,800 blocks of 100-block rounds. A multiple of
/// [`WINDOW_ROUNDS`], so a window never spans two days. 6 with the test-only
/// `fast-challenges` feature.
pub const DAY_ROUNDS: u64 = if cfg!(feature = "fast-challenges") {
    6
} else {
    288
};
/// Fewest submissions for a round to count for or against a day.
pub const MIN_SUBMISSIONS: u32 = 4;
/// A round passes above this score, in basis points, and fails below it.
pub const PASS_SCORE_BPS: u16 = 5_000;

const LABEL: &[u8; 27] = b"openinfra-storage-window-v1";

pub fn window_of(round: u64) -> u64 {
    round / WINDOW_ROUNDS
}

pub fn day_of(round: u64) -> u64 {
    round / DAY_ROUNDS
}

pub fn first_window(day: u64) -> u64 {
    window_of(day.saturating_mul(DAY_ROUNDS))
}

/// The first round of a window, whose seed decides who is challenged in it.
pub fn first_round(window: u64) -> u64 {
    window.saturating_mul(WINDOW_ROUNDS)
}

/// Whether `node` is challenged in `window`: the first 8 bytes, little endian,
/// of `blake2_256(label ++ node ++ window ++ seed)` are a multiple of
/// [`CHALLENGE_ONE_IN`]. Fields are SCALE encoded: the window is a u64.
pub fn is_drawn<AccountId: Encode>(node: &AccountId, window: u64, seed: &[u8; 32]) -> bool {
    let hash = Blake2_256::hash(&(LABEL, node, window, seed).encode());
    let mut head = [0_u8; 8];
    head.copy_from_slice(&hash[..8]);
    u64::from_le_bytes(head).is_multiple_of(CHALLENGE_ONE_IN)
}

/// How many commitments a node has, and when it had at least one in force: the
/// run of windows still open, and the one before it.
///
/// Closing a round asks about the round's window. A round closes at most three
/// rounds after its own, so that is the current window or the one before it.
/// Changes apply from the next window. Two runs are therefore enough: whatever
/// a third one covered ended before the previous window began.
#[derive(
    Clone,
    Copy,
    Debug,
    Decode,
    DecodeWithMemTracking,
    Default,
    Encode,
    Eq,
    MaxEncodedLen,
    PartialEq,
    TypeInfo,
)]
pub struct NodeCommitments {
    /// Records stored for this node, ended ones included until cleared.
    pub stored: u32,
    /// Those that have not been ended.
    pub active: u32,
    /// First window of the run still open, if `active` is not zero.
    pub since: Option<u64>,
    /// The run before it: first window, and the first one after it.
    pub before: Option<(u64, u64)>,
}

impl NodeCommitments {
    /// One more active commitment, in force from window `from`.
    pub fn start(&mut self, from: u64) {
        self.active = self.active.saturating_add(1);
        if self.since.is_none() {
            self.since = Some(match self.before {
                // No window without a commitment between the two runs.
                Some((first, until)) if until >= from => {
                    self.before = None;
                    first
                }
                _ => from,
            });
        }
    }

    /// One active commitment less, no longer in force from window `until`.
    pub fn end(&mut self, until: u64) {
        self.active = self.active.saturating_sub(1);
        if self.active == 0 {
            if let Some(first) = self.since.take() {
                if first < until {
                    self.before = Some((first, until));
                }
            }
        }
    }

    /// Exact for the current window and the one before it, and only for them.
    pub fn in_force(&self, window: u64) -> bool {
        self.since.is_some_and(|first| first <= window)
            || self
                .before
                .is_some_and(|(first, until)| first <= window && window < until)
    }
}

/// The rounds of one day a node was challenged in, and what they came to. A
/// round's bit is at `round % DAY_ROUNDS`, a window's at the same place among
/// the day's windows, the lowest bit of the first byte first.
#[derive(
    Clone,
    Copy,
    Debug,
    Decode,
    DecodeWithMemTracking,
    Encode,
    Eq,
    MaxEncodedLen,
    PartialEq,
    TypeInfo,
)]
pub struct DayRecord {
    pub passed: [u8; 36],
    pub failed: [u8; 36],
    /// Rounds under dispute: neither passed nor failed until it is settled.
    pub disputed: [u8; 36],
    /// Windows in which the node was challenged and a round closed.
    pub challenged: [u8; 12],
}

// One bit per round, and one per window.
const _: () = assert!(
    DAY_ROUNDS <= 36 * 8
        && DAY_ROUNDS.is_multiple_of(WINDOW_ROUNDS)
        && DAY_ROUNDS / WINDOW_ROUNDS <= 12 * 8
);

impl Default for DayRecord {
    fn default() -> Self {
        Self {
            passed: [0; 36],
            failed: [0; 36],
            disputed: [0; 36],
            challenged: [0; 12],
        }
    }
}

fn has(bits: &[u8], index: u64) -> bool {
    bits.get((index / 8) as usize)
        .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
}

fn set(bits: &mut [u8], index: u64, on: bool) {
    if let Some(byte) = bits.get_mut((index / 8) as usize) {
        let mask = 1 << (index % 8);
        *byte = if on { *byte | mask } else { *byte & !mask };
    }
}

impl DayRecord {
    pub fn is_challenged(&self, round: u64) -> bool {
        has(&self.challenged, window_of(round % DAY_ROUNDS))
    }

    pub fn has_passed(&self, round: u64) -> bool {
        has(&self.passed, round % DAY_ROUNDS)
    }

    pub fn has_failed(&self, round: u64) -> bool {
        has(&self.failed, round % DAY_ROUNDS)
    }

    pub fn is_disputed(&self, round: u64) -> bool {
        has(&self.disputed, round % DAY_ROUNDS)
    }

    /// A challenge round closed. Too few submissions, or a score of exactly
    /// [`PASS_SCORE_BPS`], count for nothing.
    pub fn close(&mut self, round: u64, score_bps: u16, submissions: u32) {
        let index = round % DAY_ROUNDS;
        set(&mut self.challenged, window_of(index), true);
        if submissions >= MIN_SUBMISSIONS {
            self.judge(index, score_bps);
        }
    }

    pub fn dispute(&mut self, round: u64) {
        set(&mut self.disputed, round % DAY_ROUNDS, true);
    }

    /// The dispute is over. An overturned round is judged again on the score
    /// the ruling gave it, and counts for nothing without one; its window stays
    /// a challenge window.
    pub fn settle(&mut self, round: u64, overturned: bool, corrected_score_bps: Option<u16>) {
        let index = round % DAY_ROUNDS;
        set(&mut self.disputed, index, false);
        if overturned {
            self.judge(index, corrected_score_bps.unwrap_or(PASS_SCORE_BPS));
        }
    }

    fn judge(&mut self, index: u64, score_bps: u16) {
        set(&mut self.passed, index, score_bps > PASS_SCORE_BPS);
        set(&mut self.failed, index, score_bps < PASS_SCORE_BPS);
    }
}
