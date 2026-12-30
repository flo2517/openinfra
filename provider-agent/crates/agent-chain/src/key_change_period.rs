//! ADR-044 Amendment 10: how long a delivery applied under a replaced key stays valid.
//!
//! A replaced key keeps its applied deliveries for a period that ends at 24 hours or 28,800 finalized
//! blocks from the first sight of the change, whichever comes first. The period is written to disk
//! before it is used, so a restart never extends it. Wall time only moves forward here: a clock set
//! back does not extend a period, because the latest time seen is kept. Only a digest recorded before
//! the change is accepted under the old key; any other frame of that key is refused at once.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The wall-clock length of the period, in seconds.
pub const PERIOD_SECONDS: u64 = 24 * 60 * 60;
/// The finalized-block length of the period.
pub const PERIOD_BLOCKS: u64 = 28_800;
/// The test override of the wall-clock period, in seconds. It may only shorten the period: a value that is not a
/// positive whole number, or one of PERIOD_SECONDS or more, is ignored, and the Agent says so at each start.
pub const TEST_PERIOD_ENV: &str = "OPENINFRA_KEY_CHANGE_TEST_PERIOD_SECONDS";

/// The wall-clock period in use: PERIOD_SECONDS, or the shorter test period when TEST_PERIOD_ENV is set.
pub fn period_seconds() -> u64 {
    static PERIOD: OnceLock<u64> = OnceLock::new();
    *PERIOD.get_or_init(|| period_from(std::env::var(TEST_PERIOD_ENV).ok().as_deref()))
}

/// The period a raw override gives. Only a shorter period is used.
pub fn period_from(raw: Option<&str>) -> u64 {
    match raw.map(str::trim).map(str::parse::<u64>) {
        Some(Ok(seconds)) if (1..PERIOD_SECONDS).contains(&seconds) => seconds,
        _ => PERIOD_SECONDS,
    }
}

/// The notice the Agent prints at each start while TEST_PERIOD_ENV is set; None when it is not set.
pub fn period_override_notice() -> Option<String> {
    let raw = std::env::var(TEST_PERIOD_ENV).ok()?;
    let used = period_from(Some(&raw));
    Some(if used == PERIOD_SECONDS {
        format!("{TEST_PERIOD_ENV}={raw} is not a shorter period and is ignored: a replaced key keeps its deliveries for 24 hours")
    } else {
        format!("{TEST_PERIOD_ENV} is set: a replaced key keeps its deliveries for {used} seconds, not 24 hours. Never set this on a network with customers")
    })
}

/// One replaced key of one account, with the digests of the deliveries it applied before the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyChange {
    pub account: [u8; 32],
    pub old_key: [u8; 32],
    /// The finalized block at which the change was first seen.
    pub changed_at_block: u64,
    /// The wall time at which the change was first seen, written to disk before it is used.
    pub first_seen_unix: u64,
    /// The latest wall time seen. It never goes back, so a clock set back does not extend the period.
    pub high_water_unix: u64,
    /// Digests of the deliveries applied under `old_key` before the change.
    pub applied: BTreeSet<[u8; 32]>,
    /// Whether the end of the period has been written to the log, so a restart does not write it again.
    #[serde(default)]
    pub closed_logged: bool,
}

/// Whether the period still holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Period {
    Open,
    Closed,
}

impl KeyChange {
    /// A change first seen at `head_block` and `now_unix`.
    pub fn first_seen(
        account: [u8; 32],
        old_key: [u8; 32],
        head_block: u64,
        now_unix: u64,
    ) -> Self {
        Self {
            account,
            old_key,
            changed_at_block: head_block,
            first_seen_unix: now_unix,
            high_water_unix: now_unix,
            applied: BTreeSet::new(),
            closed_logged: false,
        }
    }

    /// The period at `now_unix` and the finalized `head_block`. Moves the high-water mark forward only.
    pub fn observe(&mut self, now_unix: u64, head_block: u64) -> Period {
        self.high_water_unix = self.high_water_unix.max(now_unix);
        let by_time = self.high_water_unix < self.first_seen_unix.saturating_add(period_seconds());
        let by_blocks = head_block < self.changed_at_block.saturating_add(PERIOD_BLOCKS);
        if by_time && by_blocks {
            Period::Open
        } else {
            Period::Closed
        }
    }

    /// Whether a frame with this digest may still be applied under the old key.
    pub fn may_apply(&mut self, now_unix: u64, head_block: u64, digest: &[u8; 32]) -> bool {
        self.observe(now_unix, head_block) == Period::Open && self.applied.contains(digest)
    }

    /// Records a delivery applied under the old key before the change.
    pub fn record_applied(&mut self, digest: [u8; 32]) {
        self.applied.insert(digest);
    }

    /// Writes the record to `path` (a temporary file, synced, then renamed).
    pub fn persist(&self, path: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        crate::observation_chain::write_atomic(path, &bytes).map_err(|e| e.to_string())
    }

    /// Reads the record at `path`; `Ok(None)` when there is none.
    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| e.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }
}

/// The SHA-256 digest of a delivery's bytes, as recorded.
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: [u8; 32] = [0x22; 32];
    const OLD: [u8; 32] = [0x11; 32];
    const T0: u64 = 1_000_000;

    fn change() -> KeyChange {
        KeyChange::first_seen(ACCOUNT, OLD, 500, T0)
    }

    #[test]
    fn the_period_is_open_at_the_change_and_closes_after_24_hours() {
        let mut c = change();
        assert_eq!(c.observe(T0, 500), Period::Open);
        assert_eq!(c.observe(T0 + PERIOD_SECONDS - 1, 500), Period::Open);
        assert_eq!(c.observe(T0 + PERIOD_SECONDS, 500), Period::Closed);
    }

    #[test]
    fn the_period_closes_at_28800_blocks_even_within_the_day() {
        let mut c = change();
        assert_eq!(c.observe(T0 + 60, 500 + PERIOD_BLOCKS - 1), Period::Open);
        assert_eq!(c.observe(T0 + 60, 500 + PERIOD_BLOCKS), Period::Closed);
    }

    #[test]
    fn a_clock_set_back_does_not_extend_the_period() {
        let mut c = change();
        assert_eq!(c.observe(T0 + PERIOD_SECONDS, 500), Period::Closed);
        assert_eq!(c.observe(T0, 500), Period::Closed);
        assert_eq!(c.high_water_unix, T0 + PERIOD_SECONDS);
    }

    #[test]
    fn only_a_digest_recorded_before_the_change_is_accepted_under_the_old_key() {
        let mut c = change();
        let known = digest(b"layers part applied before the change");
        c.record_applied(known);
        assert!(c.may_apply(T0 + 1, 501, &known));
        assert!(!c.may_apply(T0 + 1, 501, &digest(b"another frame of the old key")));
    }

    #[test]
    fn a_recorded_digest_is_refused_once_the_period_has_closed() {
        let mut c = change();
        let known = digest(b"applied");
        c.record_applied(known);
        assert!(!c.may_apply(T0 + PERIOD_SECONDS, 501, &known));
    }

    #[test]
    fn a_restart_keeps_the_period_it_had() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key-change.json");
        let mut c = change();
        let known = digest(b"applied");
        c.record_applied(known);
        c.persist(&path).unwrap();
        // The restart comes a day later: the loaded record still ends at the first sight plus 24 hours.
        let mut again = KeyChange::load(&path).unwrap().expect("record on disk");
        assert_eq!(again.first_seen_unix, T0);
        assert!(!again.may_apply(T0 + PERIOD_SECONDS, 501, &known));
    }

    #[test]
    fn no_record_on_disk_is_none_and_a_damaged_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key-change.json");
        assert_eq!(KeyChange::load(&path).unwrap(), None);
        std::fs::write(&path, b"{not json").unwrap();
        assert!(KeyChange::load(&path).is_err());
    }
}

#[cfg(test)]
mod override_tests {
    use super::*;

    // The override can only shorten the period. Anything else is the 24 hours.
    #[test]
    fn the_test_period_only_shortens_the_period() {
        assert_eq!(period_from(None), PERIOD_SECONDS);
        assert_eq!(period_from(Some("120")), 120);
        assert_eq!(period_from(Some(" 120 ")), 120);
        assert_eq!(period_from(Some("0")), PERIOD_SECONDS);
        assert_eq!(period_from(Some("-5")), PERIOD_SECONDS);
        assert_eq!(period_from(Some("abc")), PERIOD_SECONDS);
        assert_eq!(period_from(Some("86400")), PERIOD_SECONDS);
        assert_eq!(period_from(Some("999999")), PERIOD_SECONDS);
    }
}
