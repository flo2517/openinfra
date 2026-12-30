//! ADR-044 Amendment 10: the key in force of each account the Agent reads, and the deliveries applied under
//! it. One small JSON file per account in a folder of the Agent's state.
//!
//! The first key seen for an account is taken as its key in force; no change is recorded for it. A frame
//! applied before this store existed has no record, so once the key has changed, that frame is refused
//! under the old key (fail closed). When the key in force changes, the digests applied under the previous
//! key become that change's record, and its period runs from the first sight of the change (see
//! [`crate::key_change_period`]). If the chain gives the block of the change, a later version may use it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::key_change_period::{self, KeyChange, Period};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AccountRecord {
    /// The key in force as last seen. Empty means no key has been seen yet.
    current_key: Option<[u8; 32]>,
    /// Digests of the deliveries applied under `current_key`.
    applied_under_current: BTreeSet<[u8; 32]>,
    /// Replaced keys, each with its period and its applied digests.
    changes: Vec<KeyChange>,
}

/// The store, in one folder. Each account's record is written before its change is used.
#[derive(Debug, Clone)]
pub struct KeyChangeStore {
    dir: PathBuf,
}

impl KeyChangeStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, account: &[u8; 32]) -> PathBuf {
        let name: String = account.iter().map(|b| format!("{b:02x}")).collect();
        self.dir.join(format!("{name}.json"))
    }

    fn load(&self, account: &[u8; 32]) -> Result<AccountRecord, String> {
        match std::fs::read(self.path(account)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(AccountRecord::default())
            }
            Err(error) => Err(error.to_string()),
        }
    }

    fn save(&self, account: &[u8; 32], record: &AccountRecord) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let bytes = serde_json::to_vec(record).map_err(|e| e.to_string())?;
        crate::observation_chain::write_atomic(&self.path(account), &bytes)
            .map_err(|e| e.to_string())
    }

    /// Takes the key in force of `account` as read now. A different key from the last one seen starts a
    /// change, whose record takes the digests applied under the old key. Returns the changes whose period
    /// is still open at `head` and `now`; their high-water marks are saved.
    pub fn observe(
        &self,
        account: &[u8; 32],
        key_in_force: &[u8; 32],
        head: u64,
        now: u64,
    ) -> Result<Vec<KeyChange>, String> {
        let mut record = self.load(account)?;
        let mut dirty = false;
        match record.current_key {
            None => {
                record.current_key = Some(*key_in_force);
                dirty = true;
            }
            Some(current) if current != *key_in_force => {
                let mut change = KeyChange::first_seen(*account, current, head, now);
                change.applied = std::mem::take(&mut record.applied_under_current);
                record.changes.push(change);
                record.current_key = Some(*key_in_force);
                dirty = true;
            }
            Some(_) => {}
        }
        let mut open = Vec::new();
        for change in &mut record.changes {
            let before = change.high_water_unix;
            if change.observe(now, head) == Period::Open {
                open.push(change.clone());
            }
            dirty |= change.high_water_unix != before;
        }
        if dirty {
            self.save(account, &record)?;
        }
        Ok(open)
    }

    /// Records a delivery applied under the key in force, before it is used.
    pub fn record_applied(
        &self,
        account: &[u8; 32],
        key_in_force: &[u8; 32],
        frame: &[u8],
    ) -> Result<(), String> {
        let mut record = self.load(account)?;
        if record.current_key != Some(*key_in_force) {
            return Err("the key in force moved while the delivery was read".into());
        }
        if record
            .applied_under_current
            .insert(key_in_force_digest(frame))
        {
            self.save(account, &record)?;
        }
        Ok(())
    }
}

fn key_in_force_digest(frame: &[u8]) -> [u8; 32] {
    key_change_period::digest(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: [u8; 32] = [0x22; 32];
    const OLD: [u8; 32] = [0x11; 32];
    const NEW: [u8; 32] = [0x99; 32];
    const T0: u64 = 1_000_000;

    #[test]
    fn the_first_key_seen_is_not_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        assert!(store.observe(&ACCOUNT, &OLD, 500, T0).unwrap().is_empty());
        assert!(store
            .observe(&ACCOUNT, &OLD, 501, T0 + 1)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_change_keeps_the_digests_applied_under_the_old_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        store.observe(&ACCOUNT, &OLD, 500, T0).unwrap();
        store
            .record_applied(&ACCOUNT, &OLD, b"layers part")
            .unwrap();
        let open = store.observe(&ACCOUNT, &NEW, 510, T0 + 5).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].old_key, OLD);
        assert!(open[0]
            .applied
            .contains(&key_change_period::digest(b"layers part")));
    }

    #[test]
    fn a_frame_applied_before_the_store_existed_has_no_record() {
        // The first sight is already the new key: nothing was recorded under the old one.
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        store.observe(&ACCOUNT, &NEW, 510, T0).unwrap();
        assert!(store
            .observe(&ACCOUNT, &NEW, 511, T0 + 1)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn the_record_survives_a_restart_and_the_period_does_not_restart_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        store.observe(&ACCOUNT, &OLD, 500, T0).unwrap();
        store.record_applied(&ACCOUNT, &OLD, b"log grant").unwrap();
        store.observe(&ACCOUNT, &NEW, 510, T0).unwrap();
        // A restart a day later: the same store reads the change, whose period has ended.
        let restarted = KeyChangeStore::new(dir.path());
        let later = T0 + key_change_period::PERIOD_SECONDS;
        assert!(restarted
            .observe(&ACCOUNT, &NEW, 511, later)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_digest_applied_under_the_new_key_is_not_an_old_key_record() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        store.observe(&ACCOUNT, &OLD, 500, T0).unwrap();
        store.observe(&ACCOUNT, &NEW, 510, T0).unwrap();
        store.record_applied(&ACCOUNT, &NEW, b"fresh").unwrap();
        let open = store.observe(&ACCOUNT, &NEW, 511, T0 + 1).unwrap();
        assert_eq!(open.len(), 1);
        assert!(!open[0]
            .applied
            .contains(&key_change_period::digest(b"fresh")));
    }

    #[test]
    fn recording_under_a_key_that_is_not_in_force_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        store.observe(&ACCOUNT, &OLD, 500, T0).unwrap();
        assert!(store.record_applied(&ACCOUNT, &NEW, b"x").is_err());
    }
}
