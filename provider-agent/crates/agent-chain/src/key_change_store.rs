//! ADR-044 Amendment 10: the key in force of each account the Agent reads, and the deliveries applied under
//! it. One small JSON file per account in a folder of the Agent's state.
//!
//! The first key seen for an account is taken as its key in force; no change is recorded for it. A frame
//! applied before this store existed has no record, so once the key has changed, that frame is refused
//! under the old key (fail closed). When the key in force changes, the digests applied under the previous
//! key become that change's record, and its period runs from the first sight of the change (see
//! [`crate::key_change_period`]). If the chain gives the block of the change, a later version may use it.
//!
//! The chain never gives a replaced key back to an account. So a read that shows one comes from an older
//! head than the last read, and is an error: taken as a change, it would start a second period for that key.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use serde::{Deserialize, Serialize};
use tracing::info;

use crate::key_change_period::{self, KeyChange, Period, PERIOD_BLOCKS};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AccountRecord {
    /// The key in force as last seen. Empty means no key has been seen yet.
    current_key: Option<[u8; 32]>,
    /// Digests of the deliveries applied under `current_key`, at most [`APPLIED_LIMIT`]. The ones
    /// used last come last.
    applied_under_current: Vec<[u8; 32]>,
    /// Replaced keys, each with its period and, while that is open, its applied digests.
    changes: Vec<KeyChange>,
}

/// The most deliveries remembered per account. A new one takes the place of the one used longest ago.
const APPLIED_LIMIT: usize = 1_024;

/// Whether a key may still sign what it signed, as seen at a finalized head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The key is the key in force: nothing ends.
    Current,
    /// A replaced key within its period: the period ends at `end_block` (finalized) or `end_unix`, whichever
    /// comes first.
    Open { end_block: u64, end_unix: u64 },
    /// No period is open for this key: it may sign nothing more here.
    Closed,
}

/// One lock per folder, shared by every handle on it, so a read and a write of one account never interleave.
fn folder_lock(dir: &std::path::Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    Arc::clone(
        map.entry(dir.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

/// The store, in one folder. Each account's record is written before its change is used.
#[derive(Debug, Clone)]
pub struct KeyChangeStore {
    dir: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl KeyChangeStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        let lock = folder_lock(&dir);
        Self { dir, lock }
    }

    fn guard(&self) -> MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The standing of `signer` for `account`, as the key in force and the finalized `head` show it now. A
    /// key that is not the key in force needs an open period. With no head that is not known: an error.
    pub fn standing(
        &self,
        account: &[u8; 32],
        key_in_force: &[u8; 32],
        signer: &[u8; 32],
        head: Option<u64>,
        now: u64,
    ) -> Result<Standing, String> {
        if signer == key_in_force {
            return Ok(Standing::Current);
        }
        let Some(head) = head else {
            return Err("the finalized head cannot be read".into());
        };
        let open = self.observe(account, key_in_force, head, now)?;
        Ok(match open.iter().find(|change| change.old_key == *signer) {
            Some(change) => Standing::Open {
                end_block: change.changed_at_block.saturating_add(PERIOD_BLOCKS),
                end_unix: change
                    .first_seen_unix
                    .saturating_add(key_change_period::period_seconds()),
            },
            None => Standing::Closed,
        })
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
    /// is still open at `head` and `now`; their high-water marks are saved, and the digests of the closed
    /// ones are dropped.
    pub fn observe(
        &self,
        account: &[u8; 32],
        key_in_force: &[u8; 32],
        head: u64,
        now: u64,
    ) -> Result<Vec<KeyChange>, String> {
        let _guard = self.guard();
        let mut record = self.load(account)?;
        let mut dirty = false;
        if record.changes.iter().any(|c| c.old_key == *key_in_force) {
            return Err("the key read was already replaced: it comes from an older head".into());
        }
        match record.current_key {
            None => {
                record.current_key = Some(*key_in_force);
                dirty = true;
            }
            Some(current) if current != *key_in_force => {
                let mut change = KeyChange::first_seen(*account, current, head, now);
                change.applied = std::mem::take(&mut record.applied_under_current)
                    .into_iter()
                    .collect();
                info!(
                    account = %hex_of(account),
                    old_key = %hex_of(&current),
                    changed_at_block = head,
                    period_seconds = key_change_period::period_seconds(),
                    period_blocks = PERIOD_BLOCKS,
                    "key change period started: the replaced key keeps its deliveries until the period ends"
                );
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
            } else {
                if !change.applied.is_empty() {
                    change.applied.clear();
                    dirty = true;
                }
                if !change.closed_logged {
                    change.closed_logged = true;
                    dirty = true;
                    info!(
                        account = %hex_of(account),
                        old_key = %hex_of(&change.old_key),
                        "key change period ended: the replaced key no longer signs anything here"
                    );
                }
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
        let _guard = self.guard();
        let mut record = self.load(account)?;
        if record.current_key != Some(*key_in_force) {
            return Err("the key in force moved while the delivery was read".into());
        }
        let digest = key_in_force_digest(frame);
        let applied = &mut record.applied_under_current;
        match applied.iter().position(|known| *known == digest) {
            // Among the last half: no write is needed to keep it.
            Some(position) if position + APPLIED_LIMIT / 2 >= applied.len() => return Ok(()),
            Some(position) => {
                applied.remove(position);
            }
            None => {
                let over = (applied.len() + 1).saturating_sub(APPLIED_LIMIT);
                applied.drain(..over);
            }
        }
        applied.push(digest);
        self.save(account, &record)
    }
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

    /// The record stays bounded, and a delivery still in use is not the one that goes.
    #[test]
    fn the_deliveries_remembered_are_bounded_and_the_ones_in_use_stay() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        store.observe(&ACCOUNT, &OLD, 500, T0).unwrap();
        let apply = |frame: &[u8]| store.record_applied(&ACCOUNT, &OLD, frame).unwrap();
        apply(b"never used again");
        apply(b"in use");
        for n in 0..APPLIED_LIMIT as u32 {
            apply(&n.to_be_bytes());
            apply(b"in use");
        }
        let open = store.observe(&ACCOUNT, &NEW, 510, T0 + 5).unwrap();
        let known = |frame: &[u8]| open[0].applied.contains(&key_change_period::digest(frame));
        assert_eq!(open[0].applied.len(), APPLIED_LIMIT);
        assert!(known(b"in use"));
        assert!(known(&(APPLIED_LIMIT as u32 - 1).to_be_bytes()));
        assert!(!known(b"never used again"));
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

    #[test]
    fn the_key_in_force_is_current_and_an_old_key_is_open_then_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        store.observe(&ACCOUNT, &OLD, 500, T0).unwrap();
        assert_eq!(
            store.standing(&ACCOUNT, &OLD, &OLD, Some(500), T0).unwrap(),
            Standing::Current
        );
        store.observe(&ACCOUNT, &NEW, 510, T0).unwrap();
        assert_eq!(
            store
                .standing(&ACCOUNT, &NEW, &OLD, Some(510), T0 + 1)
                .unwrap(),
            Standing::Open {
                end_block: 510 + PERIOD_BLOCKS,
                end_unix: T0 + key_change_period::PERIOD_SECONDS
            }
        );
        assert_eq!(
            store
                .standing(&ACCOUNT, &NEW, &OLD, Some(510 + PERIOD_BLOCKS), T0 + 1)
                .unwrap(),
            Standing::Closed
        );
    }

    #[test]
    fn an_unknown_key_is_closed_and_an_unread_head_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        store.observe(&ACCOUNT, &NEW, 510, T0).unwrap();
        assert_eq!(
            store.standing(&ACCOUNT, &NEW, &OLD, Some(510), T0).unwrap(),
            Standing::Closed
        );
        assert!(store.standing(&ACCOUNT, &NEW, &OLD, None, T0).is_err());
    }

    #[test]
    fn a_replaced_key_read_again_from_an_older_head_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        store.observe(&ACCOUNT, &OLD, 500, T0).unwrap();
        store.record_applied(&ACCOUNT, &OLD, b"log grant").unwrap();
        store.observe(&ACCOUNT, &NEW, 510, T0).unwrap();
        assert!(store.observe(&ACCOUNT, &OLD, 509, T0 + 60).is_err());
        let open = store.observe(&ACCOUNT, &NEW, 511, T0 + 120).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(
            (open[0].changed_at_block, open[0].first_seen_unix),
            (510, T0)
        );
    }

    #[test]
    fn a_closed_period_keeps_no_digest() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyChangeStore::new(dir.path());
        store.observe(&ACCOUNT, &OLD, 500, T0).unwrap();
        store.record_applied(&ACCOUNT, &OLD, b"log grant").unwrap();
        store.observe(&ACCOUNT, &NEW, 510, T0).unwrap();
        let end = 510 + key_change_period::PERIOD_BLOCKS;
        assert!(store.observe(&ACCOUNT, &NEW, end, T0).unwrap().is_empty());
        assert!(store.load(&ACCOUNT).unwrap().changes[0].applied.is_empty());
    }

    #[test]
    fn two_handles_on_one_folder_share_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let a = KeyChangeStore::new(dir.path());
        let b = KeyChangeStore::new(dir.path());
        assert!(Arc::ptr_eq(&a.lock, &b.lock));
    }
}
