//! The replaced encryption keys a running Agent keeps to open what was sealed to
//! them. One store is shared by every holder: the mailbox delivery, the
//! secret-sync opener and the start path. A reload from the key file replaces what
//! the store holds, so an erased key stops opening envelopes without a restart.
//!
//! A reader takes a copy of the list for the time it needs it. A replaced list is
//! freed when its last reader is done, and each key wipes its seed when dropped.

use std::sync::{Arc, RwLock};

use crate::hybridkem::PrivateKey;

#[derive(Clone, Default)]
pub struct PreviousKeys {
    keys: Arc<RwLock<Arc<Vec<PrivateKey>>>>,
}

impl PreviousKeys {
    /// A store that starts with `keys`, newest first.
    pub fn new(keys: Vec<PrivateKey>) -> Self {
        Self {
            keys: Arc::new(RwLock::new(Arc::new(keys))),
        }
    }

    /// The keys as the store holds them now.
    pub fn current(&self) -> Arc<Vec<PrivateKey>> {
        Arc::clone(&self.keys.read().unwrap_or_else(|p| p.into_inner()))
    }

    /// Replaces every key the store holds. The old list is dropped once no reader
    /// keeps a copy of it.
    pub fn replace(&self, keys: Vec<PrivateKey>) {
        *self.keys.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(keys);
    }

    /// How many replaced keys the store holds now.
    pub fn len(&self) -> usize {
        self.current().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybridkem;

    fn key(byte: u8) -> PrivateKey {
        PrivateKey::from_seed(&[byte; 32]).expect("a 32-byte seed is a key")
    }

    #[test]
    fn every_holder_sees_a_replace() {
        let store = PreviousKeys::new(vec![key(1), key(2)]);
        let delivery = store.clone();
        let opener = store.clone();
        assert_eq!(delivery.len(), 2);

        store.replace(vec![key(3)]);

        assert_eq!(delivery.len(), 1, "the delivery holder sees the replace");
        assert_eq!(opener.len(), 1, "the opener holder sees the replace");
        let sealed = hybridkem::seal(&key(3).public_key(), b"info", b"spec").expect("seal");
        assert!(delivery
            .current()
            .iter()
            .any(|k| hybridkem::open(k, b"info", &sealed).is_ok()));
    }

    #[test]
    fn a_replaced_list_is_freed_once_no_reader_keeps_it() {
        let store = PreviousKeys::new(vec![key(1)]);
        let reader = store.current();
        let weak = Arc::downgrade(&reader);

        store.replace(Vec::new());
        assert!(
            weak.upgrade().is_some(),
            "a reader still holds the old list, so it lives"
        );
        drop(reader);
        assert!(
            weak.upgrade().is_none(),
            "with no reader left, the old list is freed and its keys are wiped"
        );
        assert!(store.is_empty());
    }
}
