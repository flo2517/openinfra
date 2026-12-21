//! Counting limits per key: how many of something one tenant, or one source
//! address, may have open at once.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Debug)]
pub(crate) struct PerKey<K: Eq + Hash + Clone> {
    open: Mutex<HashMap<K, usize>>,
    max: usize,
}

/// One of a key's places. Dropping it frees the place.
#[derive(Debug)]
pub(crate) struct Place<K: Eq + Hash + Clone> {
    of: Arc<PerKey<K>>,
    key: K,
}

impl<K: Eq + Hash + Clone> PerKey<K> {
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            open: Mutex::new(HashMap::new()),
            max,
        })
    }

    fn open(&self) -> MutexGuard<'_, HashMap<K, usize>> {
        self.open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A place for `key`, or `None` if it holds `max` already.
    pub(crate) fn take(self: &Arc<Self>, key: K) -> Option<Place<K>> {
        let mut open = self.open();
        let held = open.get(&key).copied().unwrap_or(0);
        if held >= self.max {
            return None;
        }
        open.insert(key.clone(), held + 1);
        Some(Place {
            of: Arc::clone(self),
            key,
        })
    }
}

impl<K: Eq + Hash + Clone> Drop for Place<K> {
    fn drop(&mut self) {
        let mut open = self.of.open();
        match open.get_mut(&self.key) {
            Some(held) if *held > 1 => *held -= 1,
            _ => {
                open.remove(&self.key);
            }
        }
    }
}
