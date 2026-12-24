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
use std::time::Instant;
use zeroize::Zeroize;

/// Where a signed return record and its sealed manifest go: the lease's mailboxes.
pub trait ReturnRoute: Sync {
    fn put(&self, lease_id: u64, entry: &[u8]) -> Result<(), String>;
}

/// Holds a signed return entry until a mailbox takes it. The entry carries the signed record
/// and the sealed manifest, never the DEK, so it may be kept on disk. It is stored before the
/// route is tried, so a refused or interrupted send is sent again instead of lost.
pub trait ReturnSpool: Sync {
    fn load(&self, lease_id: u64) -> Result<Option<Vec<u8>>, String>;
    fn store(&self, lease_id: u64, entry: &[u8]) -> Result<(), String>;
    fn clear(&self, lease_id: u64) -> Result<(), String>;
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

    /// One round. A held entry is sent again first, with no pass, sequence or interval spent.
    /// Otherwise serves the lease the tenant queue picks among `ready` (tenant account, lease
    /// id) when the head is fresh, the loop is not stopped, the lease has not ended at the
    /// tracked finalized head, its order interval has passed, and its volume fits inline.
    /// Returns the lease served, or `None` when nothing ran. The interval is recorded when a
    /// pass starts, so a failed pass waits its interval too.
    pub fn round(
        &mut self,
        ready: &[([u8; 32], u64)],
        lease_end: &dyn Fn(u64) -> u64,
        now: Instant,
    ) -> Result<Option<u64>, String> {
        let fresh = self.heads.is_fresh(now, self.settings.round_period);
        let Some(finalized) = self.heads.number() else {
            return Ok(None);
        };
        if self.stop.stopped() || !fresh {
            return Ok(None);
        }
        let mut resend = Vec::new();
        for &(tenant, lease) in ready {
            if self.spool.load(lease)?.is_none() {
                continue;
            }
            if finalized >= lease_end(lease) {
                // The lease has ended, and no mailbox takes an entry after that.
                self.spool.clear(lease)?;
                continue;
            }
            resend.push((tenant, lease));
        }
        if let Some(lease) = self.queue.next(&resend) {
            let entry = self
                .spool
                .load(lease)?
                .ok_or_else(|| format!("the held entry for lease {lease} went missing"))?;
            self.route
                .put(lease, &entry)
                .map_err(|e| format!("{e}; the entry is held and will be sent again"))?;
            self.spool.clear(lease)?;
            return Ok(Some(lease));
        }
        let eligible: Vec<([u8; 32], u64)> = ready
            .iter()
            .copied()
            .filter(|&(_, lease)| {
                self.intervals
                    .may_order(lease, now, self.settings.min_order_interval)
                    && pass_may_continue(&self.stop, fresh, finalized, lease_end(lease))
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
        self.route
            .put(lease, &entry)
            .map_err(|e| format!("{e}; the entry is held and will be sent again"))?;
        self.spool.clear(lease)?;
        Ok(Some(lease))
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

    fn key() -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x44; 64]).unwrap()
    }

    /// A pass that returns a fixed manifest, or fails, and counts its runs.
    struct Fake {
        runs: AtomicUsize,
        fail: bool,
        manifest_len: usize,
        fits: AtomicBool,
    }

    impl Fake {
        fn ok() -> Self {
            Self {
                runs: AtomicUsize::new(0),
                fail: false,
                manifest_len: 40,
                fits: AtomicBool::new(true),
            }
        }
    }

    impl PassRunner for Fake {
        fn fits_inline(&self, _lease_id: u64) -> bool {
            self.fits.load(Ordering::SeqCst)
        }

        fn run(&self, lease_id: u64) -> Result<ReturnedPass, String> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err("the pass failed".into());
            }
            Ok(ReturnedPass {
                identity: Identity {
                    chain_genesis: GENESIS,
                    lease_id,
                    snapshot_id: SNAP,
                    order_sequence: 3,
                },
                dek: DEK,
                manifest: vec![7u8; self.manifest_len],
            })
        }
    }

    #[derive(Default)]
    struct Route {
        puts: Mutex<Vec<(u64, Vec<u8>)>>,
        refuse: bool,
    }

    impl ReturnRoute for Route {
        fn put(&self, lease_id: u64, entry: &[u8]) -> Result<(), String> {
            if self.refuse {
                return Err("the mailbox refused the record".into());
            }
            self.puts.lock().unwrap().push((lease_id, entry.to_vec()));
            Ok(())
        }
    }

    /// A spool that lives as long as the test holds it, like the directory a restart reopens.
    #[derive(Default)]
    struct MemSpool(Mutex<BTreeMap<u64, Vec<u8>>>);

    impl ReturnSpool for MemSpool {
        fn load(&self, lease_id: u64) -> Result<Option<Vec<u8>>, String> {
            Ok(self.0.lock().unwrap().get(&lease_id).cloned())
        }

        fn store(&self, lease_id: u64, entry: &[u8]) -> Result<(), String> {
            self.0.lock().unwrap().insert(lease_id, entry.to_vec());
            Ok(())
        }

        fn clear(&self, lease_id: u64) -> Result<(), String> {
            self.0.lock().unwrap().remove(&lease_id);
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

    fn end_far(_: u64) -> u64 {
        1_000_000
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
        let ended = |_: u64| 11;
        assert_eq!(d.round(&[(TENANT_A, 1)], &ended, t0).unwrap(), None);
        assert_eq!(runner.runs.load(Ordering::SeqCst), 0);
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
    fn a_route_that_refuses_holds_the_entry_and_starts_no_new_pass() {
        let route = Route {
            refuse: true,
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut d = fresh(&route, &spool, &runner, &k, Duration::ZERO, t0);
        let err = d.round(&[(TENANT_A, 1)], &end_far, t0).unwrap_err();
        assert!(
            err.contains("refused") && err.contains("sent again"),
            "{err}"
        );
        assert!(spool.load(1).unwrap().is_some(), "the entry is held");
        assert_eq!(runner.runs.load(Ordering::SeqCst), 1);
        // The next round sends the held entry and runs no new pass.
        let later = t0 + Duration::from_secs(1);
        assert!(d.round(&[(TENANT_A, 1)], &end_far, later).is_err());
        assert_eq!(runner.runs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_held_entry_is_sent_before_any_new_pass_and_is_cleared_once_taken() {
        // Simulates a restart: a new driver, the same spool, and a route that takes the entry.
        let refusing = Route {
            refuse: true,
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut first = fresh(&refusing, &spool, &runner, &k, Duration::ZERO, t0);
        assert!(first.round(&[(TENANT_A, 1)], &end_far, t0).is_err());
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
    fn a_held_entry_for_a_lease_that_has_ended_is_dropped() {
        let refusing = Route {
            refuse: true,
            ..Route::default()
        };
        let spool = MemSpool::default();
        let runner = Fake::ok();
        let k = key();
        let t0 = Instant::now();
        let mut first = fresh(&refusing, &spool, &runner, &k, Duration::ZERO, t0);
        assert!(first.round(&[(TENANT_A, 1)], &end_far, t0).is_err());
        drop(first);

        let accepting = Route::default();
        let mut later_driver = fresh(&accepting, &spool, &runner, &k, Duration::ZERO, t0);
        let later = t0 + Duration::from_secs(1);
        let ended_at_head = |_: u64| 11;
        assert_eq!(
            later_driver
                .round(&[(TENANT_A, 1)], &ended_at_head, later)
                .unwrap(),
            None
        );
        assert!(accepting.puts.lock().unwrap().is_empty());
        assert!(spool.load(1).unwrap().is_none(), "dropped with the lease");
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
