//! Runs one snapshot pass on the Agent (ADR-057 §4.1 steps 1–3). Off by default:
//! `OPENINFRA_AGENT_SNAPSHOTS_ENABLED=1` turns it on. The pass streams the
//! archive through the sealer and hands each sealed chunk to a sink. The sink is
//! where the mailbox return path will go; no upload happens here.
//!
//! Not wired to anything yet: the DEK is an input, and unwrapping the order's
//! DEK wrapper (ADR-045 §3) is the caller's job, still to be written.

use std::convert::Infallible;
use std::path::Path;
use std::time::Duration;

use crate::pause::{read_in_one_moment, Flush, Gate, PauseError, PauseRecord, Runtime, VolumeRef};

use thiserror::Error;

use crate::archive::{self, ArchiveError};
use agent_chain::hybridkem;
use zeroize::Zeroize;

use crate::ledger::{LedgerError, ReplayLedger};
use crate::order::{self, dek_wrap_info, Expected, OrderError, SnapshotOrder, CONSISTENCY_CRASH};
use crate::seal::{ChunkInfo, ChunkSink, SealWriter, Summary};

pub const ENABLED_ENV: &str = "OPENINFRA_AGENT_SNAPSHOTS_ENABLED";

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshots are disabled on this Agent")]
    Disabled,
    #[error("pause: {0}")]
    Pause(#[from] PauseError),
    #[error("order refused: {0}")]
    Order(#[from] OrderError),
    #[error("archive refused: {0}")]
    Archive(#[from] ArchiveError),
    #[error("quiesced snapshots are not implemented yet (ADR-057 stage 3)")]
    QuiescedNotSupported,
    #[error("replay ledger: {0}")]
    Ledger(#[from] LedgerError),
    #[error("DEK wrapper did not open: {0}")]
    DekUnwrap(String),
}

/// Reads the on/off flag. Anything but "1" or "true" means off.
pub fn enabled_from_env() -> bool {
    matches!(std::env::var(ENABLED_ENV).as_deref(), Ok("1") | Ok("true"))
}

/// What the pass needs besides the order: the provider's encryption key (the
/// one published on chain, for ADR-045 §3 envelopes), and what the Agent expects
/// of the order. The pass salt is drawn inside [`run_snapshot`] (security review
/// A2).
pub struct PassInputs<'a> {
    pub provider: &'a hybridkem::PrivateKey,
    pub expected: Expected<'a>,
}

/// Opens the order's DEK wrapper, sealed to the provider under the snapshot's
/// own label (`dek_wrap_info`). It opens only for this chain, lease, volume and
/// snapshot. The plaintext must be exactly 32 bytes; the opened buffer is zeroed.
pub fn unwrap_dek(
    provider: &hybridkem::PrivateKey,
    order: &SnapshotOrder,
) -> Result<[u8; 32], SnapshotError> {
    let info = dek_wrap_info(
        &order.chain_genesis,
        order.lease_id,
        &order.volume_id,
        &order.snapshot_id,
    );
    let mut plain = hybridkem::open(provider, &info, &order.dek_wrapper)
        .map_err(|e| SnapshotError::DekUnwrap(e.to_string()))?;
    let dek: Result<[u8; 32], _> = plain.as_slice().try_into();
    plain.zeroize();
    dek.map_err(|_| SnapshotError::DekUnwrap("the DEK is not 32 bytes".into()))
}

/// Draws a fresh pass salt from the OS random source.
pub fn fresh_pass_salt() -> [u8; 32] {
    use rand::RngCore;
    let mut salt = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}

/// Verifies the order, records its sequence for the lease, then archives
/// `volume_root` and seals every chunk into `sink`. The sequence is recorded
/// before the pass, so a failed pass cannot be retried with the same order.
///
/// Sink contract (security review A4): chunks are handed to `sink` while the pass
/// runs, so a chunk may reach the sink before the pass has finished. A caller
/// that gets `Err` must discard every chunk it received for this snapshot ID and
/// must not publish a manifest. The `Summary` is the only proof that the pass
/// finished.
/// What a pass needs to read a volume in one moment (ADR-057 Amendment 6).
pub struct PauseSetup<'a> {
    pub runtime: &'a dyn Runtime,
    pub flush: &'a dyn Flush,
    pub gate: &'a Gate,
    pub record: &'a PauseRecord,
    /// The Docker volume name the workload mounts: the gate compares names.
    pub volume_name: &'a str,
    /// The workload the volume belongs to: every writer must run it.
    pub workload_id: &'a str,
    pub ceiling: Duration,
}

/// Runs one CRASH_CONSISTENT pass. The volume is read under a pause: every
/// container that mounts it is paused, the volume is flushed, read, and the
/// containers resume (see `pause`). A caller that gets `Err` discards every chunk
/// it received for this snapshot ID and publishes no manifest.
pub fn run_snapshot(
    enabled: bool,
    order: &SnapshotOrder,
    inputs: &PassInputs<'_>,
    ledger: &mut dyn ReplayLedger,
    volume_root: &Path,
    sink: &mut dyn ChunkSink,
    pause: &PauseSetup<'_>,
) -> Result<Summary, SnapshotError> {
    run_inner(
        enabled,
        order,
        inputs,
        fresh_pass_salt(),
        ledger,
        volume_root,
        sink,
        Some(pause),
    )
}

/// The pass with no pause. Tests only: it exercises the order, the replay rule and
/// the sealing, not the pause. Production always goes through `run_snapshot`.
#[cfg(test)]
pub(crate) fn run_snapshot_unpaused(
    enabled: bool,
    order: &SnapshotOrder,
    inputs: &PassInputs<'_>,
    ledger: &mut dyn ReplayLedger,
    volume_root: &Path,
    sink: &mut dyn ChunkSink,
) -> Result<Summary, SnapshotError> {
    run_inner(
        enabled,
        order,
        inputs,
        fresh_pass_salt(),
        ledger,
        volume_root,
        sink,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_inner(
    enabled: bool,
    order: &SnapshotOrder,
    inputs: &PassInputs<'_>,
    pass_salt: [u8; 32],
    ledger: &mut dyn ReplayLedger,
    volume_root: &Path,
    sink: &mut dyn ChunkSink,
    pause: Option<&PauseSetup<'_>>,
) -> Result<Summary, SnapshotError> {
    if !enabled {
        return Err(SnapshotError::Disabled);
    }
    order::verify_order(order, &inputs.expected)?;
    if order.consistency != CONSISTENCY_CRASH {
        return Err(SnapshotError::QuiescedNotSupported);
    }
    order::check_replay(ledger, order)?;
    // Unwrap before the sequence is recorded: a bad wrapper must not burn one.
    let dek = unwrap_dek(inputs.provider, order)?;
    // Durable before the pass starts; a failure here refuses the pass.
    ledger.record(order.lease_id, order.sequence)?;

    let mut dek = dek;
    let result = match pause {
        None => seal_pass(&dek, order, pass_salt, volume_root, sink),
        Some(p) => read_in_one_moment(
            p.runtime,
            p.flush,
            p.gate,
            p.record,
            VolumeRef {
                name: p.volume_name,
                path: volume_root,
                workload_id: p.workload_id,
            },
            p.ceiling,
            || Ok::<_, Infallible>(seal_pass(&dek, order, pass_salt, volume_root, sink)),
        )?,
    };
    dek.zeroize();
    result
}

fn seal_pass(
    dek: &[u8; 32],
    order: &SnapshotOrder,
    pass_salt: [u8; 32],
    volume_root: &Path,
    sink: &mut dyn ChunkSink,
) -> Result<Summary, SnapshotError> {
    let mut writer = SealWriter::new(dek, order.snapshot_id, pass_salt, sink)?;
    archive::archive_to(volume_root, &mut writer)?;
    Ok(writer.finish()?)
}

/// Convenience for tests: collects every chunk in memory.
#[derive(Default)]
pub struct Collected {
    pub chunks: Vec<(ChunkInfo, Vec<u8>)>,
}

impl ChunkSink for Collected {
    fn chunk(&mut self, info: ChunkInfo, ciphertext: &[u8]) -> Result<(), ArchiveError> {
        self.chunks.push((info, ciphertext.to_vec()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash;
    use crate::ledger::MemoryLedger;
    use crate::order::{CONSISTENCY_QUIESCED, ORDER_CONTEXT};
    use agent_chain::hybridkem::{self, PrivateKey, PublicKey};
    use agent_core::composite::{CompositeKeyPair, ParamSet};

    const GENESIS: [u8; 32] = [0x41; 32];
    const PROVIDER: [u8; 32] = [0x42; 32];
    const VOLUME: [u8; 32] = [0x43; 32];
    const DEK: [u8; 32] = [0x11; 32];

    fn provider() -> (PublicKey, PrivateKey) {
        hybridkem::generate_keypair().expect("provider keypair")
    }

    /// The DEK sealed to the provider for one snapshot, as the tenant client does.
    fn wrap(ppub: &PublicKey, lease: u64, snap: &[u8; 32], dek: &[u8; 32]) -> Vec<u8> {
        let info = dek_wrap_info(&GENESIS, lease, &VOLUME, snap);
        hybridkem::seal(ppub, &info, dek).expect("seal")
    }

    fn tenant() -> CompositeKeyPair {
        CompositeKeyPair::generate(ParamSet::Composite65).expect("keygen")
    }

    /// An order for `lease`, signed by `key`, valid until block 1000.
    fn order_for(
        key: &CompositeKeyPair,
        ppub: &PublicKey,
        lease: u64,
        snap: [u8; 32],
        seq: u64,
    ) -> SnapshotOrder {
        let mut o = SnapshotOrder {
            chain_genesis: GENESIS,
            provider_id: PROVIDER,
            lease_id: lease,
            volume_id: VOLUME,
            snapshot_id: snap,
            sequence: seq,
            consistency: CONSISTENCY_CRASH,
            expires_at_block: 1000,
            dek_wrapper: wrap(ppub, lease, &snap, &DEK),
            tenant_public_key: key.public_key(),
            signature: Vec::new(),
        };
        o.signature = key.sign(ORDER_CONTEXT, &o.signed_message()).expect("sign");
        o
    }

    fn expected<'a>(pub_key: &'a [u8], lease: u64, now: u64) -> Expected<'a> {
        Expected {
            chain_genesis: GENESIS,
            provider_id: PROVIDER,
            lease_id: lease,
            volume_id: VOLUME,
            lease_tenant_key: pub_key,
            now_block: now,
        }
    }

    fn volume() -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("snap-run-{nanos}"));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();
        std::fs::write(root.join("sub/b.bin"), vec![7u8; 9000]).unwrap();
        root
    }

    #[test]
    fn disabled_by_default_refuses_before_any_read() {
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let order = order_for(&key, &ppub, 7, [1; 32], 1);
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        let mut sink = Collected::default();
        let mut ledger = MemoryLedger::default();
        let err = run_snapshot_unpaused(
            false,
            &order,
            &inputs,
            &mut ledger,
            Path::new("/nonexistent"),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(err, SnapshotError::Disabled));
        assert!(sink.chunks.is_empty());
        assert_eq!(ledger.last_sequence(7), None);
    }

    #[test]
    fn refuses_an_order_from_another_tenant() {
        let alice = tenant();
        let (ppub, ppriv) = provider();
        let bob = tenant();
        let alice_pub = alice.public_key();
        let order = order_for(&bob, &ppub, 7, [2; 32], 1);
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&alice_pub, 7, 10),
        };
        let mut ledger = MemoryLedger::default();
        let err = run_snapshot_unpaused(
            true,
            &order,
            &inputs,
            &mut ledger,
            &volume(),
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, SnapshotError::Order(OrderError::WrongTenant)),
            "{err:?}"
        );
    }

    #[test]
    fn refuses_an_order_moved_to_another_lease_or_provider() {
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let order = order_for(&key, &ppub, 7, [3; 32], 1);
        let mut ledger = MemoryLedger::default();
        // Same signed order, presented for lease 8: the signature covers lease 7.
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 8, 10),
        };
        let err = run_snapshot_unpaused(
            true,
            &order,
            &inputs,
            &mut ledger,
            &volume(),
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, SnapshotError::Order(OrderError::WrongTarget)),
            "{err:?}"
        );
        // Same order on a provider with another id.
        let mut exp = expected(&pub_key, 7, 10);
        exp.provider_id = [0x99; 32];
        let inputs = PassInputs {
            provider: &ppriv,
            expected: exp,
        };
        let err = run_snapshot_unpaused(
            true,
            &order,
            &inputs,
            &mut ledger,
            &volume(),
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, SnapshotError::Order(OrderError::WrongTarget)),
            "{err:?}"
        );
    }

    #[test]
    fn refuses_a_swapped_dek_wrapper() {
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let mut order = order_for(&key, &ppub, 7, [4; 32], 1);
        order.dek_wrapper = vec![0xEE; 48]; // a relay's wrapper, same signature
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        let mut ledger = MemoryLedger::default();
        let err = run_snapshot_unpaused(
            true,
            &order,
            &inputs,
            &mut ledger,
            &volume(),
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, SnapshotError::Order(OrderError::BadSignature)),
            "{err:?}"
        );
        assert_eq!(ledger.last_sequence(7), None);
    }

    #[test]
    fn refuses_an_expired_order() {
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let order = order_for(&key, &ppub, 7, [5; 32], 1); // expires at 1000
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 1001),
        };
        let mut ledger = MemoryLedger::default();
        let err = run_snapshot_unpaused(
            true,
            &order,
            &inputs,
            &mut ledger,
            &volume(),
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, SnapshotError::Order(OrderError::Expired { .. })),
            "{err:?}"
        );
    }

    #[test]
    fn refuses_a_replayed_sequence_on_the_same_lease() {
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        let mut ledger = MemoryLedger::default();
        let root = volume();
        let first = order_for(&key, &ppub, 7, [6; 32], 5);
        run_snapshot_unpaused(
            true,
            &first,
            &inputs,
            &mut ledger,
            &root,
            &mut Collected::default(),
        )
        .expect("first pass");
        assert_eq!(ledger.last_sequence(7), Some(5));
        let again = run_snapshot_unpaused(
            true,
            &first,
            &inputs,
            &mut ledger,
            &root,
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(
            matches!(
                again,
                SnapshotError::Order(OrderError::Replay { got: 5, last: 5 })
            ),
            "{again:?}"
        );
    }

    #[test]
    fn another_lease_cannot_burn_this_leases_sequence() {
        // Security review O2: a second lease uses the same snapshot ID first.
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let mut ledger = MemoryLedger::default();
        let root = volume();
        let other = order_for(&key, &ppub, 8, [7; 32], 100);
        let inputs_other = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 8, 10),
        };
        run_snapshot_unpaused(
            true,
            &other,
            &inputs_other,
            &mut ledger,
            &root,
            &mut Collected::default(),
        )
        .expect("lease 8");
        let mine = order_for(&key, &ppub, 7, [7; 32], 1);
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        run_snapshot_unpaused(
            true,
            &mine,
            &inputs,
            &mut ledger,
            &root,
            &mut Collected::default(),
        )
        .expect("lease 7 is not affected by lease 8");
    }

    #[test]
    fn quiesced_is_refused_until_stage_three() {
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let mut order = order_for(&key, &ppub, 7, [8; 32], 1);
        order.consistency = CONSISTENCY_QUIESCED;
        order.signature = key.sign(ORDER_CONTEXT, &order.signed_message()).unwrap();
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        let mut ledger = MemoryLedger::default();
        let err = run_snapshot_unpaused(
            true,
            &order,
            &inputs,
            &mut ledger,
            &volume(),
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(matches!(err, SnapshotError::QuiescedNotSupported));
        assert_eq!(ledger.last_sequence(7), None);
    }

    #[test]
    fn pass_seals_the_volume_and_reports_its_content_root() {
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        let mut ledger = MemoryLedger::default();
        let root = volume();
        let order = order_for(&key, &ppub, 7, [9; 32], 1);
        let mut sink = Collected::default();
        let summary = run_snapshot_unpaused(true, &order, &inputs, &mut ledger, &root, &mut sink)
            .expect("pass");
        let stream = archive::archive_directory(&root).expect("archive");
        assert_eq!(summary.stream_len, stream.len() as u64);
        assert_eq!(summary.content_root, hash::content_root(&stream));
        assert!(!sink.chunks.is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    /// One Agent-owned container that mounts the volume; it records whether it is
    /// paused, so a test can see what the sealing ran under.
    #[derive(Default)]
    struct OneContainer {
        paused: std::sync::atomic::AtomicBool,
    }

    impl Runtime for OneContainer {
        fn mounts(&self, _: &Path) -> Result<Vec<crate::pause::Mount>, String> {
            Ok(vec![crate::pause::Mount {
                container: "workload".into(),
                agent_owned: true,
                workload_id: Some("w1".into()),
            }])
        }
        fn agent_owned(&self, _: &str) -> Result<bool, String> {
            Ok(true)
        }
        fn is_paused(&self, _: &str) -> Result<bool, String> {
            Ok(self.paused.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn pause(&self, _: &str) -> Result<(), String> {
            self.paused.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn unpause(&self, _: &str) -> Result<(), String> {
            self.paused
                .store(false, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// Collects chunks and counts those produced while the container was running.
    struct ChunksWhilePaused<'a> {
        rt: &'a OneContainer,
        inner: Collected,
        while_running: usize,
    }

    impl ChunkSink for ChunksWhilePaused<'_> {
        fn chunk(&mut self, info: ChunkInfo, ciphertext: &[u8]) -> Result<(), ArchiveError> {
            if !self.rt.paused.load(std::sync::atomic::Ordering::SeqCst) {
                self.while_running += 1;
            }
            self.inner.chunk(info, ciphertext)
        }
    }

    #[test]
    fn the_production_pass_seals_only_while_the_workload_is_paused() {
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        let mut ledger = MemoryLedger::default();
        let root = volume();
        let order = order_for(&key, &ppub, 7, [11; 32], 1);
        let rt = OneContainer::default();
        let gate = Gate::new();
        let record_dir = std::env::temp_dir().join(format!("snap-record-{}", std::process::id()));
        std::fs::create_dir_all(&record_dir).unwrap();
        let record = PauseRecord::new(record_dir.join("pause-record"));
        let setup = PauseSetup {
            runtime: &rt,
            flush: &crate::pause::SyncFs,
            gate: &gate,
            record: &record,
            volume_name: "vol",
            workload_id: "w1",
            ceiling: crate::pause::DEFAULT_PAUSE_CEILING,
        };
        let mut sink = ChunksWhilePaused {
            rt: &rt,
            inner: Collected::default(),
            while_running: 0,
        };
        let summary = run_snapshot(true, &order, &inputs, &mut ledger, &root, &mut sink, &setup)
            .expect("pass");
        let stream = archive::archive_directory(&root).expect("archive");
        assert_eq!(summary.content_root, hash::content_root(&stream));
        assert!(!sink.inner.chunks.is_empty());
        assert_eq!(
            sink.while_running, 0,
            "a chunk was sealed while the workload was running"
        );
        assert!(
            !rt.paused.load(std::sync::atomic::Ordering::SeqCst),
            "the workload is running again after the pass"
        );
        assert!(!record.exists());
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(record_dir);
    }

    #[test]
    fn refuses_an_expiry_too_far_ahead() {
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let mut order = order_for(&key, &ppub, 7, [10; 32], 1);
        order.expires_at_block = 10 + crate::order::MAX_ORDER_LIFETIME_BLOCKS + 1;
        order.signature = key.sign(ORDER_CONTEXT, &order.signed_message()).unwrap();
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        let mut ledger = MemoryLedger::default();
        let err = run_snapshot_unpaused(
            true,
            &order,
            &inputs,
            &mut ledger,
            &volume(),
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, SnapshotError::Order(OrderError::ExpiryTooFar)),
            "{err:?}"
        );
    }

    #[test]
    fn an_older_sequence_under_a_new_snapshot_id_is_refused() {
        // Strictly increasing per lease, whatever the snapshot ID.
        let key = tenant();
        let (ppub, ppriv) = provider();
        let pub_key = key.public_key();
        let mut ledger = MemoryLedger::default();
        let root = volume();
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        run_snapshot_unpaused(
            true,
            &order_for(&key, &ppub, 7, [11; 32], 5),
            &inputs,
            &mut ledger,
            &root,
            &mut Collected::default(),
        )
        .expect("first");
        let older = order_for(&key, &ppub, 7, [12; 32], 3);
        let err = run_snapshot_unpaused(
            true,
            &older,
            &inputs,
            &mut ledger,
            &root,
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                SnapshotError::Order(OrderError::Replay { got: 3, last: 5 })
            ),
            "{err:?}"
        );
    }

    #[test]
    fn a_wrapper_for_another_lease_does_not_open_and_burns_no_sequence() {
        let key = tenant();
        let pub_key = key.public_key();
        let (ppub, ppriv) = provider();
        let mut order = order_for(&key, &ppub, 7, [13; 32], 1);
        order.dek_wrapper = wrap(&ppub, 8, &[13; 32], &DEK); // sealed for lease 8, signed for 7
        order.signature = key.sign(ORDER_CONTEXT, &order.signed_message()).unwrap();
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        let mut ledger = MemoryLedger::default();
        let err = run_snapshot_unpaused(
            true,
            &order,
            &inputs,
            &mut ledger,
            &volume(),
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(matches!(err, SnapshotError::DekUnwrap(_)), "{err:?}");
        assert_eq!(ledger.last_sequence(7), None);
    }

    #[test]
    fn a_dek_of_the_wrong_length_is_refused() {
        let key = tenant();
        let pub_key = key.public_key();
        let (ppub, ppriv) = provider();
        let mut order = order_for(&key, &ppub, 7, [14; 32], 1);
        let info = dek_wrap_info(&GENESIS, 7, &VOLUME, &[14; 32]);
        order.dek_wrapper = hybridkem::seal(&ppub, &info, &[1u8; 31]).unwrap();
        order.signature = key.sign(ORDER_CONTEXT, &order.signed_message()).unwrap();
        let inputs = PassInputs {
            provider: &ppriv,
            expected: expected(&pub_key, 7, 10),
        };
        let err = run_snapshot_unpaused(
            true,
            &order,
            &inputs,
            &mut MemoryLedger::default(),
            &volume(),
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(matches!(err, SnapshotError::DekUnwrap(_)), "{err:?}");
    }

    #[test]
    fn two_passes_draw_different_salts() {
        assert_ne!(fresh_pass_salt(), fresh_pass_salt());
    }
}
