//! Runs one snapshot pass on the Agent (ADR-057 §4.1 steps 1–3). Off by default:
//! `OPENINFRA_AGENT_SNAPSHOTS_ENABLED=1` turns it on. The pass streams the
//! archive through the sealer and hands each sealed chunk to a sink. The sink is
//! where the mailbox return path will go; no upload happens here.

use std::path::Path;

use thiserror::Error;

use crate::archive::{self, ArchiveError};
use crate::order::{self, OrderError, ReplayLedger, SnapshotOrder, CONSISTENCY_CRASH};
use crate::seal::{ChunkInfo, ChunkSink, SealWriter, Summary};

pub const ENABLED_ENV: &str = "OPENINFRA_AGENT_SNAPSHOTS_ENABLED";

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshots are disabled on this Agent")]
    Disabled,
    #[error("order refused: {0}")]
    Order(#[from] OrderError),
    #[error("archive refused: {0}")]
    Archive(#[from] ArchiveError),
    #[error("quiesced snapshots are not implemented yet (ADR-057 stage 3)")]
    QuiescedNotSupported,
}

/// Reads the on/off flag. Anything but "1" or "true" means off.
pub fn enabled_from_env() -> bool {
    matches!(std::env::var(ENABLED_ENV).as_deref(), Ok("1") | Ok("true"))
}

/// Inputs the Agent supplies from outside the order: the DEK (unwrapped from the
/// order's sealed wrapper, not wired here) and the lease's tenant key. The pass
/// salt is drawn inside [`run_snapshot`] (security review A2): a caller-chosen
/// salt would let a retry reuse key and nonces.
pub struct PassInputs<'a> {
    pub dek: &'a [u8; 32],
    pub lease_tenant_key: &'a [u8],
}

/// Draws a fresh pass salt from the OS random source.
pub fn fresh_pass_salt() -> [u8; 32] {
    use rand::RngCore;
    let mut salt = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}

/// Verifies the order, records its sequence, then archives `volume_root` and
/// seals every chunk into `sink`. The sequence is recorded before the pass, so a
/// failed pass cannot be retried with the same order.
///
/// Sink contract (security review A4): chunks are handed to `sink` while the pass
/// runs, so a chunk may reach the sink before the pass has finished. A caller
/// that gets `Err` must discard every chunk it received for this snapshot ID and
/// must not publish a manifest. The `Summary` is the only proof that the pass
/// finished.
pub fn run_snapshot(
    enabled: bool,
    order: &SnapshotOrder,
    inputs: &PassInputs<'_>,
    ledger: &mut dyn ReplayLedger,
    volume_root: &Path,
    sink: &mut dyn ChunkSink,
) -> Result<Summary, SnapshotError> {
    run_snapshot_with_salt(
        enabled,
        order,
        inputs,
        fresh_pass_salt(),
        ledger,
        volume_root,
        sink,
    )
}

/// The pass with a fixed salt. For the vector tests only; production code calls
/// [`run_snapshot`].
pub fn run_snapshot_with_salt(
    enabled: bool,
    order: &SnapshotOrder,
    inputs: &PassInputs<'_>,
    pass_salt: [u8; 32],
    ledger: &mut dyn ReplayLedger,
    volume_root: &Path,
    sink: &mut dyn ChunkSink,
) -> Result<Summary, SnapshotError> {
    if !enabled {
        return Err(SnapshotError::Disabled);
    }
    order::verify_order(order, inputs.lease_tenant_key)?;
    if order.consistency != CONSISTENCY_CRASH {
        return Err(SnapshotError::QuiescedNotSupported);
    }
    order::check_replay(ledger, order)?;
    ledger.record(order.snapshot_id, order.sequence);

    let mut writer = SealWriter::new(inputs.dek, order.snapshot_id, pass_salt, sink)?;
    archive::archive_to(volume_root, &mut writer)?;
    Ok(writer.finish()?)
}

/// Convenience for tests and the bridge: collects every chunk in memory.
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
    use crate::order::{MemoryLedger, CONSISTENCY_QUIESCED, ORDER_CONTEXT};
    use agent_core::composite::{CompositeKeyPair, ParamSet};

    fn tenant() -> CompositeKeyPair {
        CompositeKeyPair::generate(ParamSet::Composite65).expect("keygen")
    }

    fn signed(
        key: &CompositeKeyPair,
        id: [u8; 32],
        sequence: u64,
        consistency: u8,
    ) -> SnapshotOrder {
        let mut o = SnapshotOrder {
            snapshot_id: id,
            sequence,
            consistency,
            tenant_public_key: key.public_key(),
            signature: Vec::new(),
        };
        o.signature = key.sign(ORDER_CONTEXT, &o.signed_message()).expect("sign");
        o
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

    const DEK: [u8; 32] = [0x11; 32];

    #[test]
    fn disabled_by_default_refuses_before_any_read() {
        let key = tenant();
        let order = signed(&key, [1; 32], 1, CONSISTENCY_CRASH);
        let pub_key = key.public_key();
        let inputs = PassInputs {
            dek: &DEK,
            lease_tenant_key: &pub_key,
        };
        let mut sink = Collected::default();
        let mut ledger = MemoryLedger::default();
        let err = run_snapshot(
            false,
            &order,
            &inputs,
            &mut ledger,
            std::path::Path::new("/nonexistent"),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(err, SnapshotError::Disabled));
        assert!(sink.chunks.is_empty());
        assert_eq!(ledger.last_sequence(&[1; 32]), None);
    }

    #[test]
    fn refuses_an_order_from_another_tenant() {
        let alice = tenant();
        let bob = tenant();
        let order = signed(&bob, [2; 32], 1, CONSISTENCY_CRASH);
        let alice_pub = alice.public_key();
        let inputs = PassInputs {
            dek: &DEK,
            lease_tenant_key: &alice_pub,
        };
        let mut sink = Collected::default();
        let mut ledger = MemoryLedger::default();
        let err =
            run_snapshot(true, &order, &inputs, &mut ledger, &volume(), &mut sink).unwrap_err();
        assert!(
            matches!(err, SnapshotError::Order(OrderError::WrongTenant)),
            "{err:?}"
        );
        assert!(sink.chunks.is_empty());
    }

    #[test]
    fn refuses_a_tampered_order() {
        let key = tenant();
        let mut order = signed(&key, [3; 32], 1, CONSISTENCY_CRASH);
        order.sequence = 2;
        let pub_key = key.public_key();
        let inputs = PassInputs {
            dek: &DEK,
            lease_tenant_key: &pub_key,
        };
        let mut sink = Collected::default();
        let mut ledger = MemoryLedger::default();
        let err =
            run_snapshot(true, &order, &inputs, &mut ledger, &volume(), &mut sink).unwrap_err();
        assert!(
            matches!(err, SnapshotError::Order(OrderError::BadSignature)),
            "{err:?}"
        );
        assert_eq!(ledger.last_sequence(&[3; 32]), None);
    }

    #[test]
    fn refuses_a_replayed_sequence_and_records_the_first_use() {
        let key = tenant();
        let pub_key = key.public_key();
        let inputs = PassInputs {
            dek: &DEK,
            lease_tenant_key: &pub_key,
        };
        let mut ledger = MemoryLedger::default();
        let root = volume();
        let first = signed(&key, [4; 32], 5, CONSISTENCY_CRASH);
        run_snapshot(
            true,
            &first,
            &inputs,
            &mut ledger,
            &root,
            &mut Collected::default(),
        )
        .expect("first pass");
        assert_eq!(ledger.last_sequence(&[4; 32]), Some(5));
        let again = run_snapshot(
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
    fn quiesced_is_refused_until_stage_three() {
        let key = tenant();
        let order = signed(&key, [5; 32], 1, CONSISTENCY_QUIESCED);
        let pub_key = key.public_key();
        let inputs = PassInputs {
            dek: &DEK,
            lease_tenant_key: &pub_key,
        };
        let mut ledger = MemoryLedger::default();
        let err = run_snapshot(
            true,
            &order,
            &inputs,
            &mut ledger,
            &volume(),
            &mut Collected::default(),
        )
        .unwrap_err();
        assert!(matches!(err, SnapshotError::QuiescedNotSupported));
        assert_eq!(ledger.last_sequence(&[5; 32]), None);
    }

    #[test]
    fn pass_seals_the_volume_and_reports_its_content_root() {
        let key = tenant();
        let pub_key = key.public_key();
        let inputs = PassInputs {
            dek: &DEK,
            lease_tenant_key: &pub_key,
        };
        let mut ledger = MemoryLedger::default();
        let root = volume();
        let order = signed(&key, [6; 32], 1, CONSISTENCY_CRASH);
        let mut sink = Collected::default();
        let summary =
            run_snapshot(true, &order, &inputs, &mut ledger, &root, &mut sink).expect("pass");
        let stream = archive::archive_directory(&root).expect("archive");
        assert_eq!(summary.stream_len, stream.len() as u64);
        assert_eq!(summary.content_root, hash::content_root(&stream));
        assert!(!sink.chunks.is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn two_passes_draw_different_salts() {
        assert_ne!(fresh_pass_salt(), fresh_pass_salt());
    }
}
