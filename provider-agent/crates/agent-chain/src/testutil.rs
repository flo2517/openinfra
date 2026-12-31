//! A shared in-memory [`ChainVerifier`] double for the Phase B unit tests
//! (`abandon.rs`, `pull.rs`): storage keyed by the codec's REAL derivations
//! and decoders (so `read_lease`/`read_scheduled`/`read_confirmation`
//! exercise the production read path), a recording submission channel, a
//! monotonically increasing nonce, and configurable readiness/finality.
//!
//! Test-only by construction: `#[cfg(test)]` at the crate root, never
//! compiled into the crate proper. `submit.rs` keeps its own
//! confirmation-shaped mock (its `confirm_on_submit` effect is
//! confirmation-specific); this double serves the Phase B modules, whose
//! effects are the ScheduledLeases record's disappearance (abandon) and the
//! enumeration surface (watch).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;

use crate::codec::{self, Lease, LeaseState, SchedulingRecord};
use crate::verifier::{
    ChainError, ChainVerifier, ExpectedRuntimeVersion, FinalizedHead, LagStatus, RuntimeVersionInfo,
};

pub(crate) struct TestChain {
    pub storage: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    pub nonce: AtomicU64,
    pub submissions: Mutex<Vec<Vec<u8>>>,
    /// The finalized block number every read targets (the mock's "chain").
    pub finalized_number: AtomicU64,
    pub fail_reads: AtomicBool,
    /// Every key read with `read_storage_finalized`, in order (ADR-065 §8 test).
    pub reads: Mutex<Vec<Vec<u8>>>,
    /// Calls to `read_storage_keys_paged`, which the mesh never makes.
    pub paged_reads: AtomicUsize,
    /// Requests for the values of several keys at once.
    pub grouped_reads: AtomicUsize,
    /// When set, report a best head 99 blocks ahead of the finalized head.
    pub not_ready: AtomicBool,
    /// How many seconds ago the finalized head last moved.
    pub stale_secs: AtomicU64,
    pub spec_version: u32,
    expected_spec_version: u32,
}

impl TestChain {
    pub fn new() -> Self {
        Self {
            storage: Mutex::new(HashMap::new()),
            nonce: AtomicU64::new(0),
            submissions: Mutex::new(Vec::new()),
            finalized_number: AtomicU64::new(100),
            fail_reads: AtomicBool::new(false),
            reads: Mutex::new(Vec::new()),
            paged_reads: AtomicUsize::new(0),
            grouped_reads: AtomicUsize::new(0),
            not_ready: AtomicBool::new(false),
            stale_secs: AtomicU64::new(0),
            // The chain this mock models: the pair the signature-
            // reconstruction tests (submit.rs, abandon.rs) hard-code -- a
            // self-consistent mock pair (mock chain + mock expected move
            // together; the signing path uses the CHAIN-REPORTED version,
            // not the build constants), per #291's/#294's established
            // practice: when main's runtime renumbers (#296 moved it to
            // 13/6), this pair stays where those tests pin it until the
            // deferred cosmetic follow-up syncs all of them together.
            spec_version: 12,
            expected_spec_version: 12,
        }
    }

    pub fn with_lease(&self, lease_id: u64, lease: &Lease) -> &Self {
        self.storage
            .lock()
            .unwrap()
            .insert(codec::leases_storage_key(lease_id), lease.encode());
        self
    }

    /// The chain numbers the leases it places one by one: the numbers below this
    /// one that are free become another provider's ended leases, and
    /// `NextLeaseId` goes past it.
    pub fn with_scheduled(&self, lease_id: u64, record: &SchedulingRecord) -> &Self {
        let next = self.next_lease_id();
        let first = if lease_id >= codec::LEASE_ID_SPACE_BASE {
            next.max(codec::LEASE_ID_SPACE_BASE)
        } else {
            next
        };
        let foreign = self.lease([0xfe; 32], LeaseState::Completed).encode();
        let mut storage = self.storage.lock().unwrap();
        for id in first..lease_id {
            storage
                .entry(codec::leases_storage_key(id))
                .or_insert_with(|| foreign.clone());
        }
        storage.insert(
            codec::scheduled_leases_storage_key(lease_id),
            record.encode(),
        );
        storage.insert(
            codec::next_lease_id_storage_key(),
            next.max(lease_id + 1).to_le_bytes().to_vec(),
        );
        drop(storage);
        self
    }

    fn next_lease_id(&self) -> u64 {
        let storage = self.storage.lock().unwrap();
        storage
            .get(&codec::next_lease_id_storage_key())
            .map_or(0, |bytes| {
                u64::from_le_bytes(bytes.as_slice().try_into().expect("u64"))
            })
    }

    pub fn with_confirmation(&self, lease_id: u64, block: u32) -> &Self {
        self.storage.lock().unwrap().insert(
            codec::deploy_confirmations_storage_key(lease_id),
            block.to_le_bytes().to_vec(),
        );
        self
    }

    /// Simulates `abandon_unstarted_lease` landing: the runtime removes the
    /// ScheduledLeases record (the capacity release itself is the runtime's,
    /// not modelled here -- the Agent's observable is the record's absence).
    pub fn abandon_lands(&self, lease_id: u64) {
        self.storage
            .lock()
            .unwrap()
            .remove(&codec::scheduled_leases_storage_key(lease_id));
    }

    pub fn submission_count(&self) -> usize {
        self.submissions.lock().unwrap().len()
    }

    /// The call bytes (the extrinsic tail) of every submission, in order.
    /// The 10-byte tail is the abandon/confirm call's shape (pallet, index,
    /// u64 lease id); calls of other lengths (set_encryption_key's 1218
    /// bytes) use [`submitted_extrinsics`](Self::submitted_extrinsics) and
    /// match their tail instead.
    pub fn submitted_calls(&self) -> Vec<Vec<u8>> {
        self.submissions
            .lock()
            .unwrap()
            .iter()
            .map(|extrinsic| extrinsic[extrinsic.len() - 10..].to_vec())
            .collect()
    }

    /// Every submitted extrinsic, whole, in order.
    pub fn submitted_extrinsics(&self) -> Vec<Vec<u8>> {
        self.submissions.lock().unwrap().clone()
    }

    pub fn lease(&self, provider: [u8; 32], state: LeaseState) -> Lease {
        Lease {
            provider,
            consumer: [0x22; 32],
            resource_hash: [0x33; 32],
            start: 90,
            end: 5000,
            state,
        }
    }

    pub fn scheduled_record(&self, provider: [u8; 32], scheduled_at: u32) -> SchedulingRecord {
        SchedulingRecord {
            workload_id_hash: [0x44; 32],
            provider,
            cpu: 1000,
            ram: 512,
            storage: 10,
            scheduled_at,
        }
    }
}

impl Default for TestChain {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ChainVerifier for TestChain {
    fn source_name(&self) -> &'static str {
        "test_mock"
    }

    async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
        Ok(FinalizedHead {
            hash: [7u8; 32],
            number: self.finalized_number.load(Ordering::SeqCst),
        })
    }

    async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
        Ok(RuntimeVersionInfo {
            spec_version: self.spec_version,
            transaction_version: 5,
        })
    }

    async fn lag_status(&self) -> Result<LagStatus, ChainError> {
        let finalized = self.finalized_head().await?;
        let announced = self
            .not_ready
            .load(Ordering::SeqCst)
            .then(|| FinalizedHead {
                hash: [8u8; 32],
                number: finalized.number + 99,
            });
        Ok(LagStatus {
            finalized,
            announced,
            finalized_head_stale: Some(Duration::from_secs(self.stale_secs.load(Ordering::SeqCst))),
        })
    }

    async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
        if self.fail_reads.load(Ordering::SeqCst) {
            return Err(ChainError::NotSynced("mock: reads disabled".into()));
        }
        self.reads.lock().unwrap().push(key.to_vec());
        Ok(self.storage.lock().unwrap().get(key).cloned())
    }

    async fn read_storage_many_finalized(
        &self,
        keys: &[Vec<u8>],
    ) -> Result<Vec<Option<Vec<u8>>>, ChainError> {
        self.grouped_reads.fetch_add(1, Ordering::SeqCst);
        let mut values = Vec::with_capacity(keys.len());
        for key in keys {
            values.push(self.read_storage_finalized(key).await?);
        }
        Ok(values)
    }

    async fn read_storage_keys_paged(
        &self,
        prefix: &[u8],
        count: u32,
        start_key: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, ChainError> {
        self.paged_reads.fetch_add(1, Ordering::SeqCst);
        if self.fail_reads.load(Ordering::SeqCst) {
            return Err(ChainError::NotSynced("mock: reads disabled".into()));
        }
        let mut keys: Vec<Vec<u8>> = self
            .storage
            .lock()
            .unwrap()
            .keys()
            .filter(|key| key.starts_with(prefix))
            .cloned()
            .collect();
        keys.sort();
        if let Some(start) = start_key {
            keys.retain(|key| key.as_slice() > start);
        }
        keys.truncate(count as usize);
        Ok(keys)
    }

    async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
        Ok([0xaa; 32])
    }

    async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
        Ok(self.nonce.fetch_add(1, Ordering::SeqCst))
    }

    async fn submit_extrinsic(&self, extrinsic: &[u8]) -> Result<(), ChainError> {
        self.submissions.lock().unwrap().push(extrinsic.to_vec());
        Ok(())
    }

    fn expected_runtime_version(&self) -> ExpectedRuntimeVersion {
        ExpectedRuntimeVersion {
            spec_version: self.expected_spec_version,
            transaction_version: 5,
        }
    }

    fn max_finality_lag(&self) -> u64 {
        20
    }

    fn max_finality_stale(&self) -> Duration {
        Duration::from_secs(60)
    }
}
