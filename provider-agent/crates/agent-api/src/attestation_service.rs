//! ADR-039 Amendment 1 (issue #339): a tenant reads the attestation chain of
//! its own workloads from the provider's Agent.
//!
//! The handler takes the account only from `VerifiedAccount`, which the caller
//! gate (ADR-067) puts in the request extensions. A request without it is
//! refused. The caller must be the consumer of the lease, and the workload must
//! run under that lease. Pages are at most `MAX_PAGE_SIZE` entries.
//!
//! NOT REGISTERED in any router. On this branch the Portal gate lets a Portal
//! reach every registered path, so this service must stay unregistered until the
//! ADR-067 tenant gate lists its method after security review, on the tenant
//! listener and never on the Portal's.

use std::sync::Arc;

use agent_chain::verifier::ChainVerifier;
use agent_core::local_state::LocalState;
use prost::Message;
use tonic::{Request, Response, Status};

use crate::openinfra::attestation::v1::{
    attestation_service_server::AttestationService as AttestationRpc, GetAttestationChainRequest,
    GetAttestationChainResponse,
};
use crate::openinfra::shared::v1::EventEnvelope;

/// The most entries one page can carry.
pub const MAX_PAGE_SIZE: u32 = 100;
const DEFAULT_PAGE_SIZE: u32 = 50;

/// The account of the verified tenant caller. Inserted by the caller gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAccount(pub [u8; 32]);

pub struct AttestationService {
    local_state: Arc<LocalState>,
    chain: Arc<dyn ChainVerifier>,
    provider_id: String,
}

impl AttestationService {
    pub fn new(
        local_state: Arc<LocalState>,
        chain: Arc<dyn ChainVerifier>,
        provider_id: String,
    ) -> Self {
        Self {
            local_state,
            chain,
            provider_id,
        }
    }

    /// One page of a workload's chain for `account`.
    pub async fn chain_page(
        &self,
        account: [u8; 32],
        request: &GetAttestationChainRequest,
    ) -> Result<GetAttestationChainResponse, Status> {
        let page = match request.page_size {
            0 => DEFAULT_PAGE_SIZE,
            size if size > MAX_PAGE_SIZE => {
                return Err(Status::invalid_argument(format!(
                    "page_size must be at most {MAX_PAGE_SIZE}"
                )))
            }
            size => size,
        } as usize;

        let lease = self
            .chain
            .read_lease(request.lease_id)
            .await
            .map_err(|e| Status::unavailable(format!("chain read failed: {e}")))?
            .ok_or_else(|| Status::not_found("lease is not on chain"))?;
        if lease.consumer != account {
            return Err(Status::permission_denied(
                "the caller is not the consumer of this lease",
            ));
        }

        let record = self
            .local_state
            .workload(&request.workload_id)
            .map_err(|_| Status::not_found("workload is not on this Agent"))?;
        if record.lease_id != request.lease_id.to_string() {
            return Err(Status::not_found("workload is not under this lease"));
        }

        let subject = format!("{}:{}", self.provider_id, request.workload_id);
        // One extra row tells whether another page follows.
        let mut rows = self
            .local_state
            .attestation_entries(subject.as_bytes(), request.after_sequence, page + 1)
            .map_err(|e| Status::internal(format!("attestation store read failed: {e}")))?;
        let has_more = rows.len() > page;
        rows.truncate(page);
        let next_after_sequence = rows
            .last()
            .map_or(request.after_sequence, |(sequence, _)| *sequence);
        let entries = rows
            .into_iter()
            .map(|(_, encoded)| {
                EventEnvelope::decode(encoded.as_slice())
                    .map_err(|_| Status::internal("stored attestation entry is corrupt"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(GetAttestationChainResponse {
            entries,
            next_after_sequence,
            has_more,
        })
    }
}

#[tonic::async_trait]
impl AttestationRpc for AttestationService {
    async fn get_attestation_chain(
        &self,
        request: Request<GetAttestationChainRequest>,
    ) -> Result<Response<GetAttestationChainResponse>, Status> {
        let account = request
            .extensions()
            .get::<VerifiedAccount>()
            .copied()
            .ok_or_else(|| Status::unauthenticated("no verified caller"))?;
        let response = self.chain_page(account.0, request.get_ref()).await?;
        Ok(Response::new(response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openinfra::shared::v1::ChainAnchor;
    use crate::tests::workload_record;
    use agent_chain::codec::{Lease, LeaseState};
    use agent_chain::verifier::{ChainError, FinalizedHead, LagStatus, RuntimeVersionInfo};
    use agent_core::local_state::LocalState;
    use agent_core::local_state::WorkloadPhase;

    /// Answers the lease read. Every other read is outside this handler.
    struct LeaseChain {
        consumer: [u8; 32],
    }

    #[async_trait::async_trait]
    impl ChainVerifier for LeaseChain {
        fn source_name(&self) -> &'static str {
            "test"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            unimplemented!("not read by the attestation handler")
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            unimplemented!("not read by the attestation handler")
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            unimplemented!("not read by the attestation handler")
        }
        async fn read_storage_finalized(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            unimplemented!("not read by the attestation handler")
        }
        async fn read_storage_keys_paged(
            &self,
            _prefix: &[u8],
            _count: u32,
            _start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            unimplemented!("not read by the attestation handler")
        }
        async fn read_lease(&self, _lease_id: u64) -> Result<Option<Lease>, ChainError> {
            Ok(Some(Lease {
                provider: [0u8; 32],
                consumer: self.consumer,
                resource_hash: [0u8; 32],
                start: 1,
                end: 100,
                state: LeaseState::Active,
            }))
        }
        fn genesis_hash(&self) -> Option<[u8; 32]> {
            None
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            unimplemented!("not read by the attestation handler")
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            unimplemented!("not read by the attestation handler")
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            unimplemented!("not read by the attestation handler")
        }
        fn expected_runtime_version(&self) -> agent_chain::verifier::ExpectedRuntimeVersion {
            unimplemented!("not read by the attestation handler")
        }
        fn max_finality_lag(&self) -> u64 {
            unimplemented!("not read by the attestation handler")
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            unimplemented!("not read by the attestation handler")
        }
    }

    const CONSUMER: [u8; 32] = [5u8; 32];

    /// A Local state with workload w1 under lease 9, and three entries.
    fn fixture(consumer: [u8; 32]) -> (AttestationService, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(LocalState::open(dir.path()).unwrap());
        state
            .reserve_workload(&workload_record("w1", "9", WorkloadPhase::Running), 8)
            .unwrap();
        for sequence in 1..=3u64 {
            let envelope = EventEnvelope {
                event_id: format!("id-{sequence}"),
                event_type: "RUNNING".to_string(),
                subject_type: "PROVIDER_ATTESTED".to_string(),
                subject_id: b"provider-a:w1".to_vec(),
                sequence,
                chain_anchor: Some(ChainAnchor {
                    lease_id: 9,
                    block_hash: vec![7u8; 32],
                }),
                ..Default::default()
            };
            state
                .record_attestation_entry(b"provider-a:w1", sequence, &envelope.encode_to_vec())
                .unwrap();
        }
        let service = AttestationService::new(
            state,
            Arc::new(LeaseChain { consumer }),
            "provider-a".to_string(),
        );
        (service, dir)
    }

    fn request(page_size: u32, after_sequence: u64) -> GetAttestationChainRequest {
        GetAttestationChainRequest {
            workload_id: "w1".to_string(),
            lease_id: 9,
            after_sequence,
            page_size,
        }
    }

    #[tokio::test]
    async fn a_call_without_a_verified_account_is_refused() {
        let (service, _dir) = fixture(CONSUMER);
        let status = AttestationRpc::get_attestation_chain(&service, Request::new(request(0, 0)))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn the_consumer_reads_its_workload_chain_in_pages() {
        let (service, _dir) = fixture(CONSUMER);
        let first = service.chain_page(CONSUMER, &request(2, 0)).await.unwrap();
        assert_eq!(first.entries.len(), 2);
        assert!(first.has_more);
        assert_eq!(first.next_after_sequence, 2);

        let second = service
            .chain_page(CONSUMER, &request(2, first.next_after_sequence))
            .await
            .unwrap();
        assert_eq!(second.entries.len(), 1);
        assert!(!second.has_more);
        assert_eq!(second.entries[0].sequence, 3);
    }

    #[tokio::test]
    async fn another_account_is_refused_even_for_a_real_lease() {
        let (service, _dir) = fixture(CONSUMER);
        let status = service
            .chain_page([6u8; 32], &request(0, 0))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn an_oversized_page_is_refused() {
        let (service, _dir) = fixture(CONSUMER);
        let status = service
            .chain_page(CONSUMER, &request(MAX_PAGE_SIZE + 1, 0))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn a_workload_under_another_lease_is_not_found() {
        let (service, _dir) = fixture(CONSUMER);
        let mut other = request(0, 0);
        other.lease_id = 10;
        let status = service.chain_page(CONSUMER, &other).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::NotFound);
    }
}
