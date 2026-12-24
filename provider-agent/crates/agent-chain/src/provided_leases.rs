//! Lease discovery for the snapshot loop (ADR-057 Amendment 4): the leases this provider holds
//! that are `Active` at the finalized head and not yet ended, with the consumer and the end
//! block of each.
//!
//! The caller names the leases to read: the Agent's own, from its local records. The leases map
//! is not walked, so a lease this Agent does not run is never read. Each named lease is read
//! once, at the finalized head, and is listed only if it is this provider's, `Active`, and its
//! end block is after the finalized head. Nothing calls this yet: the snapshot loop reads it
//! only when its switch is on.

use std::collections::BTreeSet;

use crate::codec::LeaseState;
use crate::verifier::ChainVerifier;

/// The most leases one listing reads. An Agent that runs more than this reports the rest.
pub const MAX_LEASES: usize = 4096;

/// A lease this provider holds that is `Active` and not yet ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvidedLease {
    pub lease_id: u64,
    pub consumer: [u8; 32],
    /// The lease's end block, as the finalized chain holds it.
    pub end: u32,
}

/// The provider's active leases among those named, and what was wrong reading them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProvidedLeases {
    /// In lease-id order.
    pub leases: Vec<ProvidedLease>,
    pub problems: Vec<String>,
}

/// The leases among `lease_ids` that `provider` holds, is `Active` on, and has not ended by the
/// finalized head.
pub async fn active_provided_leases(
    verifier: &dyn ChainVerifier,
    provider: &[u8; 32],
    lease_ids: &[u64],
) -> Result<ProvidedLeases, String> {
    let head = verifier
        .finalized_head()
        .await
        .map_err(|error| format!("the finalized head could not be read: {error}"))?
        .number;
    let named: BTreeSet<u64> = lease_ids.iter().copied().collect();
    let mut out = ProvidedLeases::default();
    if named.len() > MAX_LEASES {
        out.problems.push(format!(
            "only the first {MAX_LEASES} of {} leases were read",
            named.len()
        ));
    }
    for lease_id in named.into_iter().take(MAX_LEASES) {
        let lease = verifier
            .read_lease(lease_id)
            .await
            .map_err(|error| format!("lease {lease_id} could not be read: {error}"))?;
        let Some(lease) = lease else { continue };
        let not_ended = u64::from(lease.end) > head;
        if lease.provider == *provider && lease.state == LeaseState::Active && not_ended {
            out.leases.push(ProvidedLease {
                lease_id,
                consumer: lease.consumer,
                end: lease.end,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{self, Lease};
    use crate::verifier::{ChainError, FinalizedHead, LagStatus, RuntimeVersionInfo};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    const PROVIDER: [u8; 32] = [7; 32];
    const OTHER: [u8; 32] = [8; 32];

    /// A finalized leases map: storage key to value.
    struct Leases {
        storage: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    }

    impl Leases {
        fn new() -> Self {
            Leases {
                storage: Mutex::new(BTreeMap::new()),
            }
        }

        fn put(&self, lease_id: u64, provider: [u8; 32], state: LeaseState, end: u32) {
            let lease = Lease {
                provider,
                consumer: [lease_id as u8; 32],
                resource_hash: [0; 32],
                start: 1,
                end,
                state,
            };
            self.storage
                .lock()
                .unwrap()
                .insert(codec::leases_storage_key(lease_id), lease.encode());
        }
    }

    #[async_trait::async_trait]
    impl ChainVerifier for Leases {
        fn source_name(&self) -> &'static str {
            "mock"
        }
        async fn finalized_head(&self) -> Result<FinalizedHead, ChainError> {
            Ok(FinalizedHead {
                hash: [7u8; 32],
                number: 100,
            })
        }
        async fn runtime_version(&self) -> Result<RuntimeVersionInfo, ChainError> {
            Ok(RuntimeVersionInfo {
                spec_version: 1,
                transaction_version: 1,
            })
        }
        async fn lag_status(&self) -> Result<LagStatus, ChainError> {
            Ok(LagStatus {
                finalized: FinalizedHead {
                    hash: [7u8; 32],
                    number: 100,
                },
                announced: None,
                finalized_head_stale: None,
            })
        }
        async fn read_storage_finalized(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
            Ok(self.storage.lock().unwrap().get(key).cloned())
        }
        async fn read_storage_keys_paged(
            &self,
            prefix: &[u8],
            count: u32,
            start_key: Option<&[u8]>,
        ) -> Result<Vec<Vec<u8>>, ChainError> {
            let storage = self.storage.lock().unwrap();
            Ok(storage
                .keys()
                .filter(|key| key.starts_with(prefix))
                .filter(|key| start_key.is_none_or(|start| key.as_slice() > start))
                .take(count as usize)
                .cloned()
                .collect())
        }
        async fn signing_genesis_hash(&self) -> Result<[u8; 32], ChainError> {
            Ok([42; 32])
        }
        async fn account_nonce(&self, _account: &[u8; 32]) -> Result<u64, ChainError> {
            Ok(0)
        }
        async fn submit_extrinsic(&self, _extrinsic: &[u8]) -> Result<(), ChainError> {
            Ok(())
        }
        fn expected_runtime_version(&self) -> crate::verifier::ExpectedRuntimeVersion {
            crate::verifier::ExpectedRuntimeVersion {
                spec_version: 1,
                transaction_version: 1,
            }
        }
        fn max_finality_lag(&self) -> u64 {
            20
        }
        fn max_finality_stale(&self) -> std::time::Duration {
            std::time::Duration::from_secs(60)
        }
    }

    #[tokio::test]
    async fn only_the_providers_active_unended_leases_among_those_named_are_listed() {
        let leases = Leases::new();
        leases.put(1, PROVIDER, LeaseState::Active, 150);
        leases.put(2, PROVIDER, LeaseState::Completed, 150);
        leases.put(3, OTHER, LeaseState::Active, 150);
        leases.put(4, PROVIDER, LeaseState::Active, 200);
        leases.put(5, PROVIDER, LeaseState::Active, 100);

        let found = active_provided_leases(&leases, &PROVIDER, &[1, 2, 3, 4, 5])
            .await
            .unwrap();
        let ids: Vec<u64> = found.leases.iter().map(|l| l.lease_id).collect();
        assert_eq!(ids, vec![1, 4]);
        assert_eq!(found.leases[0].consumer, [1u8; 32]);
        assert_eq!(found.leases[0].end, 150);
        assert!(found.problems.is_empty());
    }

    #[tokio::test]
    async fn a_lease_that_is_not_named_is_never_read() {
        let leases = Leases::new();
        leases.put(1, PROVIDER, LeaseState::Active, 150);
        leases.put(6, PROVIDER, LeaseState::Active, 150);
        let found = active_provided_leases(&leases, &PROVIDER, &[1])
            .await
            .unwrap();
        let ids: Vec<u64> = found.leases.iter().map(|l| l.lease_id).collect();
        assert_eq!(ids, vec![1], "lease 6 is not named, so it is not listed");
    }

    #[tokio::test]
    async fn a_lease_ends_at_its_end_block_not_after() {
        // The finalized head in the fake is block 100.
        let leases = Leases::new();
        leases.put(7, PROVIDER, LeaseState::Active, 100);
        leases.put(8, PROVIDER, LeaseState::Active, 101);
        let found = active_provided_leases(&leases, &PROVIDER, &[7, 8])
            .await
            .unwrap();
        let ids: Vec<u64> = found.leases.iter().map(|l| l.lease_id).collect();
        assert_eq!(ids, vec![8], "a lease whose end is the head has ended");
    }

    #[tokio::test]
    async fn more_leases_than_the_bound_are_reported() {
        let leases = Leases::new();
        let ids: Vec<u64> = (1..=(MAX_LEASES as u64 + 1)).collect();
        let found = active_provided_leases(&leases, &PROVIDER, &ids)
            .await
            .unwrap();
        assert!(found
            .problems
            .iter()
            .any(|p| p == "only the first 4096 of 4097 leases were read"));
    }
}
