//! Lease discovery for the snapshot loop (ADR-057 Amendment 4): the leases this provider holds
//! that are `Active` at the finalized head, with the consumer and the end block of each.
//!
//! Read-only and finalized only. The walk over the leases map is bounded in pages, and a walk
//! that does not end within the bound is reported, so a short list is never taken for a complete
//! one. Nothing calls this yet: the snapshot loop reads it only when its switch is on.

use crate::codec::{self, LeaseState};
use crate::verifier::ChainVerifier;

/// Keys read per chain page, and pages read at most (16384 leases at most per listing).
pub const PAGE_COUNT: u32 = 256;
pub const MAX_PAGES: usize = 64;

/// A lease this provider holds that is `Active`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvidedLease {
    pub lease_id: u64,
    pub consumer: [u8; 32],
    /// The lease's end block, as the finalized chain holds it.
    pub end: u32,
}

/// The provider's active leases, and what was wrong reading the leases map.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProvidedLeases {
    /// In the order the leases map lists them.
    pub leases: Vec<ProvidedLease>,
    pub problems: Vec<String>,
}

/// The leases `provider` holds that are `Active` at the finalized head.
pub async fn active_provided_leases(
    verifier: &dyn ChainVerifier,
    provider: &[u8; 32],
) -> Result<ProvidedLeases, String> {
    active_provided_leases_bounded(verifier, provider, PAGE_COUNT, MAX_PAGES).await
}

/// `active_provided_leases` with its page size and page count given.
async fn active_provided_leases_bounded(
    verifier: &dyn ChainVerifier,
    provider: &[u8; 32],
    page_count: u32,
    max_pages: usize,
) -> Result<ProvidedLeases, String> {
    let prefix = codec::leases_map_prefix();
    let mut ids = Vec::new();
    let mut odd_keys = 0usize;
    let mut cursor: Option<Vec<u8>> = None;
    let mut finished = false;
    for _ in 0..max_pages {
        let page = verifier
            .read_storage_keys_paged(&prefix, page_count, cursor.as_deref())
            .await
            .map_err(|error| format!("the lease list could not be read: {error}"))?;
        let full = page.len() >= page_count as usize;
        let Some(last) = page.last().cloned() else {
            finished = true;
            break;
        };
        for key in page {
            // Sources differ on whether the start key is included.
            if cursor.as_ref().is_some_and(|before| key <= *before) {
                continue;
            }
            match codec::lease_id_from_map_key(&key) {
                Ok(lease_id) => ids.push(lease_id),
                Err(_) => odd_keys += 1,
            }
        }
        cursor = Some(last);
        if !full {
            finished = true;
            break;
        }
    }
    let mut out = ProvidedLeases::default();
    if !finished {
        out.problems.push(format!(
            "the lease list was cut short after {max_pages} pages; some provided leases may be missing"
        ));
    }
    if odd_keys > 0 {
        out.problems.push(format!(
            "{odd_keys} lease key(s) of another shape were skipped"
        ));
    }
    for lease_id in ids {
        let lease = verifier
            .read_lease(lease_id)
            .await
            .map_err(|error| format!("lease {lease_id} could not be read: {error}"))?;
        let Some(lease) = lease else { continue };
        if lease.provider == *provider && lease.state == LeaseState::Active {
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
    use crate::codec::Lease;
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
    async fn only_the_providers_active_leases_are_listed() {
        let leases = Leases::new();
        leases.put(1, PROVIDER, LeaseState::Active, 100);
        leases.put(2, PROVIDER, LeaseState::Completed, 90);
        leases.put(3, OTHER, LeaseState::Active, 120);
        leases.put(4, PROVIDER, LeaseState::Active, 200);
        // A key under the leases map that is not a lease key is skipped and reported.
        let mut odd = codec::leases_map_prefix().to_vec();
        odd.extend_from_slice(&[1, 2, 3]);
        leases.storage.lock().unwrap().insert(odd, vec![0]);

        let found = active_provided_leases(&leases, &PROVIDER).await.unwrap();
        let mut ids: Vec<u64> = found.leases.iter().map(|l| l.lease_id).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![1, 4]);
        let first = found.leases.iter().find(|l| l.lease_id == 1).unwrap();
        assert_eq!(first.consumer, [1u8; 32]);
        assert_eq!(first.end, 100);
        assert!(found
            .problems
            .iter()
            .any(|p| p == "1 lease key(s) of another shape were skipped"));
    }

    #[tokio::test]
    async fn a_walk_cut_short_is_reported() {
        let leases = Leases::new();
        for id in 1..=3u64 {
            leases.put(id, PROVIDER, LeaseState::Active, 100);
        }
        let short = active_provided_leases_bounded(&leases, &PROVIDER, 2, 1)
            .await
            .unwrap();
        assert_eq!(short.leases.len(), 2, "the first page's leases are read");
        assert!(short
            .problems
            .iter()
            .any(|p| p.contains("cut short after 1 pages")));
        let whole = active_provided_leases_bounded(&leases, &PROVIDER, 2, 4)
            .await
            .unwrap();
        assert_eq!(whole.leases.len(), 3);
        assert!(whole.problems.is_empty());
    }
}
