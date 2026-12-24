//! The chain-backed `LogSources` of the log starter (ADR-068 Amendment 2, ADR-053 OW1b). Each read is a
//! blocking call on the starter's own thread (never the executor's): the start runs on a plain thread,
//! so the reads use the runtime's handle.
//!
//! The storage nodes are listed from the finalized chain and the operator's mailboxes, and dialled with the
//! key each node holds at the finalized head (the storage directory on main).

// Wired by the observation switch, after security confirms the gates.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_chain::delivery::{DeliveryOptions, SpecDelivery};
use agent_chain::finalized_cache::{FinalizedHeadCache, HEAD_MAX_AGE, HEAD_REFRESH};
use agent_chain::log_grant_part::LogGrantPart;
use agent_chain::storage_directory::dial_targets;
use agent_chain::storage_mailboxes::list_storage_nodes;
use agent_chain::verifier::ChainVerifier;

use crate::log_starter::{LogSources, StorageNode};

pub struct ChainLogSources {
    verifier: Arc<dyn ChainVerifier>,
    /// The last finalized head the background reader saw, with when it saw it (SG58). The grant
    /// check reads this cell; it never blocks on the chain from inside a task.
    head: FinalizedHeadCache,
    delivery: Arc<SpecDelivery>,
    provider: [u8; 32],
    runtime: tokio::runtime::Handle,
    /// The operator's storage mailboxes and the delivery options the directory reads with.
    operator: Vec<String>,
    options: DeliveryOptions,
}

impl ChainLogSources {
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        delivery: Arc<SpecDelivery>,
        provider: [u8; 32],
        runtime: tokio::runtime::Handle,
        operator: Vec<String>,
        options: DeliveryOptions,
    ) -> Self {
        let head =
            FinalizedHeadCache::start(Arc::clone(&verifier), &runtime, HEAD_REFRESH, HEAD_MAX_AGE);
        Self {
            verifier,
            head,
            delivery,
            provider,
            runtime,
            operator,
            options,
        }
    }
}

impl LogSources for ChainLogSources {
    fn grant_part(&self, lease_id: u64) -> Result<Option<LogGrantPart>, String> {
        self.runtime
            .block_on(self.delivery.fetch_log_grant_part(lease_id, self.provider))
            .map_err(|error| error.to_string())
    }

    fn storage_nodes(&self) -> Result<Vec<StorageNode>, String> {
        let genesis = self.genesis()?;
        let listing = self.runtime.block_on(list_storage_nodes(
            Arc::clone(&self.verifier),
            &self.operator,
            self.options.clone(),
            genesis,
            self.now_unix(),
        ))?;
        let (targets, problems) = dial_targets(&listing);
        if !problems.is_empty() {
            tracing::warn!(
                refused = problems.len(),
                "tenant logs: some storage nodes were not listed"
            );
        }
        Ok(targets
            .into_iter()
            .map(|target| StorageNode {
                account: target.account,
                key: target.key,
                address: target.address.to_string(),
            })
            .collect())
    }

    fn finalized(&self) -> Option<(u64, [u8; 32])> {
        // None when the reader has not seen a head for HEAD_MAX_AGE: the grant then waits (SG58).
        self.head.get().map(|head| (head.number, head.hash))
    }

    fn genesis(&self) -> Result<[u8; 32], String> {
        self.runtime
            .block_on(self.verifier.signing_genesis_hash())
            .map_err(|error| error.to_string())
    }

    fn consumer(&self, lease_id: u64) -> Result<[u8; 32], String> {
        self.runtime
            .block_on(self.verifier.read_lease(lease_id))
            .map_err(|error| error.to_string())?
            .map(|lease| lease.consumer)
            .ok_or_else(|| "the lease has no record on the finalized chain".to_string())
    }

    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0)
    }
}
