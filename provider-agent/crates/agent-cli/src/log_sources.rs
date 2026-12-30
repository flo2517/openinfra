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
use agent_chain::storage_directory::{dial_targets_with, Listing};
use agent_chain::storage_mailboxes::list_storage_nodes;
use agent_chain::verifier::ChainVerifier;

use crate::log_starter::{LogSources, StorageNode};

pub struct ChainLogSources {
    verifier: Arc<dyn ChainVerifier>,
    /// The finalized head, read by a background task (SG58). `finalized` never waits on the chain.
    head: FinalizedHeadCache,
    delivery: Arc<SpecDelivery>,
    provider: [u8; 32],
    runtime: tokio::runtime::Handle,
    /// The operator's storage mailboxes and the delivery options the directory reads with.
    operator: Vec<String>,
    options: DeliveryOptions,
    /// ADR-044 Amendment 10: the keys in force and their periods.
    key_changes: agent_chain::key_change_store::KeyChangeStore,
}

impl ChainLogSources {
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        delivery: Arc<SpecDelivery>,
        provider: [u8; 32],
        runtime: tokio::runtime::Handle,
        operator: Vec<String>,
        options: DeliveryOptions,
        key_changes: agent_chain::key_change_store::KeyChangeStore,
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
            key_changes,
        }
    }
}

/// The nodes of a listing the log writer may dial. `allow_non_public_locators_dev` applies here as it does to
/// the delivery locators and the image layers: off, a loopback or private address is left out.
fn nodes_to_dial(listing: &Listing, options: &DeliveryOptions) -> Vec<StorageNode> {
    let (targets, problems) = dial_targets_with(listing, options.allow_non_public_locators_dev);
    if !problems.is_empty() {
        tracing::warn!(
            refused = problems.len(),
            "tenant logs: some storage nodes were not listed"
        );
    }
    targets
        .into_iter()
        .map(|target| StorageNode {
            account: target.account,
            key: target.key,
            address: target.address.to_string(),
        })
        .collect()
}

impl LogSources for ChainLogSources {
    fn grant_part(&self, lease_id: u64) -> Result<Option<(LogGrantPart, [u8; 32])>, String> {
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
        Ok(nodes_to_dial(&listing, &self.options))
    }

    fn finalized(&self) -> Option<(u64, [u8; 32])> {
        // Read from the cache, never from the chain: the grant check runs inside a task (SG58).
        self.head.get().map(|head| (head.number, head.hash))
    }

    fn standing(
        &self,
        lease_id: u64,
        signer: [u8; 32],
    ) -> Result<agent_chain::key_change_store::Standing, String> {
        // The lease and the key in force at one head, as the grant was read (ADR-044 Amendment 10).
        let (view, in_force) = self
            .runtime
            .block_on(agent_chain::callerauth_leases::read_lease_and_signer(
                self.verifier.as_ref(),
                lease_id,
            ))
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "the lease has no record on the finalized chain".to_string())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        let head = self.finalized().map(|(number, _)| number);
        self.key_changes
            .standing(&view.consumer, &in_force, &signer, head, now)
    }

    fn genesis(&self) -> Result<[u8; 32], String> {
        self.runtime
            .block_on(self.verifier.signing_genesis_hash())
            .map_err(|error| error.to_string())
    }

    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_chain::storage_directory::Verified;

    #[test]
    fn a_loopback_storage_node_is_dialled_only_with_the_dev_switch() {
        let account = [3u8; 32];
        let listing = Listing {
            records: vec![(
                account,
                Verified {
                    account,
                    key: [33u8; 32],
                    signed_at: 1,
                    address: "127.0.0.1:7000".to_owned(),
                },
            )],
            problems: Vec::new(),
        };
        let mut options = DeliveryOptions::default();
        assert!(nodes_to_dial(&listing, &options).is_empty());
        options.allow_non_public_locators_dev = true;
        let nodes = nodes_to_dial(&listing, &options);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].address, "127.0.0.1:7000");
    }
}
