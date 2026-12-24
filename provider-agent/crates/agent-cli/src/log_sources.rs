//! The chain-backed `LogSources` of the log starter (ADR-068 Amendment 2, ADR-053 OW1b). Each read is a
//! blocking call on the starter's own thread (never the executor's): the start runs on a plain thread,
//! so the reads use the runtime's handle.
//!
//! The storage node list is not read yet: the storage directory is not on main. Until it is, `storage_nodes`
//! refuses with that reason, so no log session starts (the write quorum is never reached).

// Wired by the observation switch, after security confirms the gates.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_chain::delivery::SpecDelivery;
use agent_chain::log_grant_part::LogGrantPart;
use agent_chain::verifier::ChainVerifier;

use crate::log_starter::{LogSources, StorageNode};

pub struct ChainLogSources {
    verifier: Arc<dyn ChainVerifier>,
    delivery: Arc<SpecDelivery>,
    provider: [u8; 32],
    runtime: tokio::runtime::Handle,
}

impl ChainLogSources {
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        delivery: Arc<SpecDelivery>,
        provider: [u8; 32],
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            verifier,
            delivery,
            provider,
            runtime,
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
        Err("the storage node directory is not on main yet: no log session can reach a write quorum".to_string())
    }

    fn finalized(&self) -> Option<(u64, [u8; 32])> {
        self.runtime
            .block_on(self.verifier.finalized_head())
            .ok()
            .map(|head| (head.number, head.hash))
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
