//! The Agent's return route for the snapshot driver (ADR-057 Amendment 8): the driver's synchronous
//! [`ReturnRoute`] over the agent-chain return channel. The route owns the runtime its calls run
//! on, as the Docker runtime does, so the driver must be called from a thread that is not itself
//! inside an async runtime.
//!
//! The lease's mailboxes are read from the chain on each call. Sends are rare, and a lease's
//! locators can change between two of them, so nothing is cached.

use std::sync::Arc;

use agent_chain::delivery::DeliveryOptions;
use agent_chain::return_channel::{ReturnChannel, ReturnOutcome};
use agent_chain::verifier::ChainVerifier;

use crate::driver::{PutError, ReturnRoute};

/// The largest body a held-entry read accepts. The mailbox refuses a return above 1 MiB, so a
/// longer answer cannot be the entry.
pub const MAX_RETURN_ENTRY: usize = 1 << 20;

/// The return route over the lease's mailboxes.
pub struct MailboxReturnRoute {
    verifier: Arc<dyn ChainVerifier>,
    operator: Vec<String>,
    options: DeliveryOptions,
    runtime: tokio::runtime::Runtime,
}

impl MailboxReturnRoute {
    /// The route for the operator's mailboxes and the chain's lease locators. An error when the
    /// runtime cannot start.
    pub fn new(
        verifier: Arc<dyn ChainVerifier>,
        operator: Vec<String>,
        options: DeliveryOptions,
    ) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            verifier,
            operator,
            options,
            runtime,
        })
    }

    fn open(&self, lease_id: u64) -> Result<ReturnChannel, String> {
        self.runtime.block_on(ReturnChannel::open(
            Arc::clone(&self.verifier),
            &self.operator,
            self.options.clone(),
            lease_id,
        ))
    }
}

impl ReturnRoute for MailboxReturnRoute {
    fn put(&self, lease_id: u64, entry: &[u8]) -> Result<(), PutError> {
        // A lease with no mailbox named yet is a wait: the chain may name one later.
        let channel = self.open(lease_id).map_err(PutError::Later)?;
        match self.runtime.block_on(channel.put(lease_id, entry)) {
            ReturnOutcome::Taken => Ok(()),
            ReturnOutcome::Refused(reason) => Err(PutError::Refused(reason)),
            ReturnOutcome::Later(reason) => Err(PutError::Later(reason)),
        }
    }

    fn held(&self, lease_id: u64, sequence: u64) -> Result<Option<Vec<u8>>, String> {
        let channel = self.open(lease_id)?;
        self.runtime
            .block_on(channel.held(lease_id, sequence, MAX_RETURN_ENTRY))
    }
}
