//! ADR-079 §6: who gets a tenant network.
//!
//! [`TenantNetworkPolicy::grant`] is the one place that reads the setting and the
//! excluded accounts. A tenant network is created from the grant it returns, and
//! [`crate::ContainerSpec::network`] only takes a [`TenantNetwork`], which only a
//! grant names. A path that skips the policy therefore does not compile.

use crate::ExecutorError;
use agent_core::{ExecutorSettings, TenantAccount};
use std::collections::HashSet;
use tracing::warn;

const PREFIX: &str = "openinfra-tenant-";

/// Which accounts get a network of their own on this host.
///
/// Not compiled here: the example needs the `test-support` feature (`policy_for_tests`).
/// ```text
/// let settings = agent_core::ExecutorSettings {
///     tenant_networks: true,
///     tenant_network_denied_accounts: Some(Vec::new()),
///     ..Default::default()
/// };
/// let policy = agent_executor::policy_for_tests(&settings).unwrap();
/// let tenant = agent_core::TenantAccount::from_committed_lease([1; 32]);
/// let grant = policy.grant(Some(tenant)).expect("granted");
/// assert!(grant.network().name().starts_with("openinfra-tenant-"));
/// ```
///
/// Neither a grant nor a network name can be written by hand:
///
/// ```compile_fail
/// let tenant = agent_core::TenantAccount::from_committed_lease([1; 32]);
/// let grant = agent_executor::TenantNetworkGrant(tenant);
/// ```
///
/// ```compile_fail
/// let network = agent_executor::TenantNetwork("openinfra-tenant-x".to_string());
/// ```
#[derive(Debug)]
pub struct TenantNetworkPolicy {
    enabled: bool,
    denied: HashSet<[u8; 32]>,
}

/// The right to put `tenant`'s workloads on their own network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantNetworkGrant(TenantAccount);

/// The name of a tenant's network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantNetwork(String);

impl TenantNetworkPolicy {
    /// With tenant networks on, the list of excluded accounts must have been
    /// written: the Agent cannot know which accounts submit for several people,
    /// so silence is not taken to mean none.
    /// Built only by the executor from its own settings (ADR-079 §6). Other crates get a policy
    /// from the executor (`DockerExecutor::tenant_policy`), or in their tests through the
    /// `test-support` feature, never from settings of their own.
    pub(crate) fn from_settings(settings: &ExecutorSettings) -> Result<Self, ExecutorError> {
        let denied = match &settings.tenant_network_denied_accounts {
            Some(denied) => denied.as_slice(),
            None if settings.tenant_networks => {
                return Err(ExecutorError::InvalidRequest(
                    "executor.tenant_networks is on but \
                     executor.tenant_network_denied_accounts \
                     (OPENINFRA_AGENT_TENANT_NETWORK_DENIED_ACCOUNTS) is not set: list in it the \
                     Control Plane's account and every other account that submits workloads for \
                     several people, or set it to an empty list (`[]`, or `none` in the \
                     variable) if there is none"
                        .to_string(),
                ))
            }
            None => &[],
        };
        if settings.tenant_networks && denied.is_empty() {
            warn!(
                "executor.tenant_network_denied_accounts is empty: every account gets a tenant \
                 network, including one that submits workloads for several people"
            );
        }
        let denied = denied
            .iter()
            .map(|text| {
                let mut account = [0; 32];
                hex::decode_to_slice(text.strip_prefix("0x").unwrap_or(text), &mut account)
                    .map_err(|_| {
                        ExecutorError::InvalidRequest(format!(
                            "tenant_network_denied_accounts: {text:?} is not an account of 64 \
                             hex digits"
                        ))
                    })?;
                Ok(account)
            })
            .collect::<Result<_, ExecutorError>>()?;
        Ok(Self {
            enabled: settings.tenant_networks,
            denied,
        })
    }

    /// `None`: the workload belongs on the shared network. That is the answer
    /// without a verified tenant, with tenant networks off, and for an excluded
    /// account.
    pub fn grant(&self, tenant: Option<TenantAccount>) -> Option<TenantNetworkGrant> {
        tenant
            .filter(|tenant| self.enabled && !self.denied.contains(&tenant.account()))
            .map(TenantNetworkGrant)
    }
}

impl TenantNetworkGrant {
    pub fn tenant(&self) -> TenantAccount {
        self.0
    }

    pub fn network(&self) -> TenantNetwork {
        TenantNetwork(name_of(self.0))
    }
}

impl TenantNetwork {
    pub fn name(&self) -> &str {
        &self.0
    }
}

pub(crate) fn name_of(tenant: TenantAccount) -> String {
    format!("{PREFIX}{}", hex::encode(tenant.account()))
}

/// The tenant a network is named after, if it is named as a tenant's.
pub(crate) fn account_of(name: &str) -> Option<TenantAccount> {
    let mut account = [0; 32];
    hex::decode_to_slice(name.strip_prefix(PREFIX)?, &mut account).ok()?;
    Some(TenantAccount::from_committed_lease(account))
}

/// Test support for other crates: a policy from settings. Compiled only with the `test-support`
/// feature, which no production build enables.
#[cfg(any(test, feature = "test-support"))]
pub fn policy_for_tests(settings: &ExecutorSettings) -> Result<TenantNetworkPolicy, ExecutorError> {
    TenantNetworkPolicy::from_settings(settings)
}
