//! ADR-069 Amendment 3: the Agent's signed lease endpoint records.
//!
//! For each lease this Agent serves that is Active on the finalized chain, the Agent signs
//! the address a gateway may dial for that lease, and the record is PUT to the network's
//! published mailboxes. The loop is off unless the operator sets `agent.lease_records` in
//! config.yaml AND starts the Agent with `--lease-records`. It runs on TLS only, like the
//! ADR-013 endpoint publisher. The chain is read for `pallet-lease::Leases` only, at the
//! finalized head (ADR-044 §2). When any read fails, the pass changes nothing.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_chain::callerauth_leases::read_finalized_lease;
use agent_chain::verifier::ChainVerifier;
use agent_core::callerauth::{LeaseView, LeaseViewState};
use agent_core::endpoint_publisher::{MailboxUrl, TlsConnect};
use agent_core::lease_record_publisher::{LeaseRecordPublisher, LeaseSpec, Sent, SignedAtStore};
use agent_core::local_state::LocalState;
use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use tracing::{debug, error, info, warn};

use crate::endpoint_publish;
use crate::network_mailboxes;

/// How often the loop looks at the local leases and the chain.
pub const TICK_SECS: u64 = 10;
/// One PUT, per mailbox, bounded.
const PUT_TIMEOUT: Duration = Duration::from_secs(10);
const GENESIS_RETRY: Duration = Duration::from_secs(30);
/// The lifetime of each record: the gateway's bound (MaxLeaseRecordLifetime = 3600 s).
pub const LIFETIME_SECS: u32 = 3600;

/// The mailboxes of the network's published list and their TLS connector.
pub struct Settings {
    pub mailboxes: Vec<MailboxUrl>,
    pub tls: Arc<TlsConnect>,
}

impl Settings {
    /// `Ok(None)` when the chain spec publishes no mailbox: the loop stays off.
    pub fn load(published: Option<&serde_json::Value>) -> Result<Option<Self>> {
        let Some(value) = published else {
            return Ok(None);
        };
        let list = network_mailboxes::parse(value).context("the chain spec's mailbox list")?;
        if list.entries.is_empty() {
            return Ok(None);
        }
        let bundle = list
            .entries
            .iter()
            .map(|entry| entry.ca_pem.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let tls = endpoint_publish::tls_connector(bundle.as_bytes())?;
        Ok(Some(Self {
            mailboxes: list.entries.into_iter().map(|entry| entry.url).collect(),
            tls,
        }))
    }
}

/// What the loop signs with: the identity seed, the served TLS key's pin (the record's
/// key_fingerprint) and the record endpoint (`host:port`).
pub struct Inputs {
    pub seed: [u8; 32],
    pub key_fingerprint: [u8; 32],
    pub host_port: String,
    pub store_path: PathBuf,
}

/// The port of a record endpoint (`host:port` or `[v6]:port`). The record's port must be the
/// endpoint's port, so it is read from the same string that is signed.
pub fn port_of(host_port: &str) -> Result<u16> {
    let (_, port) = host_port
        .rsplit_once(':')
        .context("the record endpoint has no port")?;
    port.parse::<u16>()
        .with_context(|| format!("the record endpoint's port {port:?} is not a port"))
}

/// The lease specs to publish: one per lease that is Active on the chain and belongs to this
/// provider. A lease that is not Active, is missing, or is someone else's is left out, so
/// the publisher forgets it (LP10).
pub fn live_specs(
    reads: &[(u64, Option<LeaseView>)],
    provider: [u8; 32],
    genesis: [u8; 32],
    key_fingerprint: [u8; 32],
    host_port: &str,
    port: u16,
) -> Vec<LeaseSpec> {
    reads
        .iter()
        .filter_map(|(lease_id, view)| {
            let view = view.as_ref()?;
            if !matches!(view.state, LeaseViewState::Active) || view.provider != provider {
                return None;
            }
            Some(LeaseSpec {
                lease_id: *lease_id,
                provider,
                genesis,
                port,
                key_fingerprint,
                lifetime: LIFETIME_SECS,
                host_port: host_port.to_string(),
            })
        })
        .collect()
}

/// Starts the loop. Errors only when the record endpoint has no port.
pub fn spawn(
    settings: Settings,
    inputs: Inputs,
    chain: Arc<dyn ChainVerifier>,
    local: Arc<LocalState>,
) -> Result<()> {
    let port = port_of(&inputs.host_port)?;
    tokio::spawn(run(settings, inputs, port, chain, local));
    Ok(())
}

async fn run(
    settings: Settings,
    inputs: Inputs,
    port: u16,
    chain: Arc<dyn ChainVerifier>,
    local: Arc<LocalState>,
) {
    let provider = SigningKey::from_bytes(&inputs.seed)
        .verifying_key()
        .to_bytes();
    let genesis = await_genesis(chain.as_ref()).await;
    let mut publisher = LeaseRecordPublisher::new(SignedAtStore::new(inputs.store_path.clone()));
    let mut ticker = tokio::time::interval(Duration::from_secs(TICK_SECS));
    info!(
        mailboxes = settings.mailboxes.len(),
        "lease record publisher started"
    );
    loop {
        ticker.tick().await;
        let now = unix_now();
        let ids = match local_lease_ids(&local) {
            Ok(ids) => ids,
            Err(error) => {
                warn!(%error, "lease record publisher: the local leases could not be read");
                continue;
            }
        };
        let mut reads = Vec::with_capacity(ids.len());
        let mut failed = false;
        for id in ids {
            match read_finalized_lease(chain.as_ref(), id).await {
                Ok(view) => reads.push((id, view)),
                Err(error) => {
                    warn!(lease = id, %error, "lease record publisher: the finalized lease read failed; no lease changes this pass");
                    failed = true;
                    break;
                }
            }
        }
        let leases = (!failed).then(|| {
            live_specs(
                &reads,
                provider,
                genesis,
                inputs.key_fingerprint,
                &inputs.host_port,
                port,
            )
        });
        let seed = inputs.seed;
        let mailboxes = settings.mailboxes.clone();
        let tls = Arc::clone(&settings.tls);
        // The step blocks on its PUTs, so it runs off the async runtime.
        let (returned, results) = match tokio::task::spawn_blocking(move || {
            let results = publisher.step(
                now,
                &seed,
                leases.as_deref(),
                &mailboxes,
                PUT_TIMEOUT,
                Some(&*tls),
            );
            (publisher, results)
        })
        .await
        {
            Ok(pair) => pair,
            Err(error) => {
                error!(%error, "lease record publisher stopped: the pass panicked");
                return;
            }
        };
        publisher = returned;
        for (lease, result) in results {
            match result {
                Ok(Sent::Signed(why)) => {
                    info!(lease, ?why, "lease record: signed and sent")
                }
                Ok(Sent::Resent) => debug!(lease, "lease record: sent again"),
                Err(error) => {
                    warn!(lease, ?error, "lease record publisher: a step failed")
                }
            }
        }
    }
}

/// The lease ids of the workloads this Agent holds. A lease with no workload here is not
/// published for.
fn local_lease_ids(local: &LocalState) -> Result<Vec<u64>> {
    let mut ids = BTreeSet::new();
    for record in local.workloads()? {
        match record.lease_id.parse::<u64>() {
            Ok(id) => {
                ids.insert(id);
            }
            Err(_) => {
                warn!(lease_id = %record.lease_id, "lease record publisher: a workload's lease id is not a number")
            }
        }
    }
    Ok(ids.into_iter().collect())
}

async fn await_genesis(chain: &dyn ChainVerifier) -> [u8; 32] {
    loop {
        match chain.signing_genesis_hash().await {
            Ok(hash) => return hash,
            Err(error) => {
                warn!(%error, "lease record publisher: the chain genesis is not available yet; retrying");
                tokio::time::sleep(GENESIS_RETRY).await;
            }
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(provider: [u8; 32], state: LeaseViewState) -> Option<LeaseView> {
        Some(LeaseView::new(provider, [9u8; 32], state))
    }

    #[test]
    fn only_an_active_lease_of_this_provider_is_published() {
        let me = [1u8; 32];
        let other = [2u8; 32];
        let reads = vec![
            (1, view(me, LeaseViewState::Active)),
            (2, view(me, LeaseViewState::Ended)),
            (3, view(me, LeaseViewState::Created)),
            (4, view(other, LeaseViewState::Active)),
            (5, None),
        ];
        let specs = live_specs(&reads, me, [7u8; 32], [8u8; 32], "203.0.113.5:8443", 8443);
        let ids: Vec<u64> = specs.iter().map(|s| s.lease_id).collect();
        assert_eq!(ids, vec![1]);
        assert_eq!(specs[0].port, 8443);
        assert_eq!(specs[0].lifetime, LIFETIME_SECS);
        assert_eq!(specs[0].host_port, "203.0.113.5:8443");
    }

    #[test]
    fn the_port_is_the_endpoints_port() {
        assert_eq!(port_of("203.0.113.5:8443").unwrap(), 8443);
        assert_eq!(port_of("[2001:db8::1]:443").unwrap(), 443);
        assert!(port_of("203.0.113.5").is_err());
        assert!(port_of("203.0.113.5:notaport").is_err());
    }

    #[test]
    fn no_published_list_means_the_loop_is_off() {
        assert!(Settings::load(None).unwrap().is_none());
    }
}
