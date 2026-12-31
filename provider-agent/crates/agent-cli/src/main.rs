mod authz;
mod chain_allowlist;
mod chain_clock;
mod chain_reachability;
mod channel_binding;
mod disk_waiver;
mod endpoint_publish;
#[allow(dead_code)] // wired by the deploy/stop emission change, see event_emit.rs
mod event_emit;
mod float;
mod image_layers_source;
mod ingress_glue;
mod lease_records;
mod log_grant;
mod log_observer;
mod log_sources;
mod log_starter;
mod log_wiring;
mod mesh;
mod metrics_sampler;
mod mtls;
mod network_mailboxes;
mod network_policy;
mod pki;
mod probe_image;
mod storage;
mod storage_challenge;
mod tenant_listener;

use agent_api::{
    openinfra::{controlplane::v1 as controlplanev1, shared::v1 as sharedv1},
    proto::provider_agent_service_server::ProviderAgentServiceServer,
    AgentEvent, AgentGrpcServer, Executor,
};
use agent_core::{
    disconnect::DisconnectState,
    endpoint_pool::EndpointPool,
    identity::{Ed25519IdentityManager, IdentityManager},
    local_state::{LeafCertificate, LocalState, WorkloadPhase},
    AgentConfig, ControlPlaneSettings, EndpointScope,
};
use agent_executor::DockerExecutor;
use agent_inventory::InventoryManager;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use mtls::ValidatorAllowlist;
use prost::Message;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env, fs,
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tracing::{error, info, warn};
use uuid::Uuid;

/// Join message version 2 (ADR-045 Amendment 9 §3, formats §3): the only version a Control Plane accepts.
const JOIN_DOMAIN: &[u8] = b"openinfra-join-v2\0";
const JOIN_VERSION: u32 = 2;
/// ADR-050 stage 1: composite signature context of the CompleteJoin
/// challenge; must equal providerjoin.JoinCompositeContext on the Control Plane.
const JOIN_COMPOSITE_CONTEXT: &str = "openinfra/join/v2";
/// ADR-050 stage 1 (RFC 9266): the context of the join composite signature when
/// it also covers the TLS exporter value of the connection carrying it.
/// Mirrors providerjoin.JoinBoundCompositeContext on the Control Plane.
const JOIN_BOUND_COMPOSITE_CONTEXT: &str = "openinfra/join-tls/v2";

/// The message both halves of a join sign (formats §3): the join domain, the chain genesis, the challenge nonce (32
/// bytes), the account, the key in force, the counter, the join version (u32, big-endian), the digest of the composite
/// key (of nothing when there is none), the TLS key (zeros when there is none) and the digest of the agent endpoint.
/// Every integer is big-endian. The Control Plane builds the same bytes (providerjoin.JoinMessage).
#[derive(Clone, Copy)]
struct JoinMessageFields<'a> {
    genesis: &'a [u8; 32],
    nonce: &'a [u8],
    account: &'a [u8; 32],
    public_key: &'a [u8; 32],
    rotations: u64,
    composite_public_key: &'a [u8],
    tls_public_key: &'a [u8],
    agent_endpoint: &'a str,
}

fn join_message_v2(fields: JoinMessageFields<'_>) -> Result<Vec<u8>> {
    let JoinMessageFields {
        genesis,
        nonce,
        account,
        public_key,
        rotations,
        composite_public_key,
        tls_public_key,
        agent_endpoint,
    } = fields;
    let nonce: [u8; 32] = nonce
        .try_into()
        .context("the challenge nonce is not 32 bytes: the join is refused")?;
    let tls: [u8; 32] = if tls_public_key.is_empty() {
        [0; 32]
    } else {
        tls_public_key
            .try_into()
            .context("the TLS public key is not 32 bytes")?
    };
    let mut message = Vec::with_capacity(JOIN_DOMAIN.len() + 6 * 32 + 8 + 4);
    message.extend_from_slice(JOIN_DOMAIN);
    message.extend_from_slice(genesis);
    message.extend_from_slice(&nonce);
    message.extend_from_slice(account);
    message.extend_from_slice(public_key);
    message.extend_from_slice(&rotations.to_be_bytes());
    message.extend_from_slice(&JOIN_VERSION.to_be_bytes());
    message.extend_from_slice(&Sha256::digest(composite_public_key));
    message.extend_from_slice(&tls);
    message.extend_from_slice(&Sha256::digest(agent_endpoint.as_bytes()));
    Ok(message)
}

/// ADR-045 Amendment 9 §3: the counter the chain shows for the account, read with the key in force at one
/// finalized head. The head is read before and after the two reads, so they share it; a head that moved is read again.
/// A key in force that is not this Agent's own refuses the join: the Agent does not sign for a key the chain has replaced.
async fn read_join_rotations(
    verifier: &dyn agent_chain::ChainVerifier,
    account: [u8; 32],
    own_key: [u8; 32],
) -> Result<u64> {
    for _ in 0..3 {
        let before = verifier.finalized_head().await?;
        let present = agent_chain::rotation::present_key(verifier, &account).await?;
        let rotations = agent_chain::rotation::rotations_of(verifier, &account).await?;
        let after = verifier.finalized_head().await?;
        if before.number != after.number || before.hash != after.hash {
            continue;
        }
        if present != own_key {
            return Err(JoinRefusal(
                "this key is not the key in force of the account on the chain: the account has rotated, \
                 so this key cannot join; the join is refused. A rotation of the last five minutes may not \
                 be in the chain's view yet: if so, run join again after a few minutes"
                    .to_string(),
            )
            .into());
        }
        return Ok(rotations);
    }
    anyhow::bail!("the finalized head kept moving while the join read the chain: retry the join")
}

/// The composite join signature, and whether it is channel-bound. Bound
/// (`signed || exporter`, under the bound context) only when the Control Plane
/// advertised support and this connection's exporter value is known; otherwise
/// the unbound form, which every Control Plane since slice 2 accepts.
///
/// With Portal groups only the bound form is signed (ADR-064 Amendment 2): it
/// ties the answer to the connection it was asked on.
fn composite_join_signature(
    composite_identity: &agent_core::composite::CompositeKeyPair,
    signed: &[u8],
    binding: Option<[u8; channel_binding::CHANNEL_BINDING_LEN]>,
    control_plane_supports_binding: bool,
    must_bind: bool,
) -> Result<(Vec<u8>, bool)> {
    if must_bind && (binding.is_none() || !control_plane_supports_binding) {
        return Err(JoinRefusal(
            "this Portal does not bind the join to the TLS connection: with `portals`, the Agent \
             joins only one that does, over https"
                .to_string(),
        )
        .into());
    }
    match binding {
        Some(exporter) if control_plane_supports_binding => {
            let mut bound = signed.to_vec();
            bound.extend_from_slice(&exporter);
            Ok((
                composite_identity.sign(JOIN_BOUND_COMPOSITE_CONTEXT, &bound)?,
                true,
            ))
        }
        _ => Ok((
            composite_identity.sign(JOIN_COMPOSITE_CONTEXT, signed)?,
            false,
        )),
    }
}
const HEARTBEAT_DOMAIN: &[u8] = b"openinfra-heartbeat-v1\0";

#[derive(Parser)]
#[command(name = "openinfra-agent")]
#[command(about = "OpenInfra Network Provider Agent", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(long, default_value_t = false)]
    dev: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate the Agent's identity and write `config.yaml` in `chain_mode:
    /// pull` (ADR-044 Amendment 2: the Agent finds its work on the finalized
    /// chain and is paid through its own signed statements). `pull` cannot
    /// start without a chain spec to anchor its light client, so `--chain-spec`
    /// is required, unless the operator asks for the documented rollback with
    /// `--chain-mode off` (a provider in `off` is not paid).
    Init {
        /// Path to the chain spec JSON (see
        /// deployments/scripts/export-agent-chain-spec.sh). Validated now,
        /// including the ADR-048 boot-node filter, so a bad file fails at
        /// init and not at the first start.
        #[arg(long)]
        chain_spec: Option<PathBuf>,
        /// `pull` (the default, needs `--chain-spec`), `verify` (needs
        /// `--chain-spec`) or `off` (the rollback, no chain spec, not paid).
        #[arg(long, value_parser = parse_chain_mode)]
        chain_mode: Option<agent_core::ChainMode>,
    },
    Join,
    Heartbeat,
    Start {
        /// ADR-069 Amendment 3: publish the signed lease endpoint records. Needs
        /// agent.lease_records in config.yaml too; off otherwise.
        #[arg(long)]
        lease_records: bool,
    },
    /// ADR-053 Amendment 4: prints (or writes) the provider's key statement, the
    /// composite key bound to the chain's genesis and signed by it. It reads only
    /// the local identity, so it needs no chain.
    ProviderKeyStatement {
        /// The chain's genesis block hash: 32 bytes, hex, with or without 0x.
        #[arg(long)]
        genesis_hex: String,
        /// Write the statement to this file (mode 0600) instead of printing hex.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Confirms that the chain really changed, for example a testnet that
    /// started over, to an Agent that found workloads of another chain. It then
    /// stops them, keeps their data until their lease's end and at least 24
    /// hours, and takes new work. The Agent keeps running.
    ConfirmChain {
        /// The genesis hash of the chain the Agent is on now, from its log: 32
        /// bytes, hex, with or without 0x.
        #[arg(long)]
        genesis_hex: String,
    },
    /// Names the account that may mount a volume, for one made before the Agent
    /// recorded it and that no record of the Agent shows. Run it with the Agent
    /// stopped.
    VolumeAccount {
        /// The volume's UUID.
        #[arg(long)]
        volume_id: String,
        /// The consumer account of the leases that may mount it: 32 bytes, hex.
        #[arg(long)]
        account_hex: String,
    },
    /// ADR-084 amendment 1: writes the replica certificate for this queue node's
    /// key, signed offline by the provider's identity. The provider key never leaves
    /// the Agent; the node loads the file. Refuses to overwrite an existing file.
    ReplicaCertificate {
        /// The chain's genesis block hash: 32 bytes, hex, with or without 0x.
        #[arg(long)]
        genesis_hex: String,
        /// The provider account the certificate names: 32 bytes, hex.
        #[arg(long)]
        account_hex: String,
        /// The queue node's Ed25519 public key: 32 bytes, hex (its replica_key).
        #[arg(long)]
        node_key_hex: String,
        /// Unix seconds the certificate starts at. Defaults to now; refused more than
        /// five minutes ahead (QG46).
        #[arg(long)]
        issued_at: Option<u64>,
        /// Unix seconds it ends at: at most 7 days after issued_at.
        #[arg(long)]
        not_after: u64,
        /// Where to write the certificate file (mode 0600, never overwritten).
        #[arg(long)]
        out: PathBuf,
    },
    /// Withdraws this provider's offer: no new work is placed here until
    /// `resume`, also after a restart. Workloads already placed run on. Works
    /// with the Agent running or stopped, in any chain mode.
    Pause,
    /// Ends a pause: the provider offers its capacity again (not with
    /// `chain_mode: off`, which offers nothing).
    Resume,
    Doctor,
    Status,
    /// ADR-044 Amendment 1 rule 3: place this provider's on-chain bond
    /// (pallet-provider-registry's `bond_stake`, signed with the Agent's own
    /// key) as a ONE-SHOT -- in ANY chain mode, `off` included. The `off`
    /// promise holds: the daemon's chain loop stays mode-gated (an `off`
    /// daemon builds a chain connection only to withdraw an offer left on the
    /// chain, ADR-044 Amendment 8); this command is the
    /// operator's explicit one-shot action through the same submitter the
    /// automatic path uses.
    Bond {
        /// Bond amount in OINF base units. Default: `chain.bond_amount`
        /// (itself defaulting to the runtime's MinProviderStake). Must be
        /// at least MinProviderStake -- a lower amount is refused, never
        /// silently clamped (Amendment 1 rule 2 / required test 4).
        #[arg(long)]
        amount: Option<u64>,
    },
    /// ADR-049 stage D (issue #337): register this provider on chain
    /// (pallet-provider-registry's `register_provider`, signed with the
    /// Agent's own key) as a ONE-SHOT, in ANY chain mode. The Control Plane no
    /// longer registers a provider on its behalf; registration alone grants
    /// nothing (the provider still needs the validators' governance
    /// verification, a bond and its own `activate`). Needs a funded account.
    Register,
    /// ADR-049 stage C/Amendment 3: activate this provider on chain
    /// (pallet-provider-registry's `activate`, signed with the Agent's own
    /// key) as a ONE-SHOT, in ANY chain mode. Needs the provider to be
    /// `Verified` (by a governance proposal, ADR-049 Amendment 3) and bonded;
    /// idempotent: an already-Active provider submits nothing.
    Activate,
    /// Print this Agent's chain account (the hex of the public half of its
    /// first identity key -- the account the Control Plane registers and the
    /// provider bonds from). Purely local: no chain access, any mode. Used
    /// to answer "which account do I fund?" for the dev funding script
    /// (deployments/scripts/fund-dev-providers.sh).
    Account,
    /// ADR-049 Amendment 6: move this provider to a new identity key. Stop the
    /// Agent first. The account, stake, records and history stay; the old key
    /// signs nothing any more. Needs a chain source, and an Agent that has not
    /// joined a Control Plane.
    RotateKey,
    /// ADR-079: the network policy that keeps workloads away from the host,
    /// its local network and cloud metadata.
    #[command(subcommand)]
    NetworkPolicy(network_policy::NetworkPolicyCommand),
    /// Provider-signed attestations: list the workloads stopped by the
    /// Control Plane, and clear a stop (ADR-039 Amendment 1, EA7).
    #[command(subcommand)]
    Attestation(AttestationCommand),
    /// Database volumes this Agent keeps with no owner: list them, or end one by its exact name.
    /// Run while the Agent is stopped. Nothing is removed unless the name is typed again.
    #[command(subcommand)]
    DatabaseVolumes(DatabaseVolumesCommand),
}

#[derive(Subcommand)]
enum DatabaseVolumesCommand {
    /// List the database volumes that were kept because nothing names their customer.
    List,
    /// End one of them: its data is overwritten, then the volume is removed. `--confirm` must repeat the volume's exact name.
    End {
        /// The volume's exact name, as `list` prints it.
        name: String,
        /// The same name again, typed by the operator.
        #[arg(long)]
        confirm: String,
    },
}

#[derive(Subcommand)]
enum AttestationCommand {
    /// List the workloads whose attestations were refused for good, and why.
    /// Nothing is signed for them until one is cleared.
    Stops,
    /// Clears the stop of one workload, so its attestations are sent again.
    /// The stored, unaccepted entry is sent first; nothing is signed at a
    /// sequence that is already used.
    ClearStop {
        /// The workload id (the part after the provider id in the subject).
        workload_id: String,
    },
}

/// The config `init` writes (ADR-044 Amendment 2). `pull` is the default and
/// needs a chain spec, which is loaded and validated here so a bad file fails
/// at init. With no spec, `init` refuses: a `pull` config with an empty
/// `chain_spec_path` could never start its light client. `--chain-mode off`
/// is the explicit, unpaid rollback and `--chain-mode verify` picks verify.
fn initial_config(
    chain_spec: Option<&std::path::Path>,
    chain_mode: Option<agent_core::ChainMode>,
) -> Result<AgentConfig> {
    use agent_core::ChainMode;
    let mut config = AgentConfig::default();
    match (chain_spec, chain_mode) {
        (Some(_), Some(ChainMode::Off)) => {
            anyhow::bail!(
                "--chain-mode off cannot be combined with --chain-spec: drop one of them"
            );
        }
        (Some(path), mode) => {
            agent_chain::ChainSpecDocument::load(path)
                .map_err(|error| anyhow::anyhow!("--chain-spec {}: {error}", path.display()))?;
            let path = std::fs::canonicalize(path)?;
            config.chain.chain_mode = mode.unwrap_or(ChainMode::Pull);
            config.chain.chain_spec_path = path;
        }
        (None, Some(ChainMode::Off)) => {
            warn!(
                "config.yaml is written with chain_mode: off, as asked. {UNPAID_NOTICE} \
                 Re-run init with --chain-spec <path>, or set chain.chain_mode: pull and \
                 chain.chain_spec_path in config.yaml, to be paid (ADR-044 Amendment 2)."
            );
        }
        (None, _) => {
            anyhow::bail!(
                "init writes chain_mode pull (ADR-044 Amendment 2) and that needs a chain spec \
                 file, which is missing: pass --chain-spec <path> (see deployments/scripts/\
                 export-agent-chain-spec.sh). To start without one, pass --chain-mode off \
                 explicitly. {UNPAID_NOTICE}"
            );
        }
    }
    Ok(config)
}

fn parse_chain_mode(value: &str) -> std::result::Result<agent_core::ChainMode, String> {
    match value {
        "off" => Ok(agent_core::ChainMode::Off),
        "verify" => Ok(agent_core::ChainMode::Verify),
        "pull" => Ok(agent_core::ChainMode::Pull),
        other => Err(format!("must be off, verify or pull, got '{other}'")),
    }
}

/// What a provider running with `chain_mode: off` must be told. In `off` the
/// Agent signs no usage statement, releases no held charge and closes no escrow
/// (ADR-029 Amendment 1/2: those loops start for `verify` and `pull` only), and
/// nothing else submits them, so it earns nothing. It takes no new workload either
/// (ADR-044 Amendment 8): it would never activate the lease.
const UNPAID_NOTICE: &str = "This provider will not be paid: with chain_mode off the Agent \
    signs no usage statement, collects no held charge and closes no escrow, and nothing else \
    does it for it. It also publishes no offer and refuses new workloads; those already running \
    go on.";

/// `Some(notice)` when this chain mode leaves the provider unpaid.
fn unpaid_notice(mode: agent_core::ChainMode) -> Option<&'static str> {
    match mode {
        agent_core::ChainMode::Off => Some(UNPAID_NOTICE),
        agent_core::ChainMode::Verify | agent_core::ChainMode::Pull => None,
    }
}

/// Logs the notice and prints it on stderr, so an operator sees it in a terminal
/// and in a service log.
fn warn_if_unpaid(mode: agent_core::ChainMode, context: &str) {
    if let Some(notice) = unpaid_notice(mode) {
        warn!(
            context,
            "{notice} Set chain.chain_mode to pull (ADR-044 Amendment 2)."
        );
        eprintln!(
            "WARNING ({context}): {notice} Set chain.chain_mode to pull (ADR-044 Amendment 2)."
        );
    }
}

async fn handle_init(
    chain_spec: Option<PathBuf>,
    chain_mode: Option<agent_core::ChainMode>,
) -> Result<()> {
    let config = initial_config(chain_spec.as_deref(), chain_mode)?;
    let key_path = config.security.key_path.clone();
    info!(?key_path, "generating agent identity");
    let _identity = Ed25519IdentityManager::generate(key_path)?;
    persist_config(&config)?;
    info!("agent initialized");
    Ok(())
}

/// The `doctor` line about getting paid, from the config when there is one.
fn payment_status(config: Option<&AgentConfig>) -> String {
    match config {
        None => "UNKNOWN (no readable config.yaml)".to_string(),
        Some(config) => match unpaid_notice(config.chain.chain_mode) {
            Some(notice) => format!("NOT PAID (chain_mode off). {notice}"),
            None if !asks_a_price(config.chain.payment.as_ref()) => {
                "NOT CHECKED (chain.payment is not set, or every price in it is zero): only a \
                 development chain may run like this, elsewhere the Agent refuses to start"
                    .to_string()
            }
            None => format!(
                "OK (chain_mode {})",
                format!("{:?}", config.chain.chain_mode).to_lowercase()
            ),
        },
    }
}

/// The `doctor` line about fees (ADR-044 Amendment 11), from what the running
/// Agent last read on the chain.
fn fees_status(config: Option<&AgentConfig>, now_unix: u64) -> String {
    let Some(config) = config else {
        return "UNKNOWN (no readable config.yaml)".to_string();
    };
    match agent_core::fees::read_status(&config.executor.state_path, now_unix) {
        None => "UNKNOWN (no running Agent read the chain in the last 10 minutes)".to_string(),
        Some(status) if status.takes_orders => format!("OK ({status})"),
        Some(status) => format!(
            "NO NEW ORDER IS TAKEN ({status}). Fund this Agent's account (`agent-cli account`)"
        ),
    }
}

async fn handle_doctor() -> Result<()> {
    let identity_ok = std::path::Path::new("identity.key").exists();
    let config_ok = std::path::Path::new("config.yaml").exists();
    let docker_ok = std::process::Command::new("docker")
        .arg("info")
        .output()
        .is_ok_and(|output| output.status.success());

    println!("Identity: {}", if identity_ok { "OK" } else { "MISSING" });
    println!("Config: {}", if config_ok { "OK" } else { "MISSING" });
    println!("Docker: {}", if docker_ok { "OK" } else { "UNAVAILABLE" });
    let config = load_config().ok();
    println!("Payment: {}", payment_status(config.as_ref()));
    println!(
        "Fees: {}",
        fees_status(config.as_ref(), lease_records::unix_now())
    );
    println!("Network isolation: {}", isolation_status().await);
    println!("Disk quota: {}", disk_quota_status().await);
    Ok(())
}

/// Whether the provider asks anything of an escrow. Without `chain.payment` nothing is checked, and
/// with every minimum price at zero an escrow that pays nothing is accepted.
fn asks_a_price(payment: Option<&agent_core::PaymentSettings>) -> bool {
    payment.is_some_and(|terms| {
        [
            terms.min_price_cpu_core_second,
            terms.min_price_ram_mb_second,
            terms.min_price_storage_gb_second,
            terms.min_price_network_mb,
        ]
        .iter()
        .any(|price| *price > 0)
    })
}

/// Why the Agent refuses to start with these payment terms, if it does. `development` is the chain
/// spec's own flag (`chainType` Development or Local); `None` means no spec is configured. Only a
/// development chain may run without a price.
fn missing_payment_refusal(
    payment: Option<&agent_core::PaymentSettings>,
    development: Option<bool>,
) -> Option<String> {
    if asks_a_price(payment) || development == Some(true) {
        return None;
    }
    let network = match development {
        Some(_) => "this is not a development chain",
        None => {
            "no chain spec is configured, so the Agent cannot tell a development chain from a \
             real one (chain.chain_spec_path)"
        }
    };
    Some(format!(
        "chain.payment is not set, or every price in it is zero: the Agent would run workloads \
         that nobody pays for, and {network}. In config.yaml, under chain, set payment with at \
         least one price above zero, for example min_price_cpu_core_second: 1, then start again."
    ))
}

/// Only the mesh is reported so far (ADR-065 §6).
fn handle_status() -> Result<()> {
    print!("{}", mesh::status(&load_config()?));
    println!("other status is not implemented");
    Ok(())
}

/// The engine `doctor` probes with: the one a deploy would use.
fn probe_engine() -> Result<agent_executor::BollardEngine, agent_executor::ExecutorError> {
    let image = load_config()
        .map(|config| config.executor.isolation_probe_image)
        .unwrap_or_else(|_| agent_core::default_isolation_probe_image());
    Ok(agent_executor::BollardEngine::connect()?.with_probe_image(image))
}

/// ADR-079: runs the same probe a deploy runs.
async fn disk_quota_status() -> String {
    use agent_executor::ContainerEngine;
    let outcome = match probe_engine() {
        Ok(engine) => engine.verify_disk_quota().await,
        Err(error) => Err(error),
    };
    match outcome {
        Ok(()) => "OK".to_string(),
        Err(error) => format!("NOT ENFORCED ({error})"),
    }
}

/// ADR-079: runs the same probe a deploy runs.
async fn isolation_status() -> String {
    use agent_executor::ContainerEngine;
    let outcome = match probe_engine() {
        Ok(engine) => engine.verify_isolation().await,
        Err(error) => Err(error),
    };
    match outcome {
        Ok(()) => "OK".to_string(),
        Err(error) => format!("NOT ENFORCED ({error})"),
    }
}

/// ADR-058: whether a managed database is held here (a database record or a retained volume). Fails
/// closed: when the state cannot be read, the maintenance is kept on.
fn database_records_held(local_state: &LocalState) -> bool {
    local_state.workloads().map_or(true, |records| {
        records
            .iter()
            .any(|record| record.workload_id.starts_with("pgdb-"))
    }) || local_state.volume_retentions().map_or(true, |entries| {
        entries.iter().any(|(id, _)| id.starts_with("pgdb-"))
    })
}

/// ADR-058: the prerequisites the managed database path relies on that the Agent can check itself.
/// The chain reader is present by construction (the admission takes a verifier).
async fn database_prerequisites_missing(secrets_dir: &std::path::Path) -> Vec<&'static str> {
    use agent_executor::ContainerEngine;
    let (disk_quota, isolation) = match probe_engine() {
        Ok(engine) => (
            engine.verify_disk_quota().await.is_ok(),
            engine.verify_isolation().await.is_ok(),
        ),
        Err(_) => (false, false),
    };
    agent_pgdb::epoch_source::missing_database_prerequisites(
        true,
        secrets_dir.is_dir(),
        disk_quota,
        isolation,
    )
}

async fn own_public_key(identity: &dyn IdentityManager) -> Result<[u8; 32]> {
    let mut key = [0; 32];
    hex::decode_to_slice(identity.get_public_key().await?, &mut key)
        .context("the identity public key")?;
    Ok(key)
}

/// The Agent's 32-byte chain account: the public half of the key it was first
/// registered under (ADR-044 §1.2). After a key rotation the identity key is
/// another one and acts for this account (ADR-049 Amendment 6).
async fn chain_account_from_identity(identity: &Ed25519IdentityManager) -> Result<[u8; 32]> {
    Ok(identity.account().await?)
}

/// ADR-044 Amendment 1 rule 3's one-shot bond (`agent-cli bond`): works in
/// ANY chain mode, `off` included, through the same submitter the automatic
/// path uses. The `off` promise holds because this is the operator's
/// explicit one-shot action -- the daemon (`start`) still builds no chain
/// connection in `off` mode (`build_verifier` returns None there; only
/// `build_verifier_any_mode`, used by these one-shot commands, constructs
/// the configured source regardless of mode).
async fn handle_bond(amount: Option<u64>) -> Result<()> {
    let config = load_trusted_config()?;
    let identity = Ed25519IdentityManager::new(config.security.key_path.clone())?;
    let account = chain_account_from_identity(&identity).await?;
    let bond_amount = bond_amount_for(&config, amount)?;
    // The state is opened to record the bond-satisfied marker, never to decide
    // whether the bond is placed: a running Agent holds the directory's lock for
    // its whole life, and a local-file problem must not refuse a chain action.
    let access = open_bond_state_access(&config.executor.state_path);
    // Any mode, `off` included (rule 3 / required test 5): the configured
    // source is built directly. An unconfigured or remote source is a loud
    // config error here exactly as on the mode-gated path.
    let verifier = agent_chain::build_verifier_any_mode(&config.chain).await?;
    run_bond_once(
        &config,
        &identity,
        &account,
        bond_amount,
        verifier.as_ref(),
        &access,
    )
    .await
}

/// ADR-049 stage D's one-shot registration (`agent-cli register`): works in ANY
/// chain mode, `off` included, through the same one-shot source construction as
/// `bond`. Idempotent: an already-registered provider submits nothing.
async fn handle_register() -> Result<()> {
    let config = load_trusted_config()?;
    let identity = Ed25519IdentityManager::new(config.security.key_path.clone())?;
    let account = chain_account_from_identity(&identity).await?;
    let verifier = agent_chain::build_verifier_any_mode(&config.chain).await?;
    match agent_chain::register::register_once(
        verifier.as_ref(),
        &identity,
        &account,
        &agent_chain::submit::SubmitTiming::default(),
    )
    .await
    {
        Ok(agent_chain::register::RegisterOutcome::Registered) => {
            println!(
                "Registered: the finalized chain now carries this provider (status Registered);                  the validators verify it through a governance proposal (ADR-049 Amendment 3), then bond and activate follow                  (ADR-049 stage D)"
            );
            Ok(())
        }
        Ok(agent_chain::register::RegisterOutcome::AlreadyRegistered) => {
            println!(
                "Already registered: the finalized chain carries this provider; nothing submitted"
            );
            Ok(())
        }
        Err(error) => Err(anyhow::anyhow!(
            "registration failed: {error} -- the account needs funds for the transaction fee \
             (dev: deployments/scripts/fund-dev-providers.sh $(openinfra-agent account))"
        )),
    }
}

/// ADR-049's one-shot activation (`agent-cli activate`): works in ANY chain
/// mode, `off` included, through the same one-shot source construction as
/// `bond` and `register`. The runtime refuses it unless the provider is
/// Verified and bonded; the error then names what is missing.
async fn handle_activate() -> Result<()> {
    let config = load_trusted_config()?;
    let identity = Ed25519IdentityManager::new(config.security.key_path.clone())?;
    let account = chain_account_from_identity(&identity).await?;
    let verifier = agent_chain::build_verifier_any_mode(&config.chain).await?;
    match agent_chain::activate::activate_once(
        verifier.as_ref(),
        &identity,
        &account,
        &agent_chain::submit::SubmitTiming::default(),
    )
    .await
    {
        Ok(agent_chain::activate::ActivateOutcome::Activated) => {
            println!("Activated: the finalized chain now carries this provider as Active");
            Ok(())
        }
        Ok(agent_chain::activate::ActivateOutcome::AlreadyActive) => {
            println!("Already active: the finalized chain carries this provider as Active; nothing submitted");
            Ok(())
        }
        Err(error) => Err(anyhow::anyhow!(
            "activation failed: {error} -- the provider must be registered, verified by the \
             validators' governance proposal (ADR-049 Amendment 3) and bonded \
             (`openinfra-agent register`, `openinfra-agent bond`)"
        )),
    }
}

/// Announces the offer, then declares its attributes and GPUs, for a caller that
/// runs no offer loop. True once the finalized chain carries all of it.
async fn publish_offer(
    verifier: &dyn agent_chain::ChainVerifier,
    identity: &Ed25519IdentityManager,
    account: &[u8; 32],
    desired: &agent_chain::offer::DesiredOffer,
) -> Result<bool, agent_chain::offer::OfferError> {
    use agent_chain::offer::OfferOutcome;
    let timing = agent_chain::submit::SubmitTiming::default();
    // Three steps at most, then a confirming read.
    for _ in 0..4 {
        match agent_chain::offer::offer_once(verifier, identity, account, desired, &timing).await? {
            OfferOutcome::Published(step) => info!(?step, "offer step landed (ADR-049 §2)"),
            outcome => {
                info!(?outcome, "nothing more to publish");
                return Ok(outcome == OfferOutcome::InSync);
            }
        }
    }
    Ok(false)
}

/// ADR-044 Amendment 8: an Agent that starts in `off` takes back the offer that an
/// earlier join or mode left. Nothing else in `off` uses the chain.
fn spawn_left_offer_withdrawal(config: &AgentConfig, identity: Arc<Ed25519IdentityManager>) {
    let chain = config.chain.clone();
    if chain.source == agent_core::ChainSource::LightClient
        && chain.chain_spec_path.as_os_str().is_empty()
    {
        warn!(
            "chain_mode off with no chain.chain_spec_path: if this provider published an offer \
             before, it still stands and attracts work that this Agent refuses. Set \
             chain.chain_spec_path in config.yaml and restart the Agent to withdraw it"
        );
        return;
    }
    tokio::spawn(async move {
        let account = match chain_account_from_identity(&identity).await {
            Ok(account) => account,
            Err(error) => {
                error!(%error, "chain_mode off: no offer is withdrawn, this Agent's account cannot be read");
                return;
            }
        };
        agent_chain::offer::withdraw_left_offer(
            || agent_chain::build_verifier_any_mode(&chain),
            identity.as_ref(),
            &account,
            &agent_chain::submit::SubmitTiming::default(),
        )
        .await;
    });
}

/// Lists or ends the unowned database volumes (agent-pgdb `volumes`). The Agent must be stopped: a running
/// Agent holds the local state.
async fn handle_database_volumes(command: DatabaseVolumesCommand) -> Result<()> {
    let config = load_trusted_config()?;
    let state_path = &config.executor.state_path;
    // Opening makes an empty state where there is none, and an empty state names no volume.
    if !state_path.is_dir() {
        anyhow::bail!(
            "there is no Agent state at {}: run this with the Agent's own configuration",
            state_path.display()
        );
    }
    let state = LocalState::open(state_path).map_err(|error| {
        anyhow::anyhow!("the local state cannot be opened (is the Agent stopped?): {error}")
    })?;
    match command {
        DatabaseVolumesCommand::List => {
            let volumes = agent_pgdb::volumes::list_unowned(&state)?;
            if volumes.is_empty() {
                println!("No unowned database volume on this Agent.");
            }
            for (_, name) in volumes {
                println!("{name}");
            }
        }
        DatabaseVolumesCommand::End { name, confirm } => {
            let engine = agent_executor::BollardEngine::connect()
                .map_err(|error| anyhow::anyhow!("connect to Docker: {error}"))?;
            if !engine.sees_volume_files(&name).await? {
                anyhow::bail!(
                    "the files of {name} cannot be read from here, so they would not be overwritten: \
                     run this on the Docker host itself, as root"
                );
            }
            agent_pgdb::volumes::end_unowned(&engine, &state, &name, &confirm).await?;
            println!("Ended the unowned database volume {name}.");
        }
    }
    Ok(())
}

/// ADR-044 Amendment 7: the pause is recorded first, so that it holds even if
/// the chain cannot be reached now; a running Agent then withdraws the offer.
async fn handle_pause() -> Result<()> {
    let config = load_trusted_config()?;
    let state_path = &config.executor.state_path;
    agent_core::pause::pause(state_path)
        .map_err(|error| anyhow::anyhow!("nothing is paused, the pause was not saved: {error}"))?;
    println!("Paused: this Agent offers nothing until `resume`, also after a restart. Workloads already placed run on.");
    // A retry of the withdrawal is sent only while the pause is still in place (a `resume` during the wait stops it).
    let still_paused = || agent_core::pause::is_paused(state_path).unwrap_or(false);
    let withdrawn = async {
        let identity = Ed25519IdentityManager::new(config.security.key_path.clone())?;
        let account = chain_account_from_identity(&identity).await?;
        let verifier = agent_chain::build_verifier_any_mode(&config.chain).await?;
        let timing = agent_chain::submit::SubmitTiming::default();
        anyhow::Ok(
            agent_chain::offer::withdraw_and_confirm_while(
                verifier.as_ref(),
                &identity,
                &account,
                &timing,
                &still_paused,
            )
            .await?,
        )
    };
    match withdrawn.await {
        Ok(true) => {
            println!("The finalized chain no longer carries this provider's offer.")
        }
        Ok(false) => println!("The finalized chain carries no offer of this provider."),
        Err(error) => anyhow::bail!(
            "the offer may still stand on the chain: {error}. If the pause is still in place, run \
             `pause` again; a running Agent in verify or pull mode also withdraws it on its own loop"
        ),
    }
    Ok(())
}

/// Ends a pause. In `verify` and `pull` the Agent's own loop offers again, since
/// only it knows whether it takes new work; `off` offers nothing.
async fn handle_resume() -> Result<()> {
    let config = load_trusted_config()?;
    agent_core::pause::resume(&config.executor.state_path)
        .map_err(|error| anyhow::anyhow!("still paused, the pause was not removed: {error}"))?;
    if config.chain.chain_mode != agent_core::ChainMode::Off {
        println!("Resumed: a running Agent offers its capacity again within a minute, a stopped one when it starts.");
        return Ok(());
    }
    println!(
        "Resumed, but this Agent runs with chain_mode off: it offers nothing and takes no new \
         workload until chain.chain_mode is pull (ADR-044 Amendment 8)."
    );
    Ok(())
}

/// The `host:port` the storage record carries. An address that no tenant would
/// dial is refused: published, it would serve nobody and show the inside of the
/// operator's network for good.
fn storage_address(advertised: &str, allow_private: bool) -> anyhow::Result<String> {
    let address = agent_core::endpoint_publisher::record_endpoint(advertised)
        .map_err(|error| anyhow::anyhow!("storage.advertised_address: {error}"))?;
    anyhow::ensure!(
        allow_private || agent_core::lease_endpoint_record::is_public(&address),
        "storage.advertised_address: {address} is not a public address, so no tenant would use it; \
         set storage.allow_private_address only on a test network"
    );
    Ok(address)
}

/// ADR-052 amendment 2, stage 2: publishes this provider's signer statement to the mailboxes, while the
/// provider enforces image signers (OPENINFRA_AGENT_IMAGE_SIGNATURE_ENFORCE=true). Off, nothing is published, except right after a
/// start with it on: a statement that may still be served is taken back, so no customer pays on it.
async fn publish_signer_statement(
    config: &AgentConfig,
    identity_manager: &Ed25519IdentityManager,
    chain: Option<Arc<dyn agent_chain::ChainVerifier>>,
    published_mailboxes: Option<&serde_json::Value>,
) -> anyhow::Result<()> {
    let enforcing = std::env::var("OPENINFRA_AGENT_IMAGE_SIGNATURE_ENFORCE")
        .map(|value| value.trim() == "true")
        .unwrap_or(false);
    let state_path = PathBuf::from(format!(
        "{}-signer-signed-at",
        config.executor.state_path.display()
    ));
    if !enforcing
        && !endpoint_publish::signed_within(
            &state_path,
            agent_core::signer_statement::PUBLISH_LIFETIME_SECS,
        )
    {
        return Ok(());
    }
    let settings = endpoint_publish::Settings::load(published_mailboxes)?;
    let (Some(settings), Some(verifier)) = (settings, chain) else {
        if !enforcing {
            return Ok(());
        }
        tracing::error!(
            "image signature enforcement is on, but publishing the signer statement needs a chain (chain_mode) and mailboxes: it is NOT published, so tenants will refuse this provider's policies"
        );
        return Ok(());
    };
    let composite = identity_manager
        .composite_identity()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let mut ed25519 = [0u8; 32];
    ed25519.copy_from_slice(&composite.public_key()[..32]);
    let account = identity_manager.account().await?;
    if enforcing {
        info!("signer statements: published while this provider enforces image signers");
    } else {
        info!("signer statements: image signers are no longer enforced; the last statement is taken back");
    }
    endpoint_publish::spawn_signer(
        settings,
        composite,
        ed25519,
        account,
        enforcing,
        state_path,
        move || {
            let verifier = Arc::clone(&verifier);
            async move {
                verifier
                    .signing_genesis_hash()
                    .await
                    .map_err(|error| anyhow::anyhow!("{error}"))
            }
        },
    );
    Ok(())
}

/// ADR-068 Amendment 3: with `storage.advertised_address` set, signs the
/// address and keeps it in the mailboxes. Nothing is published without it.
async fn publish_storage_address(
    config: &AgentConfig,
    identity_manager: &Ed25519IdentityManager,
    chain: Option<Arc<dyn agent_chain::ChainVerifier>>,
    published_mailboxes: Option<&serde_json::Value>,
) -> anyhow::Result<()> {
    let Some(advertised) = config.storage.advertised_address.as_deref() else {
        return Ok(());
    };
    let address = storage_address(advertised, config.storage.allow_private_address)?;
    let settings = endpoint_publish::Settings::load(published_mailboxes)?;
    let (Some(settings), Some(verifier)) = (settings, chain) else {
        tracing::error!(
            "storage.advertised_address is set, but publishing it needs a chain (chain_mode) and mailboxes: it is NOT published"
        );
        return Ok(());
    };
    let account = identity_manager.account().await?;
    info!(
        %address,
        "storage node: this address is published; it is public for good"
    );
    let state_path = PathBuf::from(format!(
        "{}-storage-signed-at",
        config.executor.state_path.display()
    ));
    endpoint_publish::spawn_storage(
        settings,
        identity_manager.ed25519_seed(),
        account,
        address,
        state_path,
        move || {
            let verifier = Arc::clone(&verifier);
            async move {
                verifier
                    .signing_genesis_hash()
                    .await
                    .map_err(|error| anyhow::anyhow!("{error}"))
            }
        },
    );
    Ok(())
}

/// `agent-cli account`: prints the chain account (bare 64-char hex, the
/// form `controlplane-admin fund-account` and the dev funding script take).
/// Purely local -- the identity key is read, its public half printed; no
/// chain access, any mode.
async fn handle_account() -> Result<()> {
    let config = load_config()?;
    let identity = Ed25519IdentityManager::new(config.security.key_path.clone())?;
    let account = chain_account_from_identity(&identity).await?;
    println!("{}", hex::encode(account));
    Ok(())
}

/// Whether `rotate-key` may run: an Agent with a Control Plane rotates only in pull or verify mode (ADR-045
/// Amendment 9 §3). An Agent without one rotates in any mode.
fn rotation_allowed_with_control_plane(enrolled: bool, mode: agent_core::ChainMode) -> bool {
    !enrolled || mode != agent_core::ChainMode::Off
}

/// `agent-cli rotate-key` (ADR-049 Amendment 6). The new key is written to disk
/// before anything is signed, and becomes the identity key once the finalized
/// chain shows it.
async fn handle_rotate_key() -> Result<()> {
    let config = load_trusted_config()?;
    // Held for the whole rotation: a running Agent has this lock, and would go
    // on signing with the key the chain is about to refuse.
    let state = LocalState::open(&config.executor.state_path)
        .context("open the Agent's state: stop the Agent before rotating its key")?;
    let enrolled = config.agent.id.is_some()
        || !config.control_plane.portal_keys.is_empty()
        || config.control_plane.portal_keys_file.is_some()
        || !config.control_plane.portals.is_empty()
        || state.leaf_certificate()?.is_some();
    anyhow::ensure!(
        rotation_allowed_with_control_plane(enrolled, config.chain.chain_mode),
        "this Agent is set up with a Control Plane and its chain mode is off: a rotation is accepted there only \
         in pull or verify mode (ADR-045 Amendment 9 §3)"
    );
    let identity = Ed25519IdentityManager::new(config.security.key_path.clone())?;
    let verifier = agent_chain::build_verifier_any_mode(&config.chain).await?;
    // (#793): a rotation stopped part way is finished, and this run ends there: a second rotation would be
    // a second paid one. A rotation that can no longer land is replaced by a new one below.
    if agent_chain::rotation::finish_unfinished(
        verifier.as_ref(),
        &config.security.key_path,
        &config.chain.encryption_key_path,
        agent_chain::rotation::FINISH_POLL,
    )
    .await?
    {
        println!(
            "A key rotation that was stopped part way is finished: the Agent signs with its new key. \
             Start the Agent again. No new rotation was made."
        );
        return Ok(());
    }
    agent_chain::rotation::rotate_once(
        verifier.as_ref(),
        &identity,
        &agent_chain::submit::SubmitTiming::default(),
    )
    .await?;
    // Whoever had the old key may have had the encryption key and the ML-DSA seed too: they go with it.
    let identity = agent_chain::rotation::adopt(
        identity,
        &config.security.key_path,
        &config.chain.encryption_key_path,
    )?;
    println!(
        "Rotated: the provider account {} is now signed for by the key {}",
        hex::encode(identity.account().await?),
        identity.get_public_key().await?
    );
    println!("Start the Agent again: it signs and publishes its records under this key from its next start.");
    println!(
        "New encryption key: it is published when the Agent starts. The replaced ones stay in {} \
         to open running leases; delete that file once they have ended, and not before the \
         Agent has started and published the new key.",
        agent_chain::encryption::previous_key_path(&config.chain.encryption_key_path).display()
    );
    println!(
        "New ML-DSA seed: the composite public key of this provider changed with it. Whoever pins that key \
         needs a new statement: run `provider-key-statement`."
    );
    println!("Not replaced: any TLS key file of this host.");
    Ok(())
}

/// Resolves the bond amount for a one-shot: an explicit `--amount` must be
/// at least MinProviderStake (the same floor `chain.bond_amount` must clear
/// -- Amendment 1 rule 2, required test 4), and is never silently clamped;
/// without one, the configured amount (or its MinProviderStake default) is
/// resolved with the startup-refusal check.
fn bond_amount_for(config: &AgentConfig, amount: Option<u64>) -> Result<u64> {
    match amount {
        Some(requested) if requested < agent_chain::bond::MIN_PROVIDER_STAKE => anyhow::bail!(
            "--amount {requested} is below MinProviderStake {} (ADR-044 Amendment 1 rule 2): \
             the bond amount must be at least the runtime's minimum -- never silently clamped",
            agent_chain::bond::MIN_PROVIDER_STAKE
        ),
        Some(requested) => Ok(requested),
        None => agent_chain::bond::resolve_bond_amount(config.chain.bond_amount)
            .map_err(|error| anyhow::anyhow!("{error}")),
    }
}

/// The shared one-shot body: [`agent_chain::bond::bond_once`] plus the
/// printing every outcome and degraded state gets. Split from
/// [`handle_bond`] so required test 5 can drive it without the CLI's
/// config-file loading.
///
/// Owner directive 2026-12-09: the one-shot is the operator's EXPLICIT
/// action ([`agent_chain::bond::ReleasePolicy::Explicit`]) -- it re-places a
/// released bond (the sanctioned way back) and records the durable
/// bond-satisfied marker on success, so a LATER daemon start never
/// auto-re-bonds a bond this one-shot placed or observed.
async fn run_bond_once(
    config: &AgentConfig,
    identity: &Ed25519IdentityManager,
    account: &[u8; 32],
    bond_amount: u64,
    verifier: &dyn agent_chain::ChainVerifier,
    access: &BondStateAccess,
) -> Result<()> {
    use agent_chain::bond::{BondError, BondOutcome, ReleasePolicy};
    match agent_chain::bond::bond_once(
        verifier,
        identity,
        account,
        bond_amount,
        config.chain.bond_fee_float,
        &agent_chain::submit::SubmitTiming::default(),
        ReleasePolicy::Explicit,
    )
    .await
    {
        Ok(BondOutcome::Bonded { requested, stake }) => {
            record_bond_marker_or_say(access, config.chain.chain_mode, verifier, stake).await;
            println!(
                "Bonded {requested}: the finalized chain now carries this provider's bond \
                 (stake {stake} >= MinProviderStake {}); the Control Plane activates once it \
                 reads the bond (ADR-036 §1)",
                agent_chain::bond::MIN_PROVIDER_STAKE
            );
            Ok(())
        }
        Ok(BondOutcome::AlreadyBonded { stake }) => {
            record_bond_marker_or_say(access, config.chain.chain_mode, verifier, stake).await;
            println!(
                "Already bonded: the finalized chain carries stake {stake} >= MinProviderStake \
                 {}; nothing submitted (ADR-044 Amendment 1 rule 2: never a top-up beyond the \
                 minimum on the Agent's own)",
                agent_chain::bond::MIN_PROVIDER_STAKE
            );
            Ok(())
        }
        Err(BondError::Shortfall {
            free,
            needed,
            missing,
        }) => anyhow::bail!(
            "bond shortfall (DEGRADED): free balance {free} does not cover the bond {needed} \
             (bond amount {bond_amount} + ADR-046 §2 fee float {}); missing {missing} -- no \
             bond_stake submitted; fund the account (dev: \
             deployments/scripts/fund-dev-providers.sh $(openinfra-agent account)) and retry",
            config.chain.bond_fee_float
        ),
        Err(BondError::NotRegistered) => anyhow::bail!(
            "this account is not a registered provider on chain; run `openinfra-agent join` \
             first -- bond_stake requires Providers[self] (ADR-036 §1 self-service)"
        ),
        Err(BondError::Unbonding { stake }) => anyhow::bail!(
            "the bond record is Exiting (stake {stake}); the Agent never unbonds and will not \
             top up an exiting bond (the pallet refuses AlreadyExiting) -- operator action \
             required",
        ),
        // Unreachable under ReleasePolicy::Explicit (the explicit one-shot
        // never respects the marker) -- handled loudly anyway: a bond error
        // is never a silent pass.
        Err(BondError::ReleasedAfterSatisfaction) => anyhow::bail!(
            "bond released after being satisfied -- automatic re-bond disabled; explicit \
             `agent-cli bond` re-places it (owner directive 2026-12-09)"
        ),
        Err(error @ BondError::SubmissionPending { .. }) => {
            anyhow::bail!("{error} -- wait for the Agent's loop or the chain, then re-run")
        }
        Err(BondError::Chain(error)) => Err(anyhow::anyhow!("bond submission failed: {error}")),
    }
}

/// How this process reaches the Agent's local state for a bond step.
enum BondStateAccess {
    /// This process holds the state and writes the marker itself.
    Writer(Box<LocalState>),
    /// A running Agent holds the state directory for its whole life. It records
    /// the marker itself on its next auto-bond tick, once it sees the bond.
    HeldByAgent,
    /// The state could not be opened for another reason. The message carries it.
    Unavailable(String),
}

/// Opens the state for a bond step without refusing the bond. A lock held by a
/// running Agent is the normal case in the stack, so it is named, not an error.
fn open_bond_state_access(path: &std::path::Path) -> BondStateAccess {
    match LocalState::open_bounded(path) {
        Ok(state) => BondStateAccess::Writer(Box::new(state)),
        Err(error) if agent_core::local_state::is_lock_held_elsewhere(&error) => {
            BondStateAccess::HeldByAgent
        }
        Err(error) => BondStateAccess::Unavailable(error.to_string()),
    }
}

/// What `bond` (and the join's bond step) tells the operator when this process
/// cannot write the marker. The bond itself is already placed; the notice says
/// who records the marker and what a release would do.
fn bond_marker_notice(mode: agent_core::ChainMode, access: &BondStateAccess) -> Option<String> {
    let watching = matches!(
        mode,
        agent_core::ChainMode::Verify | agent_core::ChainMode::Pull
    );
    match access {
        BondStateAccess::Writer(_) => None,
        BondStateAccess::HeldByAgent if watching => Some(
            "the bond is placed. A running Agent holds this state directory and records the \
             bond-satisfied marker on its next auto-bond tick (about 30 seconds). Do not \
             release the bond before then."
                .to_string(),
        ),
        BondStateAccess::HeldByAgent => Some(
            "the bond is placed. A running Agent holds this state directory, but in off mode \
             nothing records the bond-satisfied marker. If the bond is released and the Agent \
             is later switched to verify, that switch places the bond again."
                .to_string(),
        ),
        BondStateAccess::Unavailable(error) if watching => Some(format!(
            "the bond is placed, but this process could not record the bond-satisfied marker: \
             {error}. Nothing records it until the state directory is fixed and the Agent runs \
             in verify or pull mode; a release before then would be placed again."
        )),
        BondStateAccess::Unavailable(error) => Some(format!(
            "the bond is placed, but this process could not record the bond-satisfied marker: \
             {error}. In off mode nothing records it; switching to verify after a release would \
             place the bond again."
        )),
    }
}

/// Records the marker when this process holds the state, and says so when it
/// does not. Never refuses or fails the bond.
async fn record_bond_marker_or_say(
    access: &BondStateAccess,
    mode: agent_core::ChainMode,
    verifier: &dyn agent_chain::ChainVerifier,
    stake: u64,
) {
    match access {
        BondStateAccess::Writer(state) => {
            record_bond_marker_best_effort(state, verifier, stake).await;
        }
        other => {
            if let Some(notice) = bond_marker_notice(mode, other) {
                println!("{notice}");
            }
        }
    }
}

/// Records the durable bond-satisfied marker (owner directive 2026-12-09,
/// ADR-044 Amendment 1) after an EXPLICIT bond action placed or observed a
/// bond satisfying MinProviderStake -- so a LATER daemon start never
/// auto-re-bonds a bond this action placed (the directive's "must not
/// re-place after the operator's release" armed across restarts).
///
/// Best-effort BY LOUDNESS: the bond's effect is on chain (authoritative);
/// the marker is this Agent's durable memory. A local-state failure is a
/// loud warn, never a failed bond -- and the daemon's own `LocalState` open
/// at startup already proves the store healthy in practice. A stake below
/// the minimum is never recorded (the marker means "a SATISFIED bond was
/// observed").
///
/// Issue #331: the marker is keyed by the chain's genesis hash, so it is
/// read from the verifier (the chain the bond landed on).
async fn record_bond_marker_best_effort(
    state: &LocalState,
    verifier: &dyn agent_chain::ChainVerifier,
    stake: u64,
) {
    if stake < agent_chain::bond::MIN_PROVIDER_STAKE {
        return;
    }
    let genesis = match verifier.signing_genesis_hash().await {
        Ok(genesis) => genesis,
        Err(error) => {
            warn!(
                %error,
                "the bond is on chain, but the bond-satisfied marker could not be recorded: \
                 the chain's genesis hash is unavailable (issue #331)"
            );
            return;
        }
    };
    if let Err(error) = state.record_bond_satisfied_observed(&genesis) {
        warn!(
            %error,
            "the bond is on chain, but the durable bond-satisfied marker could not \
             be recorded: a future automatic tick after an operator release might \
             re-bond -- fix the Agent's local state (owner directive 2026-12-09)"
        );
    }
}
/// ADR-077 start-up switch. LS1: a source directory does not make start-up believe a layer
/// source is wired. With the switch on, the directory is checked so a bad path is named, and the
/// switch is told no source is configured, so the start is refused. The download that uses the
/// directory is a later change.
fn image_layers_switch_for_start(
    enabled: bool,
    pull_mode: bool,
    bind: &str,
    storage: bool,
    dev_dir: Option<&str>,
    disk_limit_bytes: Option<u64>,
) -> Result<Option<agent_core::image_layers_switch::ImageLayersSettings>, String> {
    // One source at a time: the storage source and the dev directory are never both set.
    if storage && dev_dir.is_some() {
        return Err(
            "both the storage source and the dev directory source are set: refusing to start"
                .to_string(),
        );
    }
    if enabled {
        if let Some(dir) = dev_dir {
            agent_core::layer_dir_source::DirLayerSource::new(PathBuf::from(dir))
                .map_err(|error| format!("image layers source: {error}"))?;
        }
    }
    agent_core::image_layers_switch::check_switch(agent_core::image_layers_switch::SwitchInputs {
        enabled,
        pull_mode,
        bind,
        source_configured: storage || dev_dir.is_some(),
        disk_limit_bytes,
    })
}

/// ADR-077, the default of the mirror switch. A provider's own setting always wins: true starts the
/// layers (and refuses to start if they cannot run), false keeps them off. Without a setting they
/// turn on only when a layer source, the Docker disk probe and a disk limit are all configured;
/// otherwise they stay off and the state line says what to set.
/// The bind the mirror uses unless the owner sets one.
fn bind_for_default() -> String {
    env::var("OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR_BIND")
        .unwrap_or_else(|_| "127.0.0.1:5055".to_string())
}

/// IL64: a mirror that cannot be served (its address taken) stops the start only when the owner
/// turned the layers on. With the setting unset the layers stay off and the Agent starts.
pub(crate) fn mirror_serve_failure_is_fatal(setting_unset: bool) -> bool {
    !setting_unset
}

/// IL58: with the setting unset, the layers may start only when the switch accepts every
/// condition. The same check the explicit switch makes, so a refusal here is a refusal there.
pub(crate) fn unset_setting_check(
    pull_mode: bool,
    source: bool,
    bind: &str,
    disk_limit_bytes: Option<u64>,
) -> Result<(), String> {
    agent_core::image_layers_switch::check_switch(agent_core::image_layers_switch::SwitchInputs {
        enabled: true,
        pull_mode,
        bind,
        source_configured: source,
        disk_limit_bytes,
    })
    .map(|_| ())
}

/// IL58: whether the Docker disk probe folder can be read right now (the same free-space read the
/// layers use). No folder set is not an answer.
pub(crate) fn probe_answers_at_start(probe: Option<&std::path::Path>) -> bool {
    probe.is_some_and(|path| agent_core::layer_fetch::filesystem_space(path).is_ok())
}

/// IL58: a start is refused for layers that cannot read Docker's disk only when the owner turned
/// them on. An unset switch never stops the Agent: its layers stay refused at each deploy.
pub(crate) fn refuse_start_for_layers(explicit_on: bool) -> bool {
    explicit_on
}

pub(crate) fn layers_mirror_default(
    setting: Option<bool>,
    source: bool,
    probe_set: bool,
    disk_limit: Option<u64>,
) -> (bool, &'static str) {
    match setting {
        Some(true) => (true, "on: set by the provider"),
        Some(false) => (false, "off: the provider turned it off"),
        None if source && probe_set && disk_limit.is_some() => (
            true,
            "on: a layer source, the Docker disk probe and a disk limit are configured",
        ),
        None => (
            false,
            "off: nothing is configured; to turn it on set OPENINFRA_AGENT_IMAGE_LAYERS_STORAGE=true, OPENINFRA_AGENT_DOCKER_DISK_PROBE and OPENINFRA_AGENT_IMAGE_LAYERS_DISK_LIMIT_BYTES",
        ),
    }
}

/// ADR-077: the most bytes one image may unpack to, from OPENINFRA_AGENT_IMAGE_UNPACKED_BYTES
/// (10 GiB by default). A zero or unreadable value keeps the default, and says so in the log
/// (IL39), where the entry limit refuses to start.
fn image_layers_unpacked_bytes() -> u64 {
    let Ok(raw) = env::var("OPENINFRA_AGENT_IMAGE_UNPACKED_BYTES") else {
        return agent_core::layer_fetch::DEFAULT_UNPACKED_CAP_BYTES;
    };
    match raw.trim().parse::<u64>() {
        Ok(bytes) if bytes > 0 => bytes,
        _ => {
            warn!(value = %raw, "image layers: OPENINFRA_AGENT_IMAGE_UNPACKED_BYTES is not a positive number; the default is used");
            agent_core::layer_fetch::DEFAULT_UNPACKED_CAP_BYTES
        }
    }
}

/// ADR-077: the disk floor the image must leave above its room, from the executor's floor setting
/// for the disk that holds the layer folder.
fn image_layers_disk_floor(dir: &std::path::Path) -> u64 {
    let total = agent_core::layer_fetch::filesystem_space(dir)
        .map(|(_, total)| total)
        .unwrap_or(0);
    agent_executor::disk_floor_for(agent_executor::disk_floor_setting(), total)
}

/// The image-wide entry limit (ADR-077, archive limits), from
/// OPENINFRA_AGENT_IMAGE_LAYERS_MAX_ENTRIES. Unset means the library default.
fn image_layers_max_entries() -> Option<u64> {
    env::var("OPENINFRA_AGENT_IMAGE_LAYERS_MAX_ENTRIES")
        .ok()
        .and_then(|value| value.parse().ok())
}

/// The storage source is on with OPENINFRA_AGENT_IMAGE_LAYERS_STORAGE=true.
fn storage_source_on() -> bool {
    matches!(
        env::var("OPENINFRA_AGENT_IMAGE_LAYERS_STORAGE").as_deref(),
        Ok("true")
    )
}

/// The dev directory source: only with an explicit OPENINFRA_AGENT_IMAGE_LAYERS_DEV_DIR_SOURCE=true
/// and the directory itself. Without the explicit setting the directory is ignored.
fn dev_dir_source() -> Option<String> {
    if !matches!(
        env::var("OPENINFRA_AGENT_IMAGE_LAYERS_DEV_DIR_SOURCE").as_deref(),
        Ok("true")
    ) {
        return None;
    }
    env::var(agent_core::layer_dir_source::SOURCE_DIR_ENV).ok()
}

#[cfg(test)]
mod image_layers_start_tests {
    use super::*;

    #[test]
    fn with_no_source_the_switch_on_still_refuses_to_start() {
        let refused =
            image_layers_switch_for_start(true, true, "127.0.0.1:5055", false, None, Some(1 << 30))
                .expect_err("LS1: no source is configured, so the start is refused");
        assert!(refused.contains("source"), "{refused}");
    }

    #[test]
    fn the_dev_directory_source_starts_only_when_set_explicitly() {
        let dir = tempfile::tempdir().expect("dir");
        let source = dir.path().to_str().expect("utf8");
        let started = image_layers_switch_for_start(
            true,
            true,
            "127.0.0.1:5055",
            false,
            Some(source),
            Some(1 << 30),
        );
        assert!(matches!(started, Ok(Some(_))), "{started:?}");
    }

    #[test]
    fn the_storage_source_starts_the_switch() {
        let started =
            image_layers_switch_for_start(true, true, "127.0.0.1:5055", true, None, Some(1 << 30));
        assert!(matches!(started, Ok(Some(_))), "{started:?}");
    }

    /// IL58 table: every condition of the layers, with the setting unset and then explicit. With
    /// the setting unset the layers are on only in the full row, and no row stops the start (the
    /// check's refusal is folded into "off"). Explicit on refuses exactly the rows the check refuses.
    #[test]
    fn the_unset_setting_never_stops_the_start_in_any_combination() {
        // (pull, source, probe answers, disk limit, bind, expected on when unset)
        type Row = (bool, bool, bool, Option<u64>, &'static str, bool);
        let rows: [Row; 12] = [
            (true, true, true, Some(1 << 30), "127.0.0.1:5055", true),
            (false, true, true, Some(1 << 30), "127.0.0.1:5055", false),
            (true, false, true, Some(1 << 30), "127.0.0.1:5055", false),
            (true, true, false, Some(1 << 30), "127.0.0.1:5055", false),
            (true, true, true, None, "127.0.0.1:5055", false),
            (true, true, true, Some(0), "127.0.0.1:5055", false),
            (true, true, true, Some(1 << 30), "0.0.0.0:5055", false),
            (false, false, false, None, "0.0.0.0:5055", false),
            (true, true, true, Some(1), "127.0.0.1:5055", true),
            (false, true, true, None, "127.0.0.1:5055", false),
            (true, false, false, Some(0), "0.0.0.0:5055", false),
            (false, true, false, Some(1 << 30), "127.0.0.1:5055", false),
        ];
        for (pull, source, probe, limit, bind, expected) in rows {
            let default_on = layers_mirror_default(None, source, probe, limit).0;
            let checked = unset_setting_check(pull, source, bind, limit).is_ok();
            let unset_on = default_on && checked;
            assert_eq!(
                unset_on, expected,
                "unset: pull={pull} source={source} probe={probe} limit={limit:?} bind={bind}"
            );
            // Explicit on: the same rows are refused exactly where the check refuses.
            let explicit = layers_mirror_default(Some(true), source, probe, limit).0;
            assert!(explicit, "an explicit on is always on by the default rule");
            assert_eq!(
                unset_setting_check(pull, source, bind, limit).is_err(),
                !checked
            );
        }
    }

    #[test]
    fn a_taken_mirror_address_stops_the_start_only_when_the_owner_turned_the_layers_on() {
        // IL64: unset, the layers stay off and the Agent starts; explicitly on, it refuses.
        assert!(!mirror_serve_failure_is_fatal(true));
        assert!(mirror_serve_failure_is_fatal(false));
    }

    #[test]
    fn an_unset_switch_never_stops_the_agent_for_a_probe_that_does_not_answer() {
        let dir = tempfile::tempdir().expect("tempdir");
        // No probe, or a probe folder that does not exist: not an answer.
        assert!(!probe_answers_at_start(None));
        assert!(!probe_answers_at_start(Some(&dir.path().join("missing"))));
        // A readable folder answers.
        assert!(probe_answers_at_start(Some(dir.path())));
        // Unset and not answering: the layers stay off and the Agent starts.
        let (on, _) = layers_mirror_default(None, true, false, Some(1 << 30));
        assert!(!on);
        assert!(!refuse_start_for_layers(false));
        // Explicitly on: the start is refused, with the reason.
        let (on, _) = layers_mirror_default(Some(true), true, false, Some(1 << 30));
        assert!(on);
        assert!(refuse_start_for_layers(true));
    }

    #[test]
    fn the_layers_default_is_on_only_where_everything_is_configured() {
        // A provider's own setting always wins, both ways.
        assert!(layers_mirror_default(Some(true), false, false, None).0);
        assert!(!layers_mirror_default(Some(false), true, true, Some(1)).0);
        // Unset: on only with a source, the probe and a disk limit.
        assert!(layers_mirror_default(None, true, true, Some(1 << 30)).0);
        assert!(!layers_mirror_default(None, true, true, None).0);
        assert!(!layers_mirror_default(None, true, false, Some(1 << 30)).0);
        assert!(!layers_mirror_default(None, false, true, Some(1 << 30)).0);
        // The off state from nothing names what to set.
        let (_, state) = layers_mirror_default(None, false, false, None);
        assert!(
            state.contains("OPENINFRA_AGENT_IMAGE_LAYERS_STORAGE=true"),
            "{state}"
        );
    }

    #[test]
    fn storage_and_the_dev_directory_together_refuse_to_start() {
        let dir = tempfile::tempdir().expect("dir");
        let source = dir.path().to_str().expect("utf8");
        let refused = image_layers_switch_for_start(
            true,
            true,
            "127.0.0.1:5055",
            true,
            Some(source),
            Some(1 << 30),
        )
        .expect_err("both sources set");
        assert!(refused.contains("both"), "{refused}");
    }

    #[test]
    fn a_missing_source_directory_is_named_when_the_switch_is_on() {
        let refused = image_layers_switch_for_start(
            true,
            true,
            "127.0.0.1:5055",
            false,
            Some("/nonexistent/openinfra-layers"),
            Some(1 << 30),
        )
        .expect_err("refused");
        assert!(refused.contains("image layers source"), "{refused}");
    }

    #[test]
    fn only_an_explicit_off_frees_the_kept_layers() {
        // IL65: an empty setting leaves them alone (another Agent may use the same images).
        assert!(!frees_kept_layers_at_start(false, None));
        assert!(frees_kept_layers_at_start(false, Some(false)));
        // On never frees them, and an explicit on never does either.
        assert!(!frees_kept_layers_at_start(true, Some(false)));
        assert!(!frees_kept_layers_at_start(false, Some(true)));
    }

    #[test]
    fn with_the_switch_off_nothing_is_read_or_refused() {
        let ok = image_layers_switch_for_start(
            false,
            true,
            "127.0.0.1:5055",
            false,
            Some("/nonexistent"),
            None,
        );
        assert!(matches!(ok, Ok(None)));
    }
}

/// The closing loop's way to remove a failed or lost workload for good.
struct RetireWithExecutor(Arc<dyn Executor>);

#[async_trait::async_trait]
impl agent_chain::closing::Retire for RetireWithExecutor {
    async fn retire(&self, workload_id: &str) -> std::result::Result<bool, String> {
        self.0
            .retire(workload_id)
            .await
            .map_err(|error| error.to_string())
    }

    async fn remove_retired(&self, workload_id: &str) -> std::result::Result<(), String> {
        self.0
            .remove_retired(workload_id)
            .await
            .map_err(|error| error.to_string())
    }
}

/// The partial statements' way to measure a running workload.
struct SampleWithExecutor(Arc<dyn Executor>);

#[async_trait::async_trait]
impl agent_chain::partial::Sampler for SampleWithExecutor {
    async fn sample(
        &self,
        workload_id: &str,
        now_unix: u64,
    ) -> std::result::Result<agent_chain::partial::Sample, String> {
        let sample = self
            .0
            .usage_summary(
                workload_id,
                now_unix,
                agent_chain::metering::MAX_METERING_PERIOD_SECONDS,
            )
            .await
            .map_err(|error| error.to_string())?;
        Ok(agent_chain::partial::Sample {
            sequence: sample.sequence,
            period_start: sample.period_start,
            period_end: sample.period_end,
            totals: agent_core::local_state::UsageTotals {
                cpu_core_seconds: sample.cpu_core_seconds,
                ram_mb_seconds: sample.ram_mb_seconds,
                storage_gb_seconds: sample.storage_gb_seconds,
                network_egress_mb: sample.network_egress_mb,
                network_ingress_mb: sample.network_ingress_mb,
                gpu_seconds: sample.gpu_seconds,
            },
        })
    }
}

/// ADR-077 I2: the function fetch over the configured layer source, answering liveness from the
/// records. Without a liveness answer every lease reads as Unknown, which is NotYet: nothing is
/// fetched or tied. `None` when no source directory is configured.
fn function_image_fetch(
    records: &agent_executor::ImageLayerRecords,
    factory: Arc<dyn agent_core::layer_fetch::LayerSourceFactory>,
) -> Option<Arc<dyn agent_core::function_tie::FunctionImageFetch>> {
    let limits = agent_core::layer_fetch::ImageLimits {
        disk_bytes: records.disk_limit_bytes,
        unpacked_bytes: image_layers_unpacked_bytes(),
        disk_floor_bytes: image_layers_disk_floor(&records.blob_dir),
        max_entries: image_layers_max_entries()
            .unwrap_or(agent_core::layer_fetch::ImageLimits::default().max_entries),
        ..Default::default()
    };
    let live: agent_core::layer_liveness::LeaseLiveness = records
        .liveness
        .clone()
        .unwrap_or_else(|| Arc::new(|_, _| agent_core::layer_fetch::LiveRead::Unknown));
    Some(Arc::new(
        agent_core::function_wiring::function_fetch_with_factory(
            factory,
            records.blob_dir.clone(),
            limits,
            records.records.clone(),
            live,
        ),
    ))
}

/// The source factory for this Agent's image layers, or `None` when no source is on. The
/// storage source asks the lease's part per deployment; the dev directory is one fixed list.
fn image_layer_factory(
    delivery: Option<Arc<agent_chain::delivery::SpecDelivery>>,
    verifier: Option<Arc<dyn agent_chain::ChainVerifier>>,
    provider: Option<[u8; 32]>,
    seed: [u8; 32],
    allow_non_public: bool,
) -> Option<Arc<dyn agent_core::layer_fetch::LayerSourceFactory>> {
    if storage_source_on() {
        return Some(Arc::new(image_layers_source::StorageLayerFactory::new(
            delivery,
            verifier,
            provider,
            seed,
            tokio::runtime::Handle::current(),
            allow_non_public,
        )));
    }
    let dir = dev_dir_source()?;
    let source = agent_core::layer_dir_source::DirLayerSource::new(PathBuf::from(dir)).ok()?;
    let sources: Vec<agent_core::layer_fetch::SourceRef> = vec![Arc::new(source)];
    Some(agent_core::layer_fetch::fixed_sources(sources))
}

/// ADR-077: starts the loopback OCI mirror when `OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR`
/// is true. The bind must be loopback (default 127.0.0.1:5055). Until the layer fetch
/// fills a store (piece 4), the mirror serves no blobs.
/// a build with the short retention may keep a database only on a state folder that is empty or that
/// it marked itself. Any other folder, which may hold real tenant data, is refused.
fn refuse_foreign_state_folder(path: &std::path::Path) -> anyhow::Result<()> {
    const MARK: &str = ".test-short-retention";
    if path.join(MARK).exists() {
        return Ok(());
    }
    let empty = match std::fs::read_dir(path) {
        Ok(mut entries) => entries.next().is_none(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => return Err(error.into()),
    };
    if !empty {
        anyhow::bail!(
            "this build has test-short-retention (60-second database retention): it refuses the state folder {} because it holds data it did not create. Use an empty folder.",
            path.display()
        );
    }
    std::fs::create_dir_all(path)?;
    std::fs::write(path.join(MARK), b"test build\n")?;
    Ok(())
}

async fn start_image_layers_mirror(
    blob_dir: PathBuf,
    pull_mode: bool,
    liveness: Option<agent_core::layer_liveness::LeaseLiveness>,
) -> Result<
    Option<(
        tokio::task::JoinHandle<()>,
        agent_executor::ImageLayerRecords,
    )>,
> {
    let mirror_setting = parse_env::<bool>("OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR")?;
    let disk_limit_setting = parse_env::<u64>("OPENINFRA_AGENT_IMAGE_LAYERS_DISK_LIMIT_BYTES")?;
    let source_setting = storage_source_on() || dev_dir_source().is_some();
    // IL58: an unset switch turns on only if the disk probe answers now. A probe that does not
    // answer leaves the layers off, with a warning, and the Agent starts. An explicit "on" is
    // checked again below and refuses to start with the reason.
    let probe_path = env::var_os("OPENINFRA_AGENT_DOCKER_DISK_PROBE").map(PathBuf::from);
    let probe_set = probe_path.is_some();
    let probe_answers = probe_answers_at_start(probe_path.as_deref());
    if mirror_setting.is_none() && source_setting && probe_set && !probe_answers {
        warn!("image layers stay off: the Docker disk probe does not answer at start; set OPENINFRA_AGENT_DOCKER_DISK_PROBE to a folder on Docker's disk to turn them on");
    }
    let (mut enabled, state) = layers_mirror_default(
        mirror_setting,
        source_setting,
        probe_set && probe_answers,
        disk_limit_setting,
    );
    // IL58: with the setting unset, no layer condition may stop the start. A combination the switch
    // would refuse (a chain mode other than pull, a disk limit of 0, a bind that is not loopback)
    // leaves the layers off with a warning.
    if mirror_setting.is_none() && enabled {
        if let Err(reason) = unset_setting_check(
            pull_mode,
            source_setting,
            &bind_for_default(),
            disk_limit_setting,
        ) {
            warn!(%reason, "image layers stay off: a condition for them is not met");
            enabled = false;
        }
    }
    info!(state, "image layers");
    let bind = env::var("OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR_BIND")
        .unwrap_or_else(|_| "127.0.0.1:5055".to_string());
    let disk_limit_bytes = disk_limit_setting;
    if let Ok(raw) = env::var("OPENINFRA_AGENT_IMAGE_LAYERS_MAX_ENTRIES") {
        raw.parse::<u64>().map_err(|_| {
            anyhow::anyhow!(
                "image layers: OPENINFRA_AGENT_IMAGE_LAYERS_MAX_ENTRIES is not a number"
            )
        })?;
    }
    // ADR-077 switch: every requirement is checked before anything starts. No layer source
    // exists yet, so an on switch refuses to start here.
    let dev_dir = dev_dir_source();
    let settings = image_layers_switch_for_start(
        enabled,
        pull_mode,
        &bind,
        storage_source_on(),
        dev_dir.as_deref(),
        disk_limit_bytes,
    )
    .map_err(|reason| anyhow::anyhow!("image layers: {reason}"))?;
    let Some(settings) = settings else {
        return Ok(None);
    };
    let listener = agent_core::lease_mirror::listener_config(enabled, &bind)
        .map_err(|error| anyhow::anyhow!("image layers mirror: {error:?}"))?;
    if !listener.enabled {
        return Ok(None);
    }
    let leases = Arc::new(std::sync::RwLock::new(
        agent_core::lease_layers::LeaseLayers::new(),
    ));
    agent_core::layer_blob_store::create_private_dir(&blob_dir)
        .map_err(|error| anyhow::anyhow!("image layers folder: {error}"))?;
    // FN7 piece 1: the mirror serves the verified blobs of the folder, and only the blobs that a
    // lease's manifest names are served (the lease decision is in the mirror).
    let blobs: Arc<dyn agent_core::lease_mirror::BlobStore> = Arc::new(
        agent_core::layer_blob_store::FolderBlobStore::new(blob_dir.clone())
            .map_err(|error| anyhow::anyhow!("image layers folder: {error}"))?,
    );
    // IL64: with the setting unset, a mirror address that is already taken (another Agent on this
    // machine) leaves the layers off with a warning; the Agent starts. An explicit on refuses.
    let served =
        agent_core::lease_mirror::serve(leases.clone(), blobs, listener, liveness.clone()).await;
    let (address, task) = match served {
        Ok(served) => served,
        Err(error) if !mirror_serve_failure_is_fatal(mirror_setting.is_none()) => {
            warn!(%bind, ?error, "image layers stay off: the mirror address cannot be served; the Agent starts without layers");
            return Ok(None);
        }
        Err(error) => return Err(anyhow::anyhow!("image layers mirror: {error:?}")),
    };
    info!("image layers mirror listening on {address} (loopback only)");
    let records = agent_executor::ImageLayerRecords {
        records: leases,
        mirror: address.to_string(),
        blob_dir,
        disk_limit_bytes: settings.disk_limit_bytes,
        liveness,
    };
    Ok(Some((task, records)))
}

/// IL65: a start frees the layers kept while the switch was on only when the owner turned the
/// switch off explicitly. With the setting empty another Agent on this machine may use the same
/// images, so nothing is removed.
pub(crate) fn frees_kept_layers_at_start(layers_on: bool, setting: Option<bool>) -> bool {
    !layers_on && setting == Some(false)
}

async fn handle_start(dev: bool, lease_records_flag: bool) -> Result<()> {
    // one board for the epoch timer and the database admission, so both see the same epoch.
    let epoch_board = Arc::new(agent_pgdb::epoch_source::EpochBoard::new());
    // The mTLS Agent takes its Portal keys from config.yaml, so it starts only
    // on one that no other account can write.
    let config = if dev {
        load_config()?
    } else {
        load_trusted_config()?
    };
    let allow_non_public_dev = config.chain.allow_non_public_locators_dev;
    warn_if_unpaid(config.chain.chain_mode, "start");
    if let Some(notice) = agent_chain::key_change_period::period_override_notice() {
        warn!("{notice}");
        eprintln!("WARNING (start): {notice}");
    }
    // ADR-079: refused before anything starts.
    disk_waiver::check_vm_backend(
        config.executor.vm_enabled,
        &config.control_plane.endpoint_list(),
    )
    .await?;
    // FI1: read before config is moved below.
    let tenant_listener_on = config.tenant_listener.enabled;
    // ADR-044 Amendment 1 rule 2 / required test 4: the configured bond
    // amount is resolved (and a below-MinProviderStake amount REFUSED)
    // before anything else starts -- in every chain mode, `off` included:
    // a misconfigured amount is a startup refusal, never a silently-clamped
    // bond and never a config that only fails later at bond time.
    let bond_amount = agent_chain::bond::resolve_bond_amount(config.chain.bond_amount)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    // ADR-027 Amendment 1: who may command this Agent is resolved before
    // anything starts, so a missing or malformed key is a start-up refusal.
    // The --dev listener is loopback plaintext and identifies no caller.
    let portals = mtls::LivePortalKeys::from(if dev {
        agent_core::PortalKeys::default()
    } else {
        authz::startup_portal_keys(&config)?
    });
    // ADR-053 Amendment 4 (#343): the observation pipeline is off by default. No store
    // backend is built into the Agent yet, so an enabled pipeline is refused at startup
    // instead of running with nowhere to put its batches.
    if config.observation.enabled {
        anyhow::bail!(
            "observation.enabled is set, but this Agent has no observation store backend yet \
             (ADR-053 Amendment 4); set it to false"
        );
    }
    // Issue #228 Phase A (ADR-044 §8, design §7.2/§7.3): build the chain
    // verifier from config at startup. `chain_mode = off` (the default)
    // builds nothing and changes nothing -- today's behaviour exactly
    // (required test 9); `verify` constructs the verifier, the
    // provider-signed confirmation submitter, and spawns the restart
    // rescan; `pull` (Phase B, issue #228 / ADR-044 §4) builds the same
    // verifier and ADDS the finalized-chain watch loop + the fail-closed
    // abandon submitter below. The deploy handler's Control Plane
    // disconnect gate is dropped in `pull` mode inside agent-api (ADR-044
    // §5 amending ADR-028 §2: the chain is the anchor for new work).
    let chain_verifier = agent_chain::build_verifier(&config.chain).await?;
    // ADR-053 OW1b: the tenant log switch is off by default. With it on, a missing setting refuses the
    // start, and the message names each one (log_wiring).
    let log_switch = log_wiring::enabled_from_env();
    // The observer the executor is given now; its real sources are installed later in the start, once
    // the delivery exists. With the switch off it is not given at all.
    let log_late = Arc::new(log_wiring::LateObserver::default());
    // ADR-057 Amendment 8: the snapshot loop is off unless the owner turns it on. When it is on and a
    // piece it needs is missing, the Agent refuses to start, and the error names each missing piece.
    agent_snapshot::wiring::preflight(
        agent_snapshot::run::enabled_from_env(),
        agent_snapshot::wiring::Needs {
            chain_verifier: chain_verifier.is_some(),
        },
    )
    .map_err(|message| anyhow::anyhow!(message))?;
    // Minimum terms are read from the chain: without one, every deploy would
    // be refused, so say so at start instead.
    if config.chain.payment.is_some() && chain_verifier.is_none() {
        anyhow::bail!("chain.payment needs a chain source: set chain_mode to verify or pull");
    }
    // Without a price the Agent starts any lease, paid for or not. On a real network that is
    // refused at start: a provider must say what it asks before it runs a tenant's workload.
    if chain_verifier.is_some() && !asks_a_price(config.chain.payment.as_ref()) {
        let development =
            agent_chain::configured_chain_spec(&config.chain)?.map(|spec| spec.development);
        if let Some(message) = missing_payment_refusal(config.chain.payment.as_ref(), development) {
            anyhow::bail!(message);
        }
    }
    // ADR-077: the loopback OCI mirror starts only when the owner turns it on.
    let image_layers_dir = config
        .executor
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("image-layers");
    let pull_mode = matches!(config.chain.chain_mode, agent_core::ChainMode::Pull);
    // (#793): a rotation stopped part way is finished before the identity is loaded, so the
    // Agent signs with the key in force and goes on in this run. A rotation that can no longer land starts
    // the Agent with the key in force; while it may still land, the start waits for the chain.
    {
        let probe = Ed25519IdentityManager::new(config.security.key_path.clone())?;
        let pending = probe.next_key_path().exists()
            || agent_chain::rotation::marker_exists(&config.security.key_path);
        if pending {
            let Some(verifier) = chain_verifier.as_ref() else {
                anyhow::bail!(
                    "a key rotation was stopped part way, and it needs the chain to finish: \
                     configure the chain, then start the Agent again"
                );
            };
            let finished = agent_chain::rotation::finish_unfinished(
                verifier.as_ref(),
                &config.security.key_path,
                &config.chain.encryption_key_path,
                agent_chain::rotation::FINISH_POLL,
            )
            .await?;
            if finished {
                info!("a key rotation that was stopped part way is finished: the Agent signs with its new key");
            } else if probe.next_key_path().exists() {
                warn!(
                    "a key rotation did not land before its deadline and was not finished: the Agent starts \
                     with the key in force. Run `rotate-key` to rotate again"
                );
            }
        }
    }
    let identity_manager = Arc::new(Ed25519IdentityManager::new(
        config.security.key_path.clone(),
    )?);
    let inventory_manager = Arc::new(InventoryManager::new());
    // a test build with the short retention runs only on an empty state folder, or one it marked itself.
    if agent_core::local_state::SHORT_RETENTION_BUILD {
        refuse_foreign_state_folder(&config.executor.state_path)?;
    }
    let local_state = Arc::new(LocalState::open(&config.executor.state_path)?);
    if chain_verifier.is_some() {
        local_state.expect_chain();
    }
    // ADR-075 Amendment 2: the epoch timer reads the finalized epoch of every managed database this
    // Agent holds. Behind OPENINFRA_AGENT_MANAGED_DATABASES, off by default: with the switch off nothing
    // is read.
    if let Some(verifier) = chain_verifier.clone() {
        let switch = agent_pgdb::epoch_source::managed_databases_switch(
            std::env::var(agent_pgdb::epoch_source::MANAGED_DATABASES_ENV)
                .ok()
                .as_deref(),
        );
        // ADR-058: the maintenance also runs for a held database with the switch off.
        let held = database_records_held(&local_state);
        if agent_pgdb::epoch_source::database_maintenance_runs(switch, held) {
            // The light client gives the genesis hash only once it is synced, so the read is repeated.
            let board = Arc::clone(&epoch_board);
            let state = local_state.clone();
            let period = std::time::Duration::from_secs(5);
            tokio::spawn(async move {
                let genesis = agent_pgdb::epoch_source::genesis_when_ready(
                    || verifier.signing_genesis_hash(),
                    period,
                )
                .await;
                let _timer = agent_pgdb::epoch_source::start_epoch_timer(
                    true, verifier, genesis, board, state, period,
                );
                info!("the managed database epoch timer is on");
            });
        }
    }
    // Every provider-signed write is for this account, the one the provider
    // was registered under; the identity key signs for it (ADR-044 §1.2,
    // and through `act_as` once rotated). Derived once, whenever a verifier
    // exists.
    let chain_account: Option<[u8; 32]> = if chain_verifier.is_some() {
        Some(identity_manager.account().await?)
    } else {
        None
    };
    if let (Some(verifier), Some(account)) = (chain_verifier.as_ref(), chain_account) {
        agent_chain::chain_records::start(
            Arc::clone(verifier),
            account,
            Arc::clone(&local_state),
            agent_chain::chain_records::OperatorChoice {
                state_path: config.executor.state_path.clone(),
                without_asking: config.chain.stop_other_chain_workloads,
            },
        )
        .await;
    }
    // ADR-077 LS3/LS8: the liveness answer is read from the finalized chain, for this provider.
    let image_layers_liveness = match (chain_verifier.clone(), chain_account) {
        (Some(chain), Some(provider)) => Some(agent_core::layer_liveness::liveness_closure(
            Arc::new(agent_chain::callerauth_leases::ChainLeaseWindows::new(
                chain,
            )),
            tokio::runtime::Handle::current(),
            provider,
            agent_core::layer_liveness::LIVENESS_READ_TIMEOUT,
        )),
        _ => None,
    };
    let mut layer_delivery: Option<Arc<agent_chain::delivery::SpecDelivery>> = None;
    // ADR-077 field 17: the storage factory is set once the delivery component exists.
    let layer_source_slot: Arc<
        std::sync::OnceLock<Arc<dyn agent_core::layer_fetch::LayerSourceFactory>>,
    > = Arc::new(std::sync::OnceLock::new());
    // ADR-077 storage source inputs, taken before the verifier and identity move below.
    let layer_verifier = chain_verifier.clone();
    let layer_seed = identity_manager.ed25519_seed();
    let image_layers_folder = image_layers_dir.clone();
    let image_layers =
        start_image_layers_mirror(image_layers_dir, pull_mode, image_layers_liveness).await?;
    // ADR-077 I2: the records a function's tie is checked against, and the mirror address they
    // are served from. None while the mirror is off.
    let tie_layers = image_layers
        .as_ref()
        .map(|(_, records)| (records.records.clone(), records.mirror.clone()));

    // ADR-067: tenant-signed RPCs are off unless the operator enables them.
    // Enabling them needs the chain source the lease reads come from.
    let tenant_gate = match (
        config.tenant_callers.enabled,
        chain_verifier.clone(),
        chain_account,
    ) {
        (false, _, _) => None,
        (true, Some(chain), Some(provider)) => {
            let started_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            info!("tenant-signed RPCs are enabled (ADR-067)");
            Some(authz::build_tenant_gate(chain, provider, started_at).await?)
        }
        (true, _, _) => anyhow::bail!(
            "tenant_callers.enabled needs a chain source: set chain_mode to verify or pull"
        ),
    };
    // ADR-046 §2 (issue #230, owner directive 2026-12-09): the
    // operational-float monitor. Fees are charged up front on every
    // extrinsic and refunded on a duty's first success; an Agent whose free
    // balance falls below the configured threshold must REPORT that state,
    // never let its provider-signed writes (confirmations, abandonment, key
    // publication) fail at validation silently. The monitor reads the
    // balance from finalized state through the verifier's existing seam --
    // frame_system::Account (the runtime wires pallet_balances' AccountStore
    // = System; the free balance sits at offset 16 of the 56-byte AccountInfo,
    // empirically verified -- see float.rs) -- and logs the named transitions;
    // see agent-cli/src/float.rs and agent-core/src/float.rs for the placement
    // rationale (in-process state + logs -- not LocalState, not the frozen
    // heartbeat wire) and for the FLOAT-vs-BOND boundary (bonding is decided:
    // ADR-044 Amendment 1 has the Agent place its OWN bond -- #306, merged,
    // implements it; this monitor watches the float, never the bond).
    if let (Some(verifier), Some(account)) = (chain_verifier.as_ref(), chain_account) {
        // Fees are paid by the key that signs: the present key's account
        // once rotated.
        let payer = match identity_manager.acts_for().await? {
            Some(_) => own_public_key(identity_manager.as_ref()).await?,
            None => account,
        };
        float::spawn_monitor(
            Arc::clone(verifier),
            payer,
            config.chain.float_threshold,
            account,
            Arc::clone(&local_state),
            config.executor.state_path.clone(),
        );
    }
    // design §4.1/§4.4: the confirmation queue (single-flight per lease,
    // sequential nonces, bounded finality wait, restart rescan). Submissions
    // ride the configured source's OWN channel (light_client: smoldot-light's
    // transactions service gossips over p2p; operator_node: JSON-RPC to the
    // operator's own node) -- no separate RPC client exists on any path.
    let confirmation_submitter: Option<Arc<agent_chain::submit::ConfirmationSubmitter>> =
        match (chain_verifier.as_ref(), chain_account) {
            (Some(verifier), Some(account)) => {
                let submitter = Arc::new(agent_chain::submit::ConfirmationSubmitter::new(
                    Arc::clone(verifier),
                    identity_manager.clone(),
                    account,
                ));
                // design §4.4 / ADR-044 required test 7: the restart rescan
                // resumes confirmations not yet recorded on chain -- an
                // Agent killed between local RUNNING and the extrinsic
                // confirms exactly once after restart (the chain, not a
                // local flag, is the source of truth). A not-yet-synced
                // light client refuses with NotSynced until it can answer:
                // retry on a bounded cadence, never give up silently.
                let rescan_submitter = Arc::clone(&submitter);
                let rescan_state = Arc::clone(&local_state);
                tokio::spawn(async move {
                    loop {
                        match rescan_submitter.rescan(&rescan_state).await {
                            Ok(enqueued) => {
                                info!(
                                    enqueued,
                                    "restart rescan complete: unconfirmed on-chain \
                                     deployments resumed"
                                );
                                break;
                            }
                            Err(error) => {
                                warn!(%error, "restart rescan failed; retrying in 30s");
                                tokio::time::sleep(Duration::from_secs(30)).await;
                            }
                        }
                    }
                });
                Some(submitter)
            }
            _ => None,
        };
    // ADR-045 §3 (issue #229 slice 2): the Agent's DEDICATED encryption key
    // -- the X-Wing seed whose public half tenants seal workload-spec
    // envelopes to. Generated once (the seed file is the only copy; a
    // present file of the wrong length is a loud refusal, never an
    // overwrite), published provider-signed through set_encryption_key on a
    // bounded retry cadence until the finalized chain carries it (a
    // provider without a published key is not eligible for v2 workloads --
    // the chain enforces it, ADR-045 §3). Both chain modes publish: the
    // chain picks the provider, and a `verify`-mode Agent can be chosen for
    // a v2 workload just like a `pull` one. The PRIVATE half stays here and
    // only feeds the pull path's delivery component below.
    // One store of the replaced keys, shared by every holder, so a reload
    // (SIGHUP) reaches all of them.
    let previous_encryption_keys = agent_chain::previous_keys::PreviousKeys::default();
    let encryption_keypair: Option<(
        agent_chain::hybridkem::PrivateKey,
        agent_chain::hybridkem::PublicKey,
    )> = match (chain_verifier.as_ref(), chain_account) {
        (Some(verifier), Some(account)) => {
            let (private, public) = agent_chain::encryption::load_or_generate_key_pair(
                &config.chain.encryption_key_path,
            )
            .map_err(|error| {
                anyhow::anyhow!(
                    "encryption key file {}: {error}",
                    config.chain.encryption_key_path.display()
                )
            })?;
            previous_encryption_keys.replace(
                agent_chain::encryption::load_previous_keys(&config.chain.encryption_key_path)
                    .map_err(|error| anyhow::anyhow!("previous encryption keys file: {error}"))?,
            );
            agent_chain::encryption::spawn_publish_loop(
                Arc::clone(verifier),
                identity_manager.clone(),
                account,
                public.clone(),
            );
            spawn_key_reload(
                config.chain.encryption_key_path.clone(),
                previous_encryption_keys.clone(),
            )?;
            Some((private, public))
        }
        _ => None,
    };
    // ADR-053 OW1b: with the tenant log switch on, a missing setting refuses the start, and the
    // message names each one. Checked once the encryption key is known, before the executor is built.
    log_wiring::check_for_start(
        &config,
        log_switch,
        chain_verifier.is_some(),
        encryption_keypair.is_some(),
        chain_account.is_some(),
    )
    .map_err(|reason| anyhow::anyhow!(reason))?;
    // ADR-044 Amendment 2: an Agent in verify or pull whose chain stays unreachable says so,
    // with the reason and what to check, instead of sitting idle.
    if let Some(verifier) = chain_verifier.as_ref() {
        chain_reachability::spawn_watchdog(Arc::clone(verifier), config.chain.chain_mode);
    }

    // ADR-065: the mesh between a tenant's leases, off unless the operator
    // enables it. Off, it takes down what an earlier run left.
    match mesh::configured(
        &config,
        chain_verifier.as_ref(),
        identity_manager.clone(),
        chain_account,
        Arc::clone(&local_state),
        encryption_keypair
            .as_ref()
            .map(|(private, _)| private.clone()),
        previous_encryption_keys.clone(),
    )? {
        Some(mesh) => mesh.spawn()?,
        None => mesh::take_down(&config),
    }

    // ADR-044 Amendment 1 rules 2-3: the AUTO-BOND loop -- in `verify` and
    // `pull` modes the Agent places its own bond (pallet-provider-registry's
    // `bond_stake`, signed with its own key) through the same agent-chain
    // submitter that signs its confirmations, on the bounded 30 s cadence,
    // until the finalized bond satisfies ADR-036 §1's gate. This is where
    // the loop lives and why: rule 3 names BOTH chain modes (the pull
    // watcher alone would miss `verify`), and the encryption-publication
    // loop above is the exact precedent -- a per-mode background task
    // composed here in agent-cli, running until its condition is satisfied,
    // loud on every failure. `off` builds nothing (the promise holds); the
    // operator's one-shot is `agent-cli bond` (rule 3's second entry point).
    if matches!(
        config.chain.chain_mode,
        agent_core::ChainMode::Verify | agent_core::ChainMode::Pull
    ) {
        if let (Some(verifier), Some(account)) = (chain_verifier.as_ref(), chain_account) {
            agent_chain::bond::spawn_bond_loop(
                Arc::clone(verifier),
                identity_manager.clone(),
                account,
                bond_amount,
                config.chain.bond_fee_float,
                Arc::clone(&local_state),
            );
            // ADR-049 stage C (issue #401): the provider's own `activate()`,
            // submitted once Verified and bonded -- the Control Plane no
            // longer makes a provider Active.
            agent_chain::activate::spawn_activate_loop(
                Arc::clone(verifier),
                identity_manager.clone(),
                account,
            );
            // ADR-049 §2 (issue #337): the Agent publishes its own offer
            // (announce_offer, then declare_offer_attributes) once Active; the
            // Control Plane's root-gated `_for` calls are retired. The
            // inventory is read once at start: the offer is the host's
            // declared total capacity, which the Control Plane's old
            // reconciler also took from the join-time report.
            match storage::host_inventory(&inventory_manager, &config) {
                Ok(inventory) => agent_chain::offer::spawn_offer_loop_live(
                    Arc::clone(verifier),
                    identity_manager.clone(),
                    account,
                    offer_reader(&config, &inventory, Arc::clone(&local_state)),
                    Arc::clone(&local_state),
                    config.executor.state_path.clone(),
                    probe_image::spawn_until_present(config.executor.isolation_probe_image.clone()),
                ),
                Err(error) => warn!(
                    %error,
                    "DEGRADED: could not read the host inventory; this Agent publishes no \
                     on-chain offer until it restarts with a readable inventory"
                ),
            }
            info!(
                bond_amount,
                fee_float = config.chain.bond_fee_float,
                "chain_mode = verify|pull: the auto-bond loop is running (ADR-044 Amendment 1; \
                 bond_stake is the Agent's own write, MinProviderStake is the floor)"
            );
        }
    }
    if config.chain.chain_mode == agent_core::ChainMode::Off {
        spawn_left_offer_withdrawal(&config, Arc::clone(&identity_manager));
    }
    // Issue #228 Phase B (ADR-044 §4/§2) + ADR-045 §4 (issue #229 slice 2):
    // `chain_mode = pull` adds the autonomous pieces on top of verify's
    // machinery -- the fail-closed abandon submitter (reusing the
    // permissionless abandon_unstarted_lease release path; see agent-chain's
    // abandon.rs for the verified semantics), the spec-delivery component
    // (polling the lease's on-chain delivery locators + the
    // operator-configured mailboxes, opening the HPKE envelope, verifying
    // the v2 commitment, and deploying verified specs through the same
    // executor + confirmation queue the push path uses), and the
    // finalized-chain watch loop that drives both (discovering the leases
    // naming this Agent, deduping push+pull on lease_id). The wiring lives
    // AFTER the executor is built below: the delivery hook deploys through
    // it.
    // ADR-013 §3: the most recently ReportHeartbeat-pushed set of active
    // Network Validator keys, read live by the mTLS verifier built below
    // (non-dev branch) and updated after every successful heartbeat
    // round-trip by the background task spawned here. Built unconditionally
    // (even in --dev, where it's never read) so report_heartbeat_with_state
    // has one signature regardless of mode.
    let validator_allowlist = ValidatorAllowlist::new();
    // ADR-013 amendment §1: with a chain client the finalized validator set is
    // the only authority; the Control Plane's push is ignored from here on.
    let mut published_mailboxes = None;
    if let Some(verifier) = chain_verifier.clone() {
        // RR18: an unreadable file or a wrong pin stops the start, like a malformed
        // list: the Agent would otherwise run and publish nowhere.
        let chain_spec = agent_chain::configured_chain_spec(&config.chain)?;
        published_mailboxes = chain_spec
            .as_ref()
            .and_then(|spec| spec.endpoint_mailboxes().cloned());
        validator_allowlist.enable_chain_authority();
        let list_path = config.security.key_path.with_file_name("validator-set.txt");
        // The light client's chain is the one its spec file describes. An operator node
        // knows its genesis from the start, and its spec file, if any, is not checked.
        let spec_genesis = chain_spec
            .filter(|_| config.chain.source == agent_core::ChainSource::LightClient)
            .map(|spec| spec.genesis_sha256());
        chain_allowlist::spawn(
            verifier,
            validator_allowlist.clone(),
            list_path,
            spec_genesis,
        );
    }
    // ADR-028 §1/§2: one DisconnectState per process, shared between the
    // heartbeat loop below (the only writer: record_success/
    // record_failure) and AgentGrpcServer's deploy() handler (the reader
    // that refuses new work once disconnected). Both already share one
    // process and one Arc<LocalState> handle -- this needs no new
    // cross-task coordination primitive beyond another Arc-backed clone.
    let disconnect_state = DisconnectState::new();
    // The stored leaf is used only by an Agent that enrols: a --dev Agent or one with TLS_CERT_FILE never stores a new
    // leaf, so an old one is not a reason to join again. Say so in the log when TLS_CERT_FILE is set.
    let static_identity = env::var("TLS_CERT_FILE").is_ok();
    let stored_leaf_used = stored_leaf_is_used(dev, static_identity);
    if static_identity {
        info!("TLS_CERT_FILE is set: the stored leaf is not used, so its expiry is not checked");
    }
    // ADR-064 Amendment 2: each Portal is heartbeated on its own, with its own
    // certificate and its own connected state.
    for portal in config.control_plane.contacted_portals() {
        let mut heartbeat_config = config.clone();
        heartbeat_config.control_plane = config.control_plane.for_portal(portal);
        let heartbeat_state = Arc::clone(&local_state);
        let heartbeat_allowlist = validator_allowlist.clone();
        let heartbeat_disconnect_state = match portal {
            Some(account) => disconnect_state.portal(account),
            None => disconnect_state.clone(),
        };
        let heartbeat_chain = chain_verifier.clone();
        let renewal_config = heartbeat_config.clone();
        tokio::spawn(async move {
            // Consecutive joins again that did not end in a stored certificate.
            let mut rejoin_attempts: u32 = 0;
            // The one error for a refusal that a join cannot cure while TLS_CERT_FILE is set: said once, not on every
            // heartbeat, and again for a later refusal once a heartbeat was accepted in between.
            let mut static_identity_reported = false;
            loop {
                // An expired leaf is not sent to the Control Plane, whose answer would never come back.
                let outcome =
                    if stored_leaf_used && leaf_expired_on_this_clock(&heartbeat_state, portal) {
                        Err(anyhow::Error::new(LeafExpired))
                    } else {
                        report_heartbeat_with_state(
                            &heartbeat_config,
                            dev,
                            &heartbeat_state,
                            &heartbeat_allowlist,
                        )
                        .await
                    };
                match outcome {
                    Ok(()) => {
                        // The count restarts only when a heartbeat is accepted: a
                        // join that stored a certificate the Control Plane then
                        // refuses again must keep backing off.
                        rejoin_attempts = 0;
                        static_identity_reported = false;
                        heartbeat_disconnect_state.record_success()
                    }
                    Err(error) => {
                        let portal_account = portal.map(hex::encode);
                        error!(%error, ?portal_account, "background heartbeat failed");
                        // ADR-028 §1: "failed" covers any error from the
                        // heartbeat call above -- a network error, an
                        // unreachable Control Plane, an expired mTLS
                        // certificate, or a non-2xx gRPC status all surface as
                        // an Err here already, so this one call site captures
                        // every case the ADR describes.
                        if heartbeat_disconnect_state.record_failure() {
                            warn!(
                                "3 consecutive heartbeat failures: declaring this Agent \
                                 disconnected from the Control Plane; refusing new Deploy \
                                 commands until reconnected"
                            );
                        }
                        // The Control Plane refused this Agent's certificate, or the
                        // certificate has run out on this Agent's clock, not
                        // this Agent's own fault. The Agent joins again by itself, on a
                        // growing jittered wait, and stores the new leaf in the state it
                        // holds open. Containers that run are not touched by a join.
                        match rejoin_action(static_identity, &error) {
                            RejoinAction::RefuseStaticIdentity => {
                                if !std::mem::replace(&mut static_identity_reported, true) {
                                    error!("{}", static_identity_advice(&heartbeat_state, portal));
                                }
                            }
                            RejoinAction::JoinAgain => {
                                let delay = rejoin_delay(rejoin_attempts, jitter_fraction());
                                rejoin_attempts = rejoin_attempts.saturating_add(1);
                                warn!(
                                wait_secs = delay.as_secs(),
                                "this Agent's certificate was refused or has expired: joining again"
                            );
                                tokio::time::sleep(delay).await;
                                match join_with_state(
                                    dev,
                                    Some(heartbeat_state.as_ref()),
                                    heartbeat_chain.clone(),
                                    portal,
                                )
                                .await
                                {
                                    Ok(()) if static_identity => {
                                        info!("joined again: no new certificate is stored while TLS_CERT_FILE is set");
                                    }
                                    Ok(()) => info!("joined again: the new certificate is stored"),
                                    Err(error) => {
                                        error!(%error, "joining again failed; the next heartbeat asks again");
                                    }
                                }
                            }
                            RejoinAction::None => {}
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        });
        // ADR-027 §3: renews the persisted mTLS leaf certificate once 50% of
        // its lifetime has elapsed, with bounded backoff on failure -- the
        // same long-running-process shape the heartbeat loop above already
        // uses. A no-op poll loop (not spawned conditionally) when this Agent
        // hasn't enrolled yet or the Control Plane isn't running in ADR-027
        // mTLS PKI mode: run_renewal_loop's first check is always "is there a
        // persisted leaf certificate at all."
        let renewal_state = Arc::clone(&local_state);
        let renewal_identity = Arc::clone(&identity_manager);
        tokio::spawn(async move {
            run_renewal_loop(renewal_config, dev, renewal_state, renewal_identity).await;
        });
    }
    // A pause record a crash left is recovered before any container starts. It runs
    // on a blocking thread, because the Docker runtime makes its own tokio runtime. A
    // failure is logged inside, and the Agent starts anyway.
    let pause_gate = agent_core::gate::Gate::new();
    {
        let state_path = config.executor.state_path.clone();
        let gate = pause_gate.clone();
        if let Err(error) = tokio::task::spawn_blocking(move || {
            agent_snapshot::docker::recover_pauses_at_start(&state_path, gate)
        })
        .await
        {
            tracing::error!(error = %error, "the snapshot pause recovery task failed; the Agent starts anyway");
        }
    }
    // A pause record a crash left is also recovered on a timer, so a container held
    // by a record cannot stay paused for long. Each run is a no-op with no record.
    {
        let state_path = config.executor.state_path.clone();
        let gate = pause_gate.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                let path = state_path.clone();
                let gate = gate.clone();
                if let Err(error) = tokio::task::spawn_blocking(move || {
                    agent_snapshot::docker::recover_pauses_at_start(&path, gate)
                })
                .await
                {
                    tracing::error!(error = %error, "the snapshot pause recovery timer task failed");
                }
            }
        });
    }
    let mut executor_settings = config.executor.clone();
    if executor_settings.allow_unenforced_disk_quota_dev {
        if disk_waiver::is_local_deployment(&config.control_plane.endpoint_list()).await {
            warn!(
                "executor.allow_unenforced_disk_quota_dev is SET: workloads run without a disk \
                 quota on a host that cannot enforce one. Development only."
            );
        } else {
            warn!(
                "executor.allow_unenforced_disk_quota_dev is ignored: a Control Plane endpoint \
                 is not local, so the disk quota is required (ADR-079)"
            );
            executor_settings.allow_unenforced_disk_quota_dev = false;
        }
    }
    // ADR-039 Amendment 7: the executor marks what it stops at the end of a term only when
    // something below writes the signed entry.
    if provider_events_enabled()
        && config.agent.id.is_some()
        && config.chain.chain_mode != agent_core::ChainMode::Off
    {
        local_state.enable_term_end_marks();
    }
    let docker_executor = {
        let executor = DockerExecutor::connect_with_gate_and_mirror(
            Arc::clone(&local_state),
            executor_settings,
            pause_gate.clone(),
            image_layers
                .as_ref()
                .map(|(_, records)| records.mirror.clone()),
        )
        .await?
        .with_gpu_devices(enumerated_gpu_refs(
            &config.executor,
            &agent_inventory::NvidiaSmiProbe,
        ))
        // Unreadable at start, no room is offered: no new volume until a restart.
        .with_offered_disk(match storage::host_inventory(&inventory_manager, &config) {
            Ok(inventory) => inventory.total_storage_gb.saturating_mul(1 << 30),
            Err(error) => {
                warn!(%error, "the offered disk is not known: no new volume is made");
                0
            }
        });
        // ADR-053 OW1b: with the switch on, the executor tells the log observer about each container.
        let executor = if log_switch {
            executor
                .with_observer(Arc::clone(&log_late) as Arc<dyn agent_executor::WorkloadObserver>)
        } else {
            executor
        };
        // the sweep reads the finalized chain's clock; with no chain there is none, so it deletes nothing.
        let executor = match chain_verifier.as_ref() {
            Some(verifier) => executor
                .with_chain_clock(Arc::new(chain_clock::ChainTimeClock(Arc::clone(verifier))))
                // ADR-034 Amendment 1: and the finalized leases, for the unused volumes.
                .with_finalized_leases(Arc::new(chain_clock::ChainTimeClock(Arc::clone(verifier)))),
            None => executor,
        };
        // A database whose end had no tenant keeps its volume with no entry: each start names it.
        executor.warn_unowned_database_volumes();
        // Test-only build: the database volumes are kept for 60 seconds, not 7 days. This build is for the
        // host test suite; say so at every start.
        if agent_core::local_state::SHORT_RETENTION_BUILD {
            warn!("TEST BUILD: database volume and unused volume retention is 60 seconds (test-short-retention); do not run this build with real tenant data");
        }
        // ADR-077: with the mirror on, lease end removes its references, and start-up
        // removes the stale ones (J5). A failure here is logged, not a start-up refusal.
        let executor = match image_layers.as_ref() {
            Some((_, records)) => executor.with_image_layers(records.clone()),
            None => executor,
        };
        // IL42: with the layers on, Docker's data root must be readable: otherwise the room of the
        // layers would be checked on the wrong disk. Refuse to start, and say what to mount.
        let layers_explicit = env::var_os("OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR").is_some();
        if image_layers.is_some()
            && !executor.publish_docker_root().await
            && refuse_start_for_layers(layers_explicit)
        {
            anyhow::bail!(
                "image layers are on, but this Agent cannot read Docker's data root or its free space: mount Docker's data root folder (usually /var/lib/docker) into this Agent read-only, or turn the layers off"
            );
        }
        if let Err(error) = executor.reconcile_image_layers().await {
            warn!(%error, "image layers: start-up cleanup failed");
        }
        // ADR-077 switch off: the layers this Agent kept while the switch was on are freed. IL65:
        // only an explicit off does it. With the setting empty a second Agent on this machine may
        // use the same images, so nothing is removed.
        let setting = parse_env::<bool>("OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR")
            .ok()
            .flatten();
        if frees_kept_layers_at_start(image_layers.is_some(), setting) {
            let freed = executor
                .free_layers_left_by_switch_off(&image_layers_folder)
                .await;
            if freed > 0 {
                info!(
                    freed,
                    "image layers are off: freed the layers kept while they were on"
                );
            }
        }
        // IL40 fallback: a Docker disk below floor + four ordinary pulls + one image is a warning, not a refusal.
        if let Some(needed) = executor
            .docker_room_shortfall_at_start(image_layers_unpacked_bytes())
            .await
        {
            warn!(
                needed,
                "image layers are on, but Docker's disk is smaller than the room four ordinary pulls at once and one image need: layer pulls wait until ordinary pulls end. Free disk needed: the floor, plus 4 x OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES, plus one image at twice OPENINFRA_AGENT_IMAGE_UNPACKED_BYTES (10 GiB by default: its unpacked layers and their compressed copy). Images already stored are not counted. See the provider guide"
            );
        }
        Arc::new(executor)
    };
    // IL63: with the layers on and Docker's root not read at start (Docker not ready yet), the root
    // is read again every 10 seconds until it answers. Until then every layer deploy is refused.
    if image_layers.is_some() && !docker_executor.publish_docker_root().await {
        warn!("image layers: Docker's root is not read yet; layer deploys are refused until it is, and it is read again every 10 seconds");
        let retry = Arc::clone(&docker_executor);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                if retry.publish_docker_root().await {
                    info!("image layers: Docker's root is read; layer deploys are admitted again");
                    break;
                }
            }
        });
    }
    let watched_executor = Arc::clone(&docker_executor);
    tokio::spawn(async move { watched_executor.watch_containers().await });
    let read_executor = Arc::clone(&docker_executor);
    tokio::spawn(async move { read_executor.read_usage().await });

    // Managed databases share the executor's operation lock with the gate.
    let managed_operations = docker_executor.operation_lock();
    // The managed databases' start step runs on the Docker executor (ADR-058, ADR-035 §3).
    let managed_executor = Arc::clone(&docker_executor);
    // ADR-028 §3: reuses the same 15s cadence as the heartbeat loop above
    // (no new timer). Runs unconditionally, connected or not -- see
    // DockerExecutor::enforce_lease_expiry's own doc comment for why this
    // is deliberately not gated on disconnect_state.
    // the database volume sweep has its own task, so a long wipe never holds up the lease pass.
    let sweep_executor = Arc::clone(&docker_executor);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            if let Err(error) = sweep_executor.sweep_expired_database_volumes().await {
                tracing::warn!(%error, "the database volume sweep failed; will retry");
            }
            if let Err(error) = sweep_executor.sweep_unused_volumes().await {
                tracing::warn!(%error, "the sweep of unused volumes failed; will retry");
            }
        }
    });
    let lease_expiry_executor = Arc::clone(&docker_executor);
    // FN3: the function sweep releases an ended function's layers through the executor.
    let function_release_executor = Arc::clone(&docker_executor);
    tokio::spawn(async move {
        loop {
            match lease_expiry_executor
                .enforce_lease_expiry(std::time::SystemTime::now())
                .await
            {
                Ok(stopped) if !stopped.is_empty() => {
                    info!(?stopped, "stopped workloads past their lease_end");
                }
                Ok(_) => {}
                Err(error) => {
                    error!(%error, "lease-expiry enforcement pass failed");
                }
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
    // ADR-033 §7 / issue #168 point 4: VmExecutor is only ever constructed
    // when the operator has explicitly opted in (vm_enabled) -- a
    // KVM-capable host with vm_enabled=false must still never be offered
    // a VM deploy locally, which RoutingExecutor enforces by simply never
    // holding a VmExecutor to route to (see ExecutorError::VmDisabled).
    // a VM the Agent cannot manage never takes the containers down with it. With the option
    // on, the VM executor starts; with it off but VMs left, a stop-only executor takes their lease
    // ends and refuses new VMs. If it cannot start, the containers go on, and each pass logs the
    // VMs that may still run.
    // the VMs left are listed whatever the option says, so a failed start names them too.
    let holding =
        agent_executor::vm::vms_holding_capacity(&local_state, &config.executor.vm_sockets_dir)?;
    // the VM executor is bound when it comes up. Until then, a VM request is refused with its
    // final reason, and the start is retried at each pass: an isolation table or a firmware that
    // appears after the Agent started is enough to bring the VMs under control.
    // VMs are off and none has a record: this host's VM tables go, unless a VMM still runs.
    if !config.executor.vm_enabled && holding.is_empty() {
        match network_policy::remove_vm_tables_if_none_runs() {
            Ok(0) => {}
            Ok(removed) => info!(removed, "the VM tables of a host with VMs off were removed"),
            Err(error) => warn!(%error, "the VM tables of a host with VMs off are kept"),
        }
    }
    let late_vm = agent_executor::LateVmExecutor::default();
    if config.executor.vm_enabled || !holding.is_empty() {
        let vm_settings = config.executor.clone();
        // The chain reader for the ordered storage of each VM's lease (ADR-078 Amendment 3).
        let ordered_chain = chain_verifier.clone();
        let vm_sockets_dir = config.executor.vm_sockets_dir.clone();
        let vm_state = Arc::clone(&local_state);
        let late = late_vm.clone();
        let vm_option_on = config.executor.vm_enabled;
        // the VM executor the lease pass follows. It is replaced in place when the full start
        // succeeds, so the lease pass runs once, whichever executor is bound.
        let current_vm: Arc<std::sync::Mutex<Option<Arc<agent_executor::vm::VmExecutor>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let lease_loop_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        tokio::spawn(async move {
            let mut first = true;
            let mut stop_only_bound = false;
            loop {
                if !first {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                }
                first = false;
                // a state that cannot be read is a failed pass, not "no VM left".
                let holding =
                    match agent_executor::vm::vms_holding_capacity(&vm_state, &vm_sockets_dir) {
                        Ok(holding) => holding,
                        Err(error) => {
                            warn!(%error, "cannot read the VM records; this pass is retried");
                            continue;
                        }
                    };
                if !vm_option_on && holding.is_empty() {
                    // The option is off and no VM is left: nothing to start or to retry.
                    return;
                }
                let start = if vm_option_on {
                    agent_executor::vm::VmExecutor::connect(
                        Arc::clone(&vm_state),
                        vm_settings.clone(),
                        ordered_chain.clone(),
                    )
                    .await
                } else {
                    agent_executor::vm::VmExecutor::connect_stop_only(
                        Arc::clone(&vm_state),
                        vm_settings.clone(),
                    )
                    .await
                };
                let bind = |vm: Arc<agent_executor::vm::VmExecutor>| {
                    late.set(Arc::clone(&vm) as Arc<dyn agent_api::Executor>);
                    *current_vm.lock().expect("current VM lock") = Some(vm);
                    if !lease_loop_started.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        let current = Arc::clone(&current_vm);
                        tokio::spawn(async move {
                            loop {
                                let vm = current.lock().expect("current VM lock").clone();
                                if let Some(vm) = vm {
                                    if let Err(error) = vm.watch_isolation().await {
                                        error!(%error, "could not look again at the isolation table");
                                    }
                                    if let Err(error) = vm.recheck_lost().await {
                                        error!(%error, "could not look again at the lost VMs");
                                    }
                                    match vm
                                        .enforce_lease_expiry(std::time::SystemTime::now())
                                        .await
                                    {
                                        Ok(stopped) if !stopped.is_empty() => {
                                            info!(
                                                ?stopped,
                                                "stopped VM workloads past their lease_end"
                                            );
                                        }
                                        Ok(_) => {}
                                        Err(error) => {
                                            error!(%error, "VM lease-expiry enforcement pass failed");
                                        }
                                    }
                                }
                                tokio::time::sleep(Duration::from_secs(15)).await;
                            }
                        });
                    }
                };
                match start {
                    Ok(vm) => {
                        let vm = Arc::new(vm);
                        let full = vm_option_on;
                        bind(vm);
                        // with the option off, the stop-only executor is bound once and the task ends;
                        // looping would bind a new one every pass beside the lease pass.
                        if full {
                            VM_BACKEND_UP.store(true, std::sync::atomic::Ordering::SeqCst);
                            info!("the VM backend is up");
                        }
                        return;
                    }
                    Err(error) => {
                        error!(
                            %error,
                            ?holding,
                            "the VM executor could not start; the containers go on and no VM is taken, and the start is retried"
                        );
                        // VMs left while the full start fails are still followed: a stop-only
                        // executor takes their lease ends, and the full start is retried.
                        if vm_option_on && !holding.is_empty() && !stop_only_bound {
                            match agent_executor::vm::VmExecutor::connect_stop_only(
                                Arc::clone(&vm_state),
                                vm_settings.clone(),
                            )
                            .await
                            {
                                Ok(vm) => {
                                    bind(Arc::new(vm));
                                    stop_only_bound = true;
                                    warn!(?holding, "the VM start failed: these VMs are followed by a stop-only executor until it succeeds");
                                }
                                Err(error) => {
                                    error!(%error, ?holding, "these VMs may still run, unmanaged by this Agent until the start succeeds");
                                }
                            }
                        }
                    }
                }
            }
        });
    }
    let vm_executor: Option<Arc<dyn agent_api::Executor>> =
        Some(Arc::new(late_vm.clone()) as Arc<dyn agent_api::Executor>);
    // ADR-061 Stage 1: one invocation service per process, empty unless functions are enabled.
    // FN7: delivered and restored functions wait here until their image is fetched and pulled.
    let pending_ties = Arc::new(agent_api::functionsweep::PendingTies::default());
    let function_service = Arc::new(agent_core::invocation_service::InvocationService::new(
        Vec::new(),
    ));
    let docker_for_resume = Arc::clone(&docker_executor);
    let executor: Arc<dyn Executor> = Arc::new(
        agent_executor::RoutingExecutor::new(
            docker_executor,
            vm_executor,
            Arc::clone(&local_state),
        )
        .with_vm_folder(config.executor.vm_sockets_dir.clone()),
    );
    // ADR-029 Amendment 1: the Agent collects its own held escrow charges once
    // their hold ends (release_payout), within the configured daily fee budget,
    // and closes the escrow of a finished workload that nobody else closed.
    if matches!(
        config.chain.chain_mode,
        agent_core::ChainMode::Verify | agent_core::ChainMode::Pull
    ) {
        if let (Some(verifier), Some(account)) = (chain_verifier.as_ref(), chain_account) {
            agent_chain::payout::spawn_payout_loop(
                Arc::clone(verifier),
                identity_manager.clone(),
                account,
                Arc::clone(&local_state),
                config.chain.payout_release_daily_limit,
                config.chain.close_escrow_wait_secs,
                Arc::new(RetireWithExecutor(Arc::clone(&executor))),
            );
        }
    }
    // ADR-029 Amendment 2: a partial statement of each running lease on a
    // period, so that usage already measured is paid even if this machine dies.
    if matches!(
        config.chain.chain_mode,
        agent_core::ChainMode::Verify | agent_core::ChainMode::Pull
    ) {
        if let (Some(verifier), Some(account)) = (chain_verifier.as_ref(), chain_account) {
            tokio::spawn(
                agent_chain::partial::PartialSettler::new(
                    Arc::clone(verifier),
                    identity_manager.clone(),
                    Arc::clone(&local_state),
                    Arc::new(SampleWithExecutor(Arc::clone(&executor))),
                    account,
                    agent_chain::partial::PartialPolicy {
                        period_secs: config.chain.partial_statement_secs,
                        min_charge: config.chain.partial_statement_min_charge,
                    },
                )
                .run(),
            );
        }
        if config.chain.payment.is_none() {
            warn!(
                "chain.payment is not set: leases are started without checking that they \
                 are paid for"
            );
        }
    }
    // Issue #228 Phase B + ADR-045 §4 (issue #229 slice 2): the pull mode's
    // autonomous machinery, wired now that the executor exists -- the
    // fail-closed abandon submitter, the spec-delivery component (mailbox
    // polling + HPKE open + v2 commitment verification; its deploy hook runs
    // the SAME executor and confirmation queue the push path uses), and the
    // watch loop that drives both. `off`/`verify` build none of it (verify
    // keeps the push path as the only deploy trigger; the encryption-key
    // publication above still runs in verify mode -- eligibility is the
    // chain's decision, not the mode's).
    // ADR-039 Amendment 2 (issue #213): the snapshot cadence, read before the
    // emitter exists so a bad interval stops the start rather than the emitter.
    let emitter_settings = snapshot_emission_settings(&config)?;
    // ADR-039 Amendment 1 (issue #339): attest deploy and stop outcomes on this
    // Agent's own chain, once it has joined. Before join there is no provider id
    // to sign for. Each attestation names a lease that is on chain, so without a
    // chain verifier there is nothing to anchor to and nothing is attested.
    // Off by default: the Agent sends nothing new until the flag is set.
    let silent_portals = event_emit::SilentPortals::default();
    let provider_events = match (
        provider_events_enabled(),
        config.agent.id.clone(),
        chain_verifier.clone(),
    ) {
        (true, Some(provider_id), Some(verifier)) => Some(Arc::new(
            agent_api::providerevents::ProviderEventEmitter::with_settings(
                identity_manager.clone(),
                provider_id,
                Arc::new(event_emit::ControlPlaneSubmitter {
                    config: config.clone(),
                    dev,
                    state: Arc::clone(&local_state),
                    silent: silent_portals.clone(),
                }),
                local_state.clone(),
                Arc::new(agent_api::providerevents::ChainLeaseAnchors::new(verifier)),
                Arc::new(event_emit::ControlPlaneHeadSource {
                    config: config.clone(),
                    dev,
                    state: Arc::clone(&local_state),
                    silent: silent_portals.clone(),
                }),
                emitter_settings,
            ),
        )),
        _ => None,
    };

    // ADR-028 Amendment 1: a lease's end is estimated again while its chain can be read.
    if let (Some(verifier), Some(account)) = (chain_verifier.as_ref(), chain_account) {
        tokio::spawn(
            agent_api::leaseclock::LeaseClock::new(
                Arc::clone(verifier),
                Arc::clone(&local_state),
                account,
            )
            .run(),
        );
    }

    // ADR-039 Amendment 7: the signed stop of a workload whose term ended.
    if let (Some(verifier), Some(account), Some(emitter)) = (
        chain_verifier.as_ref(),
        chain_account,
        provider_events.as_ref(),
    ) {
        tokio::spawn(
            agent_api::termend::TermEndWriter::new(
                Arc::clone(verifier),
                Arc::clone(&local_state),
                account,
                Arc::clone(emitter) as Arc<dyn agent_api::termend::TermEndSink>,
            )
            .run(),
        );
    }

    // ADR-029 Amendment 2 §3: warn, then stop, a workload whose escrow can pay
    // nothing more. The warning is also a signed NOTICE when attestation is on
    // (ADR-039 Amendment 5).
    if config.chain.exhausted_stop_secs > 0 {
        if let (Some(verifier), Some(account)) = (chain_verifier.as_ref(), chain_account) {
            let mut watch = agent_api::escrowwatch::EscrowWatch::new(
                Arc::clone(verifier),
                Arc::clone(&local_state),
                Arc::clone(&executor),
                account,
                Duration::from_secs(config.chain.exhausted_stop_secs),
            );
            if let Some(emitter) = provider_events.as_ref() {
                watch =
                    watch
                        .with_notices(
                            Arc::clone(emitter) as Arc<dyn agent_api::escrowwatch::NoticeSink>
                        )
                        .with_stops(
                            Arc::clone(emitter) as Arc<dyn agent_api::escrowwatch::StopSink>
                        );
            }
            tokio::spawn(watch.run());
        }
    }

    if config.chain.chain_mode == agent_core::ChainMode::Pull {
        if let (Some(verifier), Some(account)) = (chain_verifier.as_ref(), chain_account) {
            // ADR-039 Amendment 6: an abandonment is written to the signed log
            // when attestation is on.
            let abandon_submitter = Arc::new(
                agent_chain::abandon::AbandonSubmitter::with_timing_and_sink(
                    Arc::clone(verifier),
                    identity_manager.clone(),
                    account,
                    agent_chain::submit::SubmitTiming::default(),
                    provider_events.as_ref().map(|emitter| {
                        Arc::clone(emitter) as Arc<dyn agent_chain::abandon::AbandonedSink>
                    }),
                ),
            );
            // The delivery component: the Agent's X-Wing seed opens the
            // envelopes; the operator-configured mailboxes (config) are
            // polled IN ADDITION to each lease's on-chain delivery locators
            // (ADR-045 §4). A malformed mailbox config is a startup refusal
            // (SpecDelivery::new validates every entry), never a silently
            // skipped mailbox. Issue #300: on-chain locators are resolved
            // once, checked against the non-public address table, and
            // dialled at the checked IP; `allow_non_public_locators_dev`
            // (DEFAULT false) is the explicit dev/E2E opt-in that lifts
            // the refusal -- operator-configured mailboxes stay exempt.
            if config.chain.allow_non_public_locators_dev {
                warn!(
                    "chain.allow_non_public_locators_dev is SET: on-chain delivery locators \
                     may name non-public addresses (loopback, RFC 1918, link-local, ...). \
                     DEV/E2E opt-in only -- never set this in production"
                );
            }
            let sync_key = encryption_keypair
                .as_ref()
                .map(|(private, _)| private.clone());
            // The handler also restarts kept containers, behind the same
            // payment check as a first start.
            let mut restarts = None;
            let delivery = match encryption_keypair {
                Some((private, _public)) => {
                    // ADR-061 Stage 1 / ADR-045 Amendment 5: one invocation service for the whole
                    // process. A verified function spec registers into it; the tenant listener serves it.
                    let mut handler = agent_api::specdelivery::SpecDeliveryHandler::new(
                        Arc::clone(&executor),
                        confirmation_submitter.clone(),
                        Arc::clone(verifier),
                        Arc::clone(&local_state),
                    );
                    // Managed databases (ADR-058, ADR-075): off by default. With the switch on, new databases
                    // are admitted (behind the prerequisite gate). With it off, no new one is admitted, but a
                    // held database keeps its maintenance: the fence, the start loop and the erase run.
                    // DP126: the path is started by a retry every minute until it starts, so a chain or Docker
                    // that does not answer at start does not leave the held databases unfenced until a restart.
                    let switch = agent_pgdb::epoch_source::managed_databases_switch(
                        std::env::var(agent_pgdb::epoch_source::MANAGED_DATABASES_ENV)
                            .ok()
                            .as_deref(),
                    );
                    if agent_pgdb::epoch_source::database_maintenance_runs(
                        switch,
                        database_records_held(&local_state),
                    ) {
                        let deferred = Arc::new(agent_pgdb::epoch_source::DeferredAdmission::new());
                        {
                            let deferred = Arc::clone(&deferred);
                            let operations = Arc::clone(&managed_operations);
                            let executor = Arc::clone(&managed_executor);
                            let settings = config.executor.clone();
                            let verifier = Arc::clone(verifier);
                            let state = Arc::clone(&local_state);
                            let board = Arc::clone(&epoch_board);
                            let pause = pause_gate.clone();
                            let confirmations = confirmation_submitter.clone();
                            tokio::spawn(async move {
                                loop {
                                    match managed_database_admission(
                                        Arc::clone(&operations),
                                        Arc::clone(&executor),
                                        &settings,
                                        &verifier,
                                        &state,
                                        account,
                                        pause.clone(),
                                        Arc::clone(&board),
                                        confirmations.clone(),
                                    )
                                    .await
                                    {
                                        Ok(admission) => {
                                            deferred.set(admission);
                                            info!("the managed database path is running");
                                            break;
                                        }
                                        Err(error) => warn!(
                                            %error,
                                            "the managed database path has not started; no new database is admitted, and the held ones are not maintained, until it does: trying again in a minute"
                                        ),
                                    }
                                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                                }
                            });
                        }
                        if switch {
                            handler = handler.with_database_admission(deferred);
                            warn!(
                                "managed databases are ON and experimental: a database does not survive a \
                                 host reboot in this build, because its encrypted copy is not in it yet"
                            );
                        } else {
                            // ADR-058: off means no new one. The held ones are served from their records, so the
                            // admission stays attached for them; SwitchOffAdmission refuses every other lease.
                            let inner: Arc<dyn agent_api::specdelivery::DatabaseAdmission> =
                                deferred;
                            handler = handler.with_database_admission(Arc::new(
                                agent_pgdb::epoch_source::SwitchOffAdmission { inner },
                            ));
                            info!(
                                "managed databases are off: no new one is admitted; the held ones are served and kept"
                            );
                        }
                    }
                    // ADR-039 Amendment 1: RUNNING for each pull deploy, when the
                    // attestation switch is on (no emitter, no record).
                    if let Some(emitter) = provider_events.clone() {
                        handler = handler.with_attestor(emitter);
                    }
                    if config.functions.enabled {
                        let docker = agent_executor::function_target::connect().map_err(|e| {
                            anyhow::anyhow!("connect to Docker for the functions: {e}")
                        })?;
                        // FC1: the registry goes to the handler only with both caps; with
                        // either missing, no delivered function is registered.
                        if config.functions.max_delivered > 0
                            && config.functions.max_delivered_memory_mb > 0
                        {
                            handler = handler.with_pending_ties(Arc::clone(&pending_ties));
                            handler = handler.with_functions(Arc::new(
                                agent_executor::function_target::DockerFunctionRegistry::new(
                                    docker,
                                    Arc::clone(&function_service),
                                    tie_layers.clone(),
                                ),
                            ));
                            handler = handler.with_delivered_caps(
                                agent_api::specdelivery::DeliveredCaps {
                                    max_count: config.functions.max_delivered,
                                    max_memory_mb: config.functions.max_delivered_memory_mb,
                                },
                            );
                        }
                    }
                    if config.chain.exhausted_stop_secs > 0 {
                        handler = handler.with_exhaustion_check(account);
                    }
                    if let Some(settings) = config.chain.payment.clone() {
                        handler = handler.with_payment_terms(settings, account);
                    }
                    // ADR-077 field 17: only with the image layers source on.
                    if let Some((_, records)) = image_layers.as_ref() {
                        let docker = agent_executor::function_target::connect().map_err(|e| {
                            anyhow::anyhow!("connect to Docker for the image layers: {e}")
                        })?;
                        let limits = agent_core::layer_fetch::ImageLimits {
                            disk_bytes: records.disk_limit_bytes,
                            unpacked_bytes: image_layers_unpacked_bytes(),
                            disk_floor_bytes: image_layers_disk_floor(&records.blob_dir),
                            max_entries: image_layers_max_entries().unwrap_or(
                                agent_core::layer_fetch::ImageLimits::default().max_entries,
                            ),
                            ..Default::default()
                        };
                        let live: agent_core::layer_liveness::LeaseLiveness =
                            records.liveness.clone().unwrap_or_else(|| {
                                Arc::new(|_, _| agent_core::layer_fetch::LiveRead::Unknown)
                            });
                        let fetch = agent_core::function_wiring::function_fetch_with_factory(
                            Arc::new(image_layers_source::SlotFactory {
                                slot: Arc::clone(&layer_source_slot),
                            }),
                            records.blob_dir.clone(),
                            limits,
                            records.records.clone(),
                            live,
                        );
                        let pull = agent_executor::function_target::DockerFunctionPull::new(
                            docker,
                            records.records.clone(),
                            records.mirror.clone(),
                        );
                        image_layers_source::sweep_unused_at_start(
                            &records.blob_dir,
                            &local_state,
                            &records.mirror,
                        );
                        handler = handler.with_image_layers(Arc::new(
                            image_layers_source::OrdinaryImagePrepare::new(
                                Arc::new(fetch),
                                pull,
                                records.records.clone(),
                                records.mirror.clone(),
                                records.blob_dir.clone(),
                            ),
                        ));
                    }
                    let handler = Arc::new(handler);
                    restarts = Some(Arc::clone(&handler));
                    Some(Arc::new(
                        agent_chain::delivery::SpecDelivery::with_options(
                            Arc::clone(verifier),
                            private,
                            config.chain.mailboxes.clone(),
                            handler,
                            agent_chain::delivery::DeliveryOptions {
                                allow_non_public_locators_dev: config
                                    .chain
                                    .allow_non_public_locators_dev,
                                resolver: None,
                                operator_ca: config.chain.mailbox_ca_bundles()?,
                            },
                        )
                        .map_err(|error| anyhow::anyhow!("operator-configured mailboxes: {error}"))?
                        .with_previous_keys(previous_encryption_keys.clone())
                        .with_key_changes(
                            agent_chain::key_change_store::KeyChangeStore::new(
                                config
                                    .executor
                                    .state_path
                                    .parent()
                                    .unwrap_or_else(|| std::path::Path::new("."))
                                    .join("key-changes"),
                            ),
                        ),
                    ))
                }
                None => None,
            };
            // ADR-053 OW1b: with the switch on, the log sources read grants and the directory through the
            // spec's delivery, and the observer goes into the slot the executor was given.
            if let (true, Some(verifier), Some(account)) =
                (log_switch, chain_verifier.as_ref(), chain_account)
            {
                let Some(delivery) = delivery.clone() else {
                    anyhow::bail!(
                        "tenant logs: no delivery to read grants with (the start check should have refused this)"
                    );
                };
                let sources = Arc::new(log_sources::ChainLogSources::new(
                    Arc::clone(verifier),
                    delivery,
                    account,
                    tokio::runtime::Handle::current(),
                    config.chain.mailboxes.clone(),
                    agent_chain::delivery::DeliveryOptions {
                        allow_non_public_locators_dev: config.chain.allow_non_public_locators_dev,
                        resolver: None,
                        operator_ca: config.chain.mailbox_ca_bundles()?,
                    },
                    agent_chain::key_change_store::KeyChangeStore::new(
                        config
                            .executor
                            .state_path
                            .parent()
                            .unwrap_or_else(|| std::path::Path::new("."))
                            .join("key-changes"),
                    ),
                ));
                let observer = Arc::new(log_wiring::build_observer(log_wiring::ObserverInputs {
                    sources,
                    docker: agent_executor::connect_docker()?,
                    engine: Some(docker_for_resume.engine()),
                    signer: Arc::new(identity_manager.composite_identity()?),
                    ed25519_seed: identity_manager.ed25519_seed(),
                    agent: account,
                    base_dir: config.executor.state_path.with_file_name("tenant-logs"),
                    runtime: tokio::runtime::Handle::current(),
                    metrics: log_wiring::metrics_enabled_from_env(),
                }));
                // ADR-044 Amendment 10: a session whose key is replaced ends with that key's period, within a minute.
                crate::log_observer::spawn_replaced_check(
                    Arc::clone(&observer),
                    std::time::Duration::from_secs(60),
                );
                log_late.set(observer);
                // SG78: a container already running at this start is told again, and the observer
                // gets it now; a remembered call is not told twice (the executor's own record decides).
                docker_for_resume
                    .resume_observer()
                    .map_err(|error| anyhow::anyhow!("tenant logs: resume: {error:?}"))?;
            }
            layer_delivery = delivery.clone();
            if let Some(factory) = image_layer_factory(
                layer_delivery.clone(),
                layer_verifier.clone(),
                chain_account,
                layer_seed,
                allow_non_public_dev,
            ) {
                let _ = layer_source_slot.set(factory);
            }
            // ADR-051 §4: the secret-sync pass, off by default. It shares the
            // delivery component (on-chain locators) and the Agent's X-Wing key.
            if config.secret_sync.enabled {
                match (delivery.clone(), sync_key.clone()) {
                    (Some(sync_delivery), Some(key)) => {
                        spawn_secret_sync(
                            Arc::clone(verifier),
                            sync_delivery,
                            agent_chain::secret_opener::ProviderEnvelopeOpener::new(key)
                                .with_previous(previous_encryption_keys.clone()),
                            Arc::clone(&local_state),
                            &config,
                        )?;
                    }
                    _ => warn!(
                        "secret_sync.enabled is set, but this Agent has no encryption key or \
                         delivery component: the secret-sync pass is not running"
                    ),
                }
            } else {
                info!("secret-sync: off (secret_sync.enabled is not set): no pass runs");
            }
            // ADR-069 Amendment 5: the ingress pass, off unless OPENINFRA_AGENT_INGRESS_PORT_RANGE is set.
            let ingress_state = config
                .executor
                .state_path
                .parent()
                .map(std::path::Path::to_path_buf)
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            match ingress_glue::from_env(|k| env::var(k).ok(), &ingress_state) {
                Ok(None) => {}
                Ok(Some(cfg)) => match (delivery.clone(), sync_key.clone()) {
                    (Some(ingress_delivery), Some(key)) => {
                        // ADR-069 Amendment 6: the challenge answer needs the Agent's composite key.
                        // Its chain reads are retried in the background, so they never end the Agent.
                        ingress_glue::spawn(
                            cfg,
                            Arc::clone(verifier),
                            ingress_delivery,
                            Arc::clone(&local_state),
                            key,
                            previous_encryption_keys.clone(),
                            account,
                            ingress_glue::ChallengeSetup {
                                composite: identity_manager.composite_identity()?,
                                account,
                            },
                        )?
                    }
                    _ => warn!(
                        "ingress: the port range is set, but this Agent has no encryption key or \
                         delivery component: the ingress pass is not running"
                    ),
                },
                Err(e) => anyhow::bail!("ingress: {e}"),
            }
            // ADR-043 K5: the terminal-lease sweep stops containers through the
            // same executor the gRPC Stop uses.
            agent_chain::pull::PullWatcher::spawn_with_terminal_stop(
                Arc::clone(verifier),
                account,
                Arc::clone(&local_state),
                abandon_submitter,
                delivery,
                Some(Arc::new(ExecutorLeaseActions {
                    executor: Arc::clone(&executor),
                    restarts,
                    attestor: provider_events.clone(),
                })),
            );
            info!(
                mailboxes = config.chain.mailboxes.len(),
                allow_non_public_locators_dev = config.chain.allow_non_public_locators_dev,
                "chain_mode = pull: the finalized-chain watch loop, the spec-delivery path \
                 (ADR-045 §4; on-chain locators refuse non-public addresses and dial the \
                 resolved IP -- #300) and the fail-closed abandon path are running"
            );
        }
    }
    // ADR-053 OW1b: with the switch on, the observer must be installed on every start path (SG79).
    log_wiring::ensure_observer(log_switch, log_late.is_set())
        .map_err(|reason| anyhow::anyhow!(reason))?;
    let (event_bus, mut events) = tokio::sync::mpsc::channel(100);
    let event_executor = Arc::clone(&executor);

    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                AgentEvent::CmdDeploy { request, responder } => {
                    // The deployment's place is taken before the next event is handled, so a stop
                    // behind it finds the workload. Its pull and start run in their own task, so a
                    // slow pull does not hold up the events behind it (PQ1).
                    let finish = Arc::clone(&event_executor).begin_deploy(request).await;
                    tokio::spawn(async move {
                        let _ = responder.send(finish.await);
                    });
                }
                AgentEvent::CmdStop {
                    workload_id,
                    responder,
                } => {
                    let result = event_executor
                        .stop(&workload_id)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = responder.send(result);
                }
                _ => {}
            }
        }
    });

    // ADR-068: the storage node, on its own port with its own TLS policy,
    // in dev mode too. A node that cannot start stops the Agent's start.
    if !config.storage.enabled && config.storage.advertised_address.is_some() {
        warn!("storage.advertised_address is set but storage.enabled is not: nothing is published");
    }
    if config.storage.enabled {
        // Checked before the node serves: a published address is for good.
        if let Some(advertised) = config.storage.advertised_address.as_deref() {
            storage_address(advertised, config.storage.allow_private_address)?;
        }
        storage::start(&config, &identity_manager, chain_verifier.clone()).await?;
        publish_storage_address(
            &config,
            &identity_manager,
            chain_verifier.clone(),
            published_mailboxes.as_ref(),
        )
        .await?;
    }
    publish_signer_statement(
        &config,
        &identity_manager,
        chain_verifier.clone(),
        published_mailboxes.as_ref(),
    )
    .await?;

    let addr: SocketAddr = config.agent.listen_address.parse()?;
    let functions_settings = config.functions.clone();
    let tenant_listener_settings = config.tenant_listener.clone();
    let tenant_seed = identity_manager.ed25519_seed();
    // The function sweep reads finalized lease state through the same verifier.
    let function_sweep_chain = chain_verifier.clone();
    // The endpoint-record publisher's inputs, taken before the server state moves them.
    let publisher_chain = chain_verifier.clone();
    let lease_chain = chain_verifier.clone();
    let lease_records_on = config.agent.lease_records;
    let lease_endpoint = config.agent.advertised_endpoint.clone();
    let lease_key_path = config.security.key_path.clone();
    let lease_state_path = config.executor.state_path.clone();
    let publisher_endpoint = config.agent.advertised_endpoint.clone();
    let publisher_key_path = config.security.key_path.clone();
    let publisher_state_path = config.executor.state_path.clone();
    let server = AgentGrpcServer {
        config: config.clone(),
        event_bus,
        identity_manager,
        inventory_manager,
        executor,
        bandwidth_rate_limiter: agent_api::BandwidthRateLimiter::new(),
        disconnect_state,
        // Issue #228 Phase A slice 2 (design §3.1): the verifier and the
        // confirmation queue the deploy handler consults in `verify` mode;
        // both None in `off` mode (today's behaviour exactly).
        chain: chain_verifier,
        confirmations: confirmation_submitter.clone(),
        local_state: Arc::clone(&local_state),
        provider_events,
        // With several Portal keys pinned, a stop names its lease; with key
        // groups, a Portal acts on its account's leases only.
        pinned_portals: authz::keys_view(dev, &portals),
    };

    // tonic's default per-message limit (4 MiB, both directions) predates
    // MeasureBandwidth (ADR-015) and would reject its whole premise --
    // agent_api::MAX_BANDWIDTH_PROBE_BYTES (8 MiB) plus a fixed margin for
    // protobuf/gRPC framing overhead beyond the raw payload bytes.
    const BANDWIDTH_MESSAGE_SIZE_LIMIT: usize = agent_api::MAX_BANDWIDTH_PROBE_BYTES + 64 * 1024;
    let service = ProviderAgentServiceServer::new(server)
        .max_decoding_message_size(BANDWIDTH_MESSAGE_SIZE_LIMIT)
        .max_encoding_message_size(BANDWIDTH_MESSAGE_SIZE_LIMIT);
    if dev {
        if !addr.ip().is_loopback() {
            anyhow::bail!("plaintext development Agent requires a loopback listen address")
        }
        info!(%addr, "gRPC server listening in loopback plaintext development mode");
        // PB9: the endpoint publisher runs only with TLS, so a configured mailbox is
        // not used in dev mode. Say so, rather than ignoring it silently.
        match endpoint_publish::Settings::load(published_mailboxes.as_ref()) {
            Ok(Some(_)) => warn!(
                "endpoint mailboxes are configured, but this is the --dev plaintext listener: the endpoint publisher is off"
            ),
            Ok(None) => {}
            Err(error) => warn!(error = %format!("{error:#}"), "the endpoint mailboxes are malformed; the endpoint publisher is off in dev mode"),
        }
        if lease_records_flag || lease_records_on {
            warn!("lease records are NOT published on the --dev plaintext listener: they need TLS");
        }
        tonic::transport::Server::builder()
            .add_service(service)
            .serve(addr)
            .await?;
    } else {
        let certificate = fs::read(env::var("AGENT_TLS_CERT_FILE")?)?;
        let private_key = fs::read(env::var("AGENT_TLS_KEY_FILE")?)?;
        if env::var_os("AGENT_TLS_CLIENT_CA_FILE").is_some() {
            info!("AGENT_TLS_CLIENT_CA_FILE is no longer used: callers are identified by key");
        }
        // ADR-013 §3: tonic's ServerTlsConfig has no hook for a custom
        // rustls ClientCertVerifier, so this builds the rustls::ServerConfig
        // by hand (mtls::build_server_config) and drives the listener
        // through tonic's serve_with_incoming escape hatch instead of
        // Server::tls_config/serve. See mtls.rs's module doc for the full
        // reasoning.
        let incoming = mtls::serve_incoming(
            addr,
            &certificate,
            &private_key,
            portals.clone(),
            validator_allowlist.clone(),
        )
        .await?;
        // ADR-013 amendment §2: the endpoint-record publisher. It pins the
        // certificate this listener was started with (PB2) and runs with or without
        // a Control Plane (PB1); its genesis comes from the chain, retried until it
        // answers. Off unless mailboxes are configured.
        if let Some(settings) = endpoint_publish::Settings::load(published_mailboxes.as_ref())? {
            let pin = endpoint_publish::tls_key_pin(
                std::str::from_utf8(&certificate)
                    .map_err(|_| anyhow::anyhow!("the serving certificate is not PEM"))?,
            )?;
            match (publisher_chain, publisher_endpoint.is_empty()) {
                (Some(verifier), false) => {
                    // RR1: the record carries host:port. A configured https://host:port is
                    // converted; anything else is refused here, at start, not signed.
                    let record_endpoint = agent_core::endpoint_publisher::record_endpoint(&publisher_endpoint)
                        .map_err(|error| anyhow::anyhow!("endpoint publisher: {error}; the Agent does not start"))?;
                    // HT4: a published list turns this on without a setting.
                    info!(
                        endpoint = %record_endpoint,
                        "endpoint publisher: this address is public; anyone who knows this provider's key can read it from the mailboxes"
                    );
                    let seed = Ed25519IdentityManager::new(publisher_key_path)?.ed25519_seed();
                    let state_path = PathBuf::from(format!(
                        "{}-endpoint-signed-at",
                        publisher_state_path.display()
                    ));
                    endpoint_publish::spawn(
                        settings,
                        seed,
                        pin,
                        record_endpoint,
                        state_path,
                        move || {
                            let verifier = Arc::clone(&verifier);
                            async move {
                                verifier
                                    .signing_genesis_hash()
                                    .await
                                    .map_err(|error| anyhow::anyhow!("{error}"))
                            }
                        },
                    );
                }
                _ => tracing::error!(
                    "endpoint mailboxes are configured, but the endpoint publisher needs a chain (chain_mode) and an advertised_endpoint: it is NOT publishing"
                ),
            }
        }
        // ADR-069 Amendment 3: the signed lease endpoint records. Off unless the config key
        // and --lease-records are both set. They need a chain, and an advertised endpoint.
        match (lease_records_on, lease_records_flag) {
            (false, false) => {}
            (true, false) | (false, true) => error!(
                "lease records are NOT published: both agent.lease_records in config.yaml and --lease-records are needed"
            ),
            (true, true) => match (lease_chain, lease_records::Settings::load(published_mailboxes.as_ref())) {
                (Some(_), Ok(Some(_))) if chain_account.is_none() => error!("lease records are NOT published: the provider account is not known"),
                (_, Err(error)) => error!(error = %format!("{error:#}"), "lease records are NOT published: the mailbox list is malformed"),
                (_, Ok(None)) => error!("lease records are NOT published: the chain spec publishes no mailbox"),
                (None, Ok(Some(_))) => error!("lease records are NOT published: they need a chain (chain_mode)"),
                (Some(chain), Ok(Some(settings))) => {
                    match agent_core::endpoint_publisher::record_endpoint(&lease_endpoint) {
                        Err(error) => error!(%error, "lease records are NOT published: the advertised endpoint is refused"),
                        Ok(host_port) => {
                            let lease_identity = Ed25519IdentityManager::new(lease_key_path.clone())?;
                            let seed = lease_identity.ed25519_seed();
                            // CF17: the record names the Agent's composite key by its BLAKE2b-256 (ADR-050
                            // short id), the key that signs the statement the gateway pins. The TLS key pin
                            // above is the endpoint record's own key, not this one.
                            let fingerprint = lease_identity.composite_identity()?.short_id();
                            info!(fingerprint = %hex::encode(fingerprint), "lease record key fingerprint (BLAKE2b-256 of the composite public key)");
                            let store_path = PathBuf::from(format!(
                                "{}-lease-signed-at",
                                lease_state_path.display()
                            ));
                            let inputs = lease_records::Inputs {
                                account: chain_account.unwrap_or_default(),
                                seed,
                                key_fingerprint: fingerprint,
                                host_port,
                                store_path,
                            };
                            let local = Arc::clone(&local_state);
                            lease_records::spawn(
                                settings,
                                inputs,
                                chain,
                                Box::new(move || lease_records::local_lease_ids(&local)),
                            )?;
                        }
                    }
                }
            },
        }
        // A removed or added key applies without a restart.
        let running = config.clone();
        authz::spawn_reload(portals.clone(), move || {
            authz::reread_portal_keys(&running, &load_trusted_config()?)
        });
        info!(%addr, portal_keys = portals.len(), "gRPC server listening with mandatory mTLS (pinned Portal keys and active Network Validator keys)");
        // One gate around the whole router: every registered service sits behind
        // it, and a method reaches a handler only if a policy table lists it.
        // ADR-061 Stage 1: reserved-lease functions. Off by default. They are
        // served only here, behind the tenant gate, never on the plaintext listener.
        // ADR-061 Stage 1 and ADR-067 Amendment 2: reserved-lease functions are
        // served only on the tenant listener, which is off by default. The
        // Portal listener keeps its own surface and mounts no function RPC.
        let invocation_core = if functions_settings.enabled {
            agent_core::validate_functions(&functions_settings).map_err(anyhow::Error::msg)?;
            agent_core::validate_functions_on_listener(
                &functions_settings,
                tenant_listener_on,
                tie_layers.is_some(),
            )
            .map_err(anyhow::Error::msg)?;
            if tenant_gate.is_none() {
                anyhow::bail!(
                    "functions.enabled needs tenant_callers.enabled: invocations arrive through the tenant gate"
                );
            }
            let docker = agent_executor::function_target::connect()
                .map_err(|e| anyhow::anyhow!("connect to Docker for the functions: {e}"))?;
            let mut reserved = Vec::new();
            for f in &functions_settings.reserved {
                let target = agent_executor::function_target::DockerFunctionTarget::new(
                    docker.clone(),
                    f.image.clone(),
                    f.memory_mb,
                );
                reserved.push(
                    agent_core::invocation_service::ReservedFunction::new(
                        f.lease_id,
                        f.memory_mb,
                        Arc::new(target),
                    )
                    .map_err(anyhow::Error::msg)?,
                );
            }
            for function in reserved {
                function_service.register(function);
            }
            // ADR-045 Amendment 5 / ADR-061: a function is removed when its lease
            // ends. The cadence matches the lease-expiry sweep (15 s).
            // Restart recovery: re-register every stored function. A lease that ended
            // while the Agent was down is removed by the first expiry pass below. Each
            // restored function is refused until its tenant is read from the chain and its
            // image is fetched again (ADR-077 I2): the recovery pass below does that.
            {
                use agent_core::invocation_service::FunctionRegistry as _;
                let registry = agent_executor::function_target::DockerFunctionRegistry::new(
                    docker.clone(),
                    Arc::clone(&function_service),
                    tie_layers.clone(),
                );
                let stored_functions = Arc::clone(&local_state);
                let restored_ties = Arc::clone(&pending_ties);
                tokio::spawn(async move {
                    // Which leases are this chain's is known once the chain is.
                    while stored_functions.awaits_chain() {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    let functions = match stored_functions.functions() {
                        Ok(functions) => functions,
                        Err(error) => {
                            error!(%error, "the stored functions could not be read: none is restored");
                            return;
                        }
                    };
                    for stored in functions {
                        // No tenant after a restart: the grant lives in memory only (ADR-077), so
                        // these functions are refused until the tenant's image is fetched again.
                        let declaration = agent_core::invocation_service::FunctionDeclaration {
                            image_digest: stored.image_digest.clone(),
                            memory_mb: stored.memory_mb,
                            max_duration_ms: stored.max_duration_ms,
                            tenant: None,
                        };
                        if let Err(reason) =
                            registry.register(stored.lease_id, &declaration, stored.lease_end_unix)
                        {
                            error!(lease_id = stored.lease_id, %reason, "a stored function could not be restored");
                            continue;
                        }
                        restored_ties.enqueue(
                            stored.lease_id,
                            agent_api::functionsweep::PendingTie::new(
                                declaration,
                                stored.lease_end_unix,
                            ),
                        );
                    }
                });
            }
            let expiry = Arc::clone(&function_service);
            let expiry_state = Arc::clone(&local_state);
            let sweep_chain = function_sweep_chain.clone();
            let release_executor = Arc::clone(&function_release_executor);
            // ADR-077 I2 (FN4, FN7, FN10): delivered and restored functions wait in one queue for
            // their image. At most FUNCTION_PREPARE_AT_ONCE are prepared at once, one per tenant,
            // each on its own blocking task, so one slow image holds only its own slot. A
            // function is confirmed to the chain only once it is tied (FN9).
            if let Some(chain) = function_sweep_chain.clone() {
                let tie_fetch: Arc<dyn agent_core::function_tie::FunctionImageFetch> = image_layers
                    .as_ref()
                    .and_then(|(_, records)| {
                        image_layer_factory(
                            layer_delivery.clone(),
                            layer_verifier.clone(),
                            chain_account,
                            layer_seed,
                            allow_non_public_dev,
                        )
                        .and_then(|factory| function_image_fetch(records, factory))
                    })
                    .unwrap_or_else(|| Arc::new(agent_core::function_tie::NotWiredFetch));
                let tie_pull: Arc<dyn agent_api::functionsweep::FunctionImagePull> =
                    match image_layers.as_ref() {
                        Some((_, records)) => {
                            Arc::new(agent_executor::function_target::DockerFunctionPull::new(
                                docker.clone(),
                                records.records.clone(),
                                records.mirror.clone(),
                            ))
                        }
                        None => Arc::new(agent_api::functionsweep::NotWiredPull),
                    };
                let tie_queue = Arc::clone(&pending_ties);
                let tie_service = Arc::clone(&function_service);
                let tie_state = Arc::clone(&local_state);
                let tie_docker = docker.clone();
                let tie_layers_for_pass = tie_layers.clone();
                let tie_confirm = confirmation_submitter.clone();
                let tie_release = Arc::clone(&function_release_executor);
                tokio::spawn(async move {
                    type Waiting =
                        std::collections::BTreeMap<u64, agent_api::functionsweep::PendingTie>;
                    let waiting: Arc<std::sync::Mutex<Waiting>> =
                        Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
                    let busy: Arc<
                        std::sync::Mutex<std::collections::BTreeSet<agent_core::TenantAccount>>,
                    > = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
                    let slots = Arc::new(tokio::sync::Semaphore::new(
                        agent_api::functionsweep::FUNCTION_PREPARE_AT_ONCE,
                    ));
                    // FN9b: the declarations being prepared right now, so a repeated delivery is
                    // compared with them as well as with the waiting entries.
                    let preparing: Arc<
                        std::sync::Mutex<
                            std::collections::BTreeMap<
                                u64,
                                agent_core::invocation_service::FunctionDeclaration,
                            >,
                        >,
                    > = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
                    // FN20: the chain is read for housekeeping at most once per 15 s, bounded.
                    // IL13: the sweep's own waiting and preparing sets, seen by the function release.
                    {
                        let view_waiting = Arc::clone(&waiting);
                        let view_preparing = Arc::clone(&preparing);
                        // IL55: both sets are read under both locks, in the sweep's order (waiting, then
                        // preparing), so an entry moving between them is seen in one of the two.
                        tie_queue.set_sweep_view(Arc::new(move |lease| {
                            match (view_waiting.lock(), view_preparing.lock()) {
                                (Ok(queued), Ok(in_progress)) => {
                                    queued.contains_key(&lease) || in_progress.contains_key(&lease)
                                }
                                _ => true,
                            }
                        }));
                    }
                    let mut last_housekeeping: u64 = 0;
                    // FN21: where the next refused-lease window starts, so every refusal is reached.
                    let mut refused_offset: usize = 0;
                    loop {
                        // IL55: the waiting lock is taken before the queue is emptied, so a delivery
                        // is in the queue or in waiting at every moment a reader looks.
                        let mut preparing_now = Default::default();
                        if let Ok(mut queued) = waiting.lock() {
                            let incoming = tie_queue.take();
                            preparing_now = preparing.lock().map(|p| p.clone()).unwrap_or_default();
                            agent_api::functionsweep::merge_delivery(
                                &mut queued,
                                &preparing_now,
                                incoming,
                            );
                        }
                        let now_tick = agent_api::specdelivery::now_unix();
                        let housekeeping = now_tick >= last_housekeeping + 15;
                        if housekeeping {
                            last_housekeeping = now_tick;
                        }
                        // FN14: a restored function has no tenant yet. Its tenant is read from the
                        // finalized chain before it can take a place, and a lease that has ended is
                        // dropped here, with its layers released.
                        let unknown: Vec<u64> = match waiting.lock() {
                            Ok(queued) if housekeeping => queued
                                .iter()
                                .filter(|(_, entry)| entry.declaration.tenant.is_none())
                                .map(|(lease, _)| *lease)
                                .take(16)
                                .collect(),
                            _ => Vec::new(),
                        };
                        for lease in unknown {
                            match chain.read_lease(lease).await {
                                Ok(Some(found))
                                    if matches!(
                                        found.state,
                                        agent_chain::codec::LeaseState::Created
                                            | agent_chain::codec::LeaseState::Active
                                    ) =>
                                {
                                    if let Ok(mut queued) = waiting.lock() {
                                        if let Some(entry) = queued.get_mut(&lease) {
                                            entry.declaration.tenant = Some(
                                                agent_core::TenantAccount::from_committed_lease(
                                                    found.consumer,
                                                ),
                                            );
                                        }
                                    }
                                }
                                Ok(_) => {
                                    if let Ok(mut queued) = waiting.lock() {
                                        queued.remove(&lease);
                                    }
                                    tie_service.remove(lease);
                                    let _ = tie_state.remove_function(lease);
                                    let _ = tie_state.clear_function_refusal(lease);
                                    tie_release.release_lease_layers(lease).await;
                                }
                                Err(_) => {}
                            }
                        }
                        // FN15: a refusal is kept until its lease ends; then it is cleared and the
                        // layers released (a refused function must not hold the disk).
                        let refused_leases = if housekeeping {
                            let all = tie_state.refused_function_leases().unwrap_or_default();
                            let (window, next) =
                                agent_api::functionsweep::rotate_window(&all, refused_offset, 16);
                            refused_offset = next;
                            window
                        } else {
                            Vec::new()
                        };
                        for lease in refused_leases {
                            let ended = match chain.read_lease(lease).await {
                                Ok(Some(found)) => !matches!(
                                    found.state,
                                    agent_chain::codec::LeaseState::Created
                                        | agent_chain::codec::LeaseState::Active
                                ),
                                Ok(None) => true,
                                Err(_) => false,
                            };
                            if ended {
                                let _ = tie_state.clear_function_refusal(lease);
                                tie_release.release_lease_layers(lease).await;
                            }
                        }
                        // FN11b: a reference held for a lease that is neither registered, nor being prepared,
                        // nor waiting is no longer needed (its function ended normally).
                        if housekeeping {
                            for lease in tie_pull.held() {
                                let waiting_now = waiting
                                    .lock()
                                    .map(|queued| queued.contains_key(&lease))
                                    .unwrap_or(true);
                                if !tie_service.contains(lease)
                                    && !preparing_now.contains_key(&lease)
                                    && !waiting_now
                                {
                                    tie_pull.forget(lease).await;
                                }
                            }
                        }
                        loop {
                            // A slot first, so a lease is never taken without one to run it.
                            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                                break;
                            };
                            // The function due first whose tenant is not already being prepared. A
                            // function that is not due yet takes no place (FN14). It leaves waiting and
                            // enters preparing under the same locks (waiting, busy, preparing), so no
                            // held lease is in neither set while it is taken (IL13).
                            let next = {
                                let Ok(mut queued) = waiting.lock() else {
                                    break;
                                };
                                let Ok(in_flight) = busy.lock() else { break };
                                let Ok(mut in_progress) = preparing.lock() else {
                                    break;
                                };
                                let candidate = agent_api::functionsweep::next_due(
                                    &queued,
                                    &in_flight,
                                    agent_api::specdelivery::now_unix(),
                                );
                                candidate.and_then(|lease| {
                                    queued.remove(&lease).map(|entry| {
                                        in_progress.insert(lease, entry.declaration.clone());
                                        (lease, entry)
                                    })
                                })
                            };
                            let Some((lease, entry)) = next else { break };
                            let task_preparing = Arc::clone(&preparing);
                            let tenant = entry.declaration.tenant;
                            if let (Some(t), Ok(mut in_flight)) = (tenant, busy.lock()) {
                                in_flight.insert(t);
                            }
                            let task_waiting = Arc::clone(&waiting);
                            let task_busy = Arc::clone(&busy);
                            let chain = Arc::clone(&chain);
                            let service = Arc::clone(&tie_service);
                            let service_after = Arc::clone(&tie_service);
                            let state = Arc::clone(&tie_state);
                            let fetch = Arc::clone(&tie_fetch);
                            let pull = Arc::clone(&tie_pull);
                            let pull_after = Arc::clone(&tie_pull);
                            let confirm = tie_confirm.clone();
                            let release = Arc::clone(&tie_release);
                            let registry =
                                agent_executor::function_target::DockerFunctionRegistry::new(
                                    tie_docker.clone(),
                                    Arc::clone(&tie_service),
                                    tie_layers_for_pass.clone(),
                                );
                            tokio::spawn(async move {
                                let _permit = permit;
                                let now = agent_api::specdelivery::now_unix();
                                let handle = tokio::runtime::Handle::current();
                                let mut one: Waiting =
                                    std::collections::BTreeMap::from([(lease, entry)]);
                                let outcome = tokio::task::spawn_blocking(move || {
                                    let tied = |tied_lease: u64| {
                                        if let Some(submitter) = confirm.as_ref() {
                                            submitter.enqueue(tied_lease);
                                        }
                                    };
                                    let report =
                                        handle.block_on(agent_api::functionsweep::recover_ties(
                                            &mut one,
                                            &service,
                                            &state,
                                            chain.as_ref(),
                                            fetch.as_ref(),
                                            pull.as_ref(),
                                            &registry,
                                            &tied,
                                            now,
                                        ));
                                    (one, report)
                                })
                                .await;
                                if let (Some(t), Ok(mut in_flight)) = (tenant, task_busy.lock()) {
                                    in_flight.remove(&t);
                                }
                                match outcome {
                                    Ok((mut one, report)) => {
                                        // FN22: the entry goes back to waiting before it leaves preparing,
                                        // so a delivery landing between the two cannot reset its count.
                                        let kept = one.remove(&lease);
                                        if let (Ok(mut queued), Ok(mut in_progress)) =
                                            (task_waiting.lock(), task_preparing.lock())
                                        {
                                            agent_api::functionsweep::finish_preparation(
                                                &mut queued,
                                                &mut in_progress,
                                                lease,
                                                kept,
                                            );
                                        }
                                        if !report.tied.is_empty()
                                            || !report.refused.is_empty()
                                            || !report.ended.is_empty()
                                        {
                                            info!(?report, "function tie: a function was prepared");
                                        }
                                        for (refused_lease, reason) in &report.refused {
                                            error!(refused_lease, %reason, "a function is refused for good");
                                            // FN15: a refused function holds no layers.
                                            release.release_lease_layers(*refused_lease).await;
                                        }
                                        for ended in &report.ended {
                                            release.release_lease_layers(*ended).await;
                                        }
                                    }
                                    Err(error) => {
                                        // FN22: a failed preparation leaves the preparing map too.
                                        if let Ok(mut in_progress) = task_preparing.lock() {
                                            in_progress.remove(&lease);
                                        }
                                        error!(%error, lease, "preparing a function failed; it stays refused");
                                    }
                                }
                                // IL13 (the pull that ends after its release): the records are checked again
                                // now, and the pulled reference is forgotten unless the sweep still wants it.
                                let waiting_now = task_waiting
                                    .lock()
                                    .map(|queued| queued.contains_key(&lease))
                                    .unwrap_or(true);
                                if !agent_api::functionsweep::pull_still_wanted(
                                    waiting_now,
                                    service_after.contains(lease),
                                ) {
                                    pull_after.forget(lease).await;
                                }
                            });
                        }
                        tie_queue.wait(std::time::Duration::from_secs(15)).await;
                    }
                });
            }
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                    let now = agent_api::specdelivery::now_unix();
                    let mut ended: Vec<u64> = Vec::new();
                    // Finalized lease state first: a lease that ended for any reason is removed
                    // at once, and a live one marks its function live. Without a verifier (push
                    // mode) nothing marks a function live, so its calls are refused.
                    let swept = match sweep_chain.as_ref() {
                        Some(chain) => agent_api::functionsweep::sweep_once(
                            &expiry,
                            &expiry_state,
                            chain.as_ref(),
                            now,
                        )
                        .await
                        .map_err(anyhow::Error::msg),
                        None => Ok(Default::default()),
                    };
                    match swept {
                        Ok(report) if !report.removed.is_empty() => {
                            info!(?report.removed, "function leases ended on chain: functions removed");
                            ended.extend(report.removed.iter().copied());
                        }
                        Ok(_) => {}
                        Err(error) => error!(%error, "function lease sweep failed"),
                    }
                    // The lease end the spec carried is a backstop for a lease the chain can no
                    // longer be read for.
                    for lease_id in expiry.expire(now) {
                        if let Err(error) = expiry_state.remove_function(lease_id) {
                            error!(lease_id, %error, "removing an ended function from the store failed");
                        }
                        info!(lease_id, "function removed at its lease end");
                        ended.push(lease_id);
                    }
                    // FN3 (ADR-077): an ended function's layers are released through the executor, so
                    // its references are removed and its blobs deleted unless another lease needs them.
                    for lease in &ended {
                        release_executor.release_lease_layers(*lease).await;
                    }
                }
            });
            info!("reserved-lease functions are enabled (ADR-061 Stage 1)");
            Some(Arc::clone(&function_service))
        } else {
            None
        };
        let tenant_gate = tenant_gate.map(Arc::new);
        let mut layer = authz::GateLayer::new(portals, validator_allowlist);
        if let Some(gate) = &tenant_gate {
            layer = layer.with_shared_tenant_gate(gate.clone());
        }
        let router = tonic::transport::Server::builder()
            .http2_keepalive_interval(Some(mtls::HTTP2_KEEPALIVE_INTERVAL))
            .http2_keepalive_timeout(Some(mtls::HTTP2_KEEPALIVE_TIMEOUT))
            .layer(layer)
            .add_service(service);
        if tenant_listener_settings.enabled {
            agent_core::validate_tenant_listener(&tenant_listener_settings)
                .map_err(anyhow::Error::msg)?;
            let (Some(core), Some(gate)) = (invocation_core, tenant_gate) else {
                anyhow::bail!(
                    "tenant_listener.enabled needs functions.enabled and tenant_callers.enabled"
                );
            };
            let (certificate, key) = tenant_listener::tenant_certificate(
                &tenant_seed,
                std::time::SystemTime::now(),
                tenant_listener_settings.certificate_days,
            )?;
            // The tenant port has its own, empty Portal key set: a Portal key is never
            // accepted on it, and it is never the shared set the reload updates.
            let tenant_layer = authz::GateLayer::new(
                mtls::LivePortalKeys::default(),
                mtls::ValidatorAllowlist::default(),
            )
            .with_shared_tenant_gate(gate);
            let settings = tenant_listener_settings.clone();
            let functions = agent_api::functions::FunctionGrpc::new(core);
            info!(address = %settings.address, "tenant listener enabled (ADR-067 Amendment 2)");
            tokio::spawn(async move {
                if let Err(error) =
                    tenant_listener::serve(&settings, &certificate, &key, tenant_layer, functions)
                        .await
                {
                    tracing::error!(?error, "tenant listener stopped");
                }
            });
        }
        router.serve_with_incoming(incoming).await?;
    }
    Ok(())
}

async fn handle_join(dev: bool) -> Result<()> {
    let mut failed = None;
    // ADR-064 Amendment 2: each Portal is joined on its own and issues its own certificate.
    for portal in load_trusted_config()?.control_plane.contacted_portals() {
        if let Some(account) = portal {
            println!("Joining the Portal of account {}", hex::encode(account));
        }
        if let Err(error) = join_with_state(dev, None, None, portal).await {
            error!(%error, "join failed");
            failed = Some(error);
        }
    }
    failed.map_or(Ok(()), Err)
}

/// The join. A daemon that already holds the state open passes its handle in
///: a second open is refused while that lock is held, and the issued
/// leaf then goes into the daemon's own state, where the heartbeat reads it.
async fn join_with_state(
    dev: bool,
    open_state: Option<&LocalState>,
    daemon_chain: Option<Arc<dyn agent_chain::ChainVerifier>>,
    portal: Option<[u8; 32]>,
) -> Result<()> {
    let mut config = load_trusted_config()?;
    config.control_plane = config.control_plane.for_portal(portal);
    warn_if_unpaid(config.chain.chain_mode, "join");
    let identity = Ed25519IdentityManager::new(config.security.key_path.clone())?;
    // The bond step records the marker through one handle when it can get one
    // (issue #283 class: never two handles in one process). A running Agent
    // holding the directory does not stop the join from placing the bond.
    let bond_access = match open_state {
        Some(_) => BondStateAccess::HeldByAgent,
        None => open_bond_state_access(&config.executor.state_path),
    };
    // A join the daemon runs gets the certificate and nothing else. It never
    // registers, bonds or activates the provider, and it leaves the offer to the
    // daemon's own loop: those are the operator's steps.
    let certificate_only = open_state.is_some();
    let public_key = hex::decode(identity.get_public_key().await?)?;
    // ADR-050 stage 1: the composite Ed25519 + ML-DSA-65 identity built on
    // the same Ed25519 key (provider id unchanged). A Control Plane that
    // predates ADR-050 ignores the two extra fields (dual-accept).
    let composite_identity = identity.composite_identity()?;
    let inventory = storage::host_inventory(&InventoryManager::new(), &config)?;
    let retained_gb =
        retained_gb_at_join(open_state, &bond_access, config.executor.max_volume_disk_mb);

    // ADR-027 §2/§6 migration: TLS_CERT_FILE configured means this Agent
    // is deliberately still on the pre-ADR-027 static-cert deployment
    // shape (retired as the *default* by this change, but kept working
    // per the ADR §6 migration sequencing note, not removed) -- keep
    // using that identity for BeginJoin/CompleteJoin exactly as before
    // this PR, and never request mTLS enrollment.
    //
    // A fresh deployment that leaves TLS_CERT_FILE unset (the new
    // default: deployments/docker-compose.yml no longer sets it for
    // provider-agent) uses the real ADR-027 flow instead: a freshly
    // generated mTLS leaf keypair, distinct from the long-term identity
    // key above -- its self-signed certificate is the bootstrap identity
    // this connection presents (the Control Plane's dual-trust-basis
    // verifier accepts it for exactly BeginJoin/CompleteJoin, granting no
    // authorization by itself; challenge_signature below is what actually
    // authorizes anything). In --dev plaintext mode there is no TLS
    // handshake at all, so neither the keypair nor tls_public_key serve
    // any purpose; enrollment is skipped entirely rather than asking a
    // plaintext-only Control Plane for a certificate it has nowhere to
    // bind.
    let use_bootstrap_enrollment = !dev && env::var("TLS_CERT_FILE").is_err();
    let bootstrap = if use_bootstrap_enrollment {
        Some(pki::generate_leaf_keypair()?)
    } else {
        None
    };
    let bootstrap_certificate_pem = match &bootstrap {
        Some(keypair) => Some(pki::bootstrap_certificate_pem(keypair)?),
        None => None,
    };
    // ADR-064 §4: the join connects to one endpoint and keeps its channel
    // binding there; failover happens only between connection attempts.
    let join_identity = bootstrap
        .as_ref()
        .zip(bootstrap_certificate_pem.as_ref())
        .map(|(keypair, cert_pem)| (cert_pem.clone(), keypair.private_key_pem.clone()));
    let ((channel, join_binding), join_index) =
        connect_control_plane_with_failover(&config, |url| {
            let join_identity = join_identity.clone();
            let settings = &config.control_plane;
            async move { connect_control_plane_for_join(settings, &url, dev, join_identity).await }
        })
        .await?;
    record_endpoint_success(&config, join_index);
    let mut client =
        controlplanev1::control_plane_service_client::ControlPlaneServiceClient::new(channel);

    // ADR-044 Amendment 1 rule 4: the join flow with the bond. The Control
    // Plane registers and verifies (sudo, unchanged); the Agent bonds; the
    // Control Plane activates once it reads the finalized bond. On
    // FailedPrecondition with the bond reason (providerjoin's typed
    // ErrActivationBondRequired surfaced by PR #303), the Agent bonds (or
    // reports degraded -- never silent), then retries the join on a bounded
    // backoff; the Control Plane's Reconciler (PR #303) completes activation
    // without a new join -- the outbox row the first CompleteJoin committed
    // is what it drives. Nothing Control-Plane-side changes here.
    const JOIN_MAX_ATTEMPTS: usize = 5;
    const JOIN_RETRY_BASE_BACKOFF: Duration = Duration::from_secs(5);
    const JOIN_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(60);

    // The join's bond step is a one-shot operator-initiated action (the same
    // class as `agent-cli bond`), so it builds the chain source regardless
    // of chain_mode -- `off` included (rule 3's second entry point; the
    // daemon's own promise is untouched: `start` in `off` mode still builds
    // no chain connection). Built at most once per join run: a source that
    // cannot be constructed (unconfigured, remote, out-of-spec) is a
    // deterministic config error -- reported degraded ONCE, not rebuilt per
    // retry.
    let account = chain_account_from_identity(&identity).await?;
    let mut bond_verifier: Option<Arc<dyn agent_chain::ChainVerifier>> = None;
    let mut bond_verifier_unavailable = false;
    let join_bond_amount = match agent_chain::bond::resolve_bond_amount(config.chain.bond_amount) {
        Ok(amount) => amount,
        Err(error) => {
            // Invalid configured amount: bonding is impossible with this
            // config -- report degraded loudly, but still run the bounded
            // join retry (a transient Control Plane condition may clear on
            // its own, and the Reconciler completes activation once ANY
            // path lands the bond).
            warn!(%error, "chain.bond_amount is invalid; the join's bond step is DEGRADED");
            bond_verifier_unavailable = true;
            agent_chain::bond::MIN_PROVIDER_STAKE
        }
    };

    // The join reads its genesis, key in force and counter from this Agent's own chain in every chain mode; the
    // Control Plane's answer is never a source (formats §3). The verifier is built on first use inside the loop.
    // A join that runs inside the daemon reuses the daemon's light client: a second one walks from genesis
    // again, up to 600 s per try, while the heartbeat loop waits. A join with no daemon builds its own.
    let mut join_chain: Option<Arc<dyn agent_chain::ChainVerifier>> = daemon_chain;
    // The join always sends a TLS key (formats §3).
    let join_tls_key = join_tls_public_key(bootstrap.as_ref())?;
    let own_key: [u8; 32] = public_key
        .as_slice()
        .try_into()
        .context("this Agent's public key is not 32 bytes")?;

    // The whole join has one bound: every attempt's chain wait ends at this one deadline.
    let join_deadline = tokio::time::Instant::now() + JOIN_CHAIN_READY_BOUND;
    let mut joined_response = None;
    for attempt in 1..=JOIN_MAX_ATTEMPTS {
        // The genesis, key in force and counter come from this Agent's own chain, read for this attempt (formats §3). An
        // unreachable chain is said plainly and retried on the join's backoff; it does not end the join by itself.
        let (genesis, rotations) = match join_chain_inputs(
            &mut join_chain,
            &config,
            account,
            own_key,
            join_deadline,
        )
        .await
        {
            Ok(values) => {
                if bond_verifier.is_none() {
                    bond_verifier = join_chain.clone();
                }
                values
            }
            Err(error) => {
                if error.downcast_ref::<JoinRefusal>().is_some() {
                    return Err(error);
                }
                warn!(
                    attempt,
                    %error,
                    "the join cannot read this Agent's chain (genesis, key in force, counter): a join needs \
                     a chain source, also in chain mode off; retrying on a bounded backoff"
                );
                if attempt == JOIN_MAX_ATTEMPTS {
                    anyhow::bail!(
                            "join did not complete after {JOIN_MAX_ATTEMPTS} attempts: this Agent's \
                             chain could not be read ({error}); check that the chain node is reachable \
                             and that the chain settings in config.yaml are right"
                        );
                }
                let backoff = (JOIN_RETRY_BASE_BACKOFF * 2u32.saturating_pow(attempt as u32 - 1))
                    .min(JOIN_RETRY_MAX_BACKOFF);
                tokio::time::sleep(backoff).await;
                continue;
            }
        };
        let mut begin_request = tonic::Request::new(controlplanev1::BeginJoinRequest {
            request_id: Uuid::new_v4().to_string(),
            public_key: public_key.clone(),
            protocol_version: config.agent.protocol_version.clone(),
            agent_version: config.agent.agent_version.clone(),
            agent_endpoint: config.agent.advertised_endpoint.clone(),
            composite_public_key: composite_identity.public_key(),
            account: account.to_vec(),
            rotations,
            join_version: JOIN_VERSION,
        });
        begin_request.set_timeout(Duration::from_secs(10));
        let challenge = match client.begin_join(begin_request).await {
            Ok(response) => response.into_inner(),
            Err(status) if is_passing_join_fault(&status) => {
                warn!(attempt, %status, "join: the Control Plane asked for a retry; retrying on a bounded backoff");
                if attempt == JOIN_MAX_ATTEMPTS {
                    anyhow::bail!(
                        "join did not complete after {JOIN_MAX_ATTEMPTS} attempts: the Control Plane kept asking \
                         for a retry ({status})"
                    );
                }
                let backoff = (JOIN_RETRY_BASE_BACKOFF * 2u32.saturating_pow(attempt as u32 - 1))
                    .min(JOIN_RETRY_MAX_BACKOFF);
                tokio::time::sleep(backoff).await;
                continue;
            }
            Err(status) => return Err(status.into()),
        };
        // The genesis the Control Plane names must be this Agent's own chain's. An answer naming another chain is never used.
        if !challenge.chain_genesis.is_empty()
            && challenge.chain_genesis.as_slice() != genesis.as_slice()
        {
            return Err(JoinRefusal(format!(
                "this Control Plane follows another chain: its genesis {} is not this Agent's {}; the join is stopped",
                hex::encode(&challenge.chain_genesis),
                hex::encode(genesis)
            ))
            .into());
        }

        let tls_public_key = join_tls_key.to_vec();
        let composite_public_key = composite_identity.public_key();
        let signed = join_message_v2(JoinMessageFields {
            genesis: &genesis,
            nonce: &challenge.challenge_nonce,
            account: &account,
            public_key: &own_key,
            rotations,
            composite_public_key: &composite_public_key,
            tls_public_key: &tls_public_key,
            agent_endpoint: &config.agent.advertised_endpoint,
        })?;
        let signature = identity.sign(&signed).await?;
        // The exporter value is read after BeginJoin, so the connection it
        // belongs to is the one that carried BeginJoin and will carry CompleteJoin.
        let (composite_signature, tls_channel_binding) = composite_join_signature(
            &composite_identity,
            &signed,
            join_binding.as_ref().and_then(|cell| cell.get()),
            challenge.tls_channel_binding_supported,
            !config.control_plane.portals.is_empty(),
        )?;

        let mut complete_request = tonic::Request::new(controlplanev1::CompleteJoinRequest {
            request_id: Uuid::new_v4().to_string(),
            challenge_id: challenge.challenge_id,
            challenge_signature: signature,
            composite_signature,
            tls_channel_binding,
            capabilities: Some(resource_capability(&config, &inventory, retained_gb)),
            tls_public_key: join_tls_key.to_vec(),
        });
        // Registration may span multiple manually sealed blocks before finality.
        complete_request.set_timeout(Duration::from_secs(30));
        match client.complete_join(complete_request).await {
            Ok(response) => {
                joined_response = Some(response.into_inner());
                break;
            }
            Err(status) if is_registration_self_service_precondition(&status) => {
                stop_at_operator_step(certificate_only, "registration", &status)?;
                // ADR-049 stage D (issue #337): the Control Plane no longer
                // registers a provider on its behalf. Submit the Agent's own
                // register_provider, then retry the join (which then verifies,
                // asks for the bond, and so on).
                warn!(
                    attempt,
                    %status,
                    "join hit the self-registration precondition (ADR-049): submitting the \
                     Agent's own register_provider, then retrying join on a bounded backoff"
                );
                if !bond_verifier_unavailable {
                    ensure_join_verifier(
                        &config,
                        &mut bond_verifier,
                        &mut bond_verifier_unavailable,
                    )
                    .await;
                    if let Some(verifier) = bond_verifier.as_ref() {
                        match agent_chain::register::register_once(
                            &**verifier,
                            &identity,
                            &account,
                            &agent_chain::submit::SubmitTiming::default(),
                        )
                        .await
                        {
                            Ok(outcome) => {
                                info!(?outcome, "join registration step: provider is registered")
                            }
                            Err(error) => warn!(
                                %error,
                                "DEGRADED: the join's registration step did not register the \
                                 provider (the reason is named above; an unfunded account is the \
                                 usual cause -- dev: deployments/scripts/fund-dev-providers.sh); \
                                 retrying join"
                            ),
                        }
                    }
                }
                if attempt == JOIN_MAX_ATTEMPTS {
                    anyhow::bail!(
                        "join did not complete after {JOIN_MAX_ATTEMPTS} attempts on the \
                         self-registration precondition: the provider must call register_provider \
                         with its own key (`openinfra-agent register`, after funding the \
                         account) -- re-run `openinfra-agent join` afterwards"
                    );
                }
                let backoff = (JOIN_RETRY_BASE_BACKOFF * 2u32.saturating_pow(attempt as u32 - 1))
                    .min(JOIN_RETRY_MAX_BACKOFF);
                tokio::time::sleep(backoff).await;
            }
            Err(status) if is_verification_governed_precondition(&status) => {
                stop_at_operator_step(certificate_only, "verification", &status)?;
                // ADR-049 Amendment 3: the validators verify the provider
                // through a governance proposal; there is nothing for the
                // Agent to submit. Wait on a bounded backoff and retry.
                warn!(
                    attempt,
                    %status,
                    "join is waiting for the validators to verify this provider through a \
                     governance proposal (ADR-049 Amendment 3); retrying on a bounded backoff"
                );
                if attempt == JOIN_MAX_ATTEMPTS {
                    anyhow::bail!(
                        "join did not complete after {JOIN_MAX_ATTEMPTS} attempts: the \
                         validators have not verified this provider yet (a governance proposal \
                         needs two thirds of the active validators and the timelock) -- ask the \
                         validators to verify it, then re-run `openinfra-agent join`"
                    );
                }
                let backoff = (JOIN_RETRY_BASE_BACKOFF * 2u32.saturating_pow(attempt as u32 - 1))
                    .min(JOIN_RETRY_MAX_BACKOFF);
                tokio::time::sleep(backoff).await;
            }
            Err(status) if is_activation_bond_precondition(&status) => {
                stop_at_operator_step(certificate_only, "bond", &status)?;
                warn!(
                    attempt,
                    %status,
                    "join hit the activation bond precondition (ADR-036 §1): the \
                     Control Plane registered and verified this provider but cannot \
                     activate it unbonded -- bonding with the Agent's own key, then \
                     retrying join on a bounded backoff (ADR-044 Amendment 1 rule 4)"
                );
                // Bond -- or report degraded. Never silent (rule 2's
                // operational-float rule applied to the bond).
                if !bond_verifier_unavailable {
                    ensure_join_verifier(
                        &config,
                        &mut bond_verifier,
                        &mut bond_verifier_unavailable,
                    )
                    .await;
                    if let Some(verifier) = bond_verifier.as_ref() {
                        match agent_chain::bond::bond_once(
                            &**verifier,
                            &identity,
                            &account,
                            join_bond_amount,
                            config.chain.bond_fee_float,
                            &agent_chain::submit::SubmitTiming::default(),
                            // Owner directive 2026-12-09: the join flow's bond
                            // step is an operator-initiated EXPLICIT action
                            // (the operator ran `join`): it re-places a
                            // released bond (the sanctioned way back) and
                            // records the durable marker on success.
                            agent_chain::bond::ReleasePolicy::Explicit,
                        )
                        .await
                        {
                            Ok(outcome) => {
                                let stake = match &outcome {
                                    agent_chain::bond::BondOutcome::Bonded { stake, .. } => *stake,
                                    agent_chain::bond::BondOutcome::AlreadyBonded { stake } => {
                                        *stake
                                    }
                                };
                                record_bond_marker_or_say(
                                    &bond_access,
                                    config.chain.chain_mode,
                                    &**verifier,
                                    stake,
                                )
                                .await;
                                info!(
                                    ?outcome,
                                    "join bond step: the Agent placed its own bond (ADR-044 \
                                         Amendment 1 rule 1)"
                                );
                            }
                            Err(error) => warn!(
                                %error,
                                "DEGRADED: the join's bond step did not place a bond (the \
                                 reason is named above); retrying join -- the Control \
                                 Plane's Reconciler completes activation once the \
                                 finalized bond lands (ADR-044 Amendment 1 rule 4, PR #303)"
                            ),
                        }
                    }
                }
                if attempt == JOIN_MAX_ATTEMPTS {
                    anyhow::bail!(
                        "join did not complete after {JOIN_MAX_ATTEMPTS} attempts on the \
                             activation bond precondition: registration IS recorded \
                             Control-Plane-side and its Reconciler activates the provider once \
                             the finalized bond lands -- fund the account (dev: \
                             deployments/scripts/fund-dev-providers.sh), bond \
                             (`openinfra-agent bond`), then re-run `openinfra-agent join` to \
                             persist the provider id"
                    );
                }
                let backoff = (JOIN_RETRY_BASE_BACKOFF * 2u32.saturating_pow(attempt as u32 - 1))
                    .min(JOIN_RETRY_MAX_BACKOFF);
                warn!(
                    attempt,
                    backoff_secs = backoff.as_secs(),
                    "retrying join after backoff (the Reconciler may complete activation \
                         in the meantime -- no new join is required for that)"
                );
                tokio::time::sleep(backoff).await;
            }
            Err(status) if is_activation_self_service_precondition(&status) => {
                stop_at_operator_step(certificate_only, "activation", &status)?;
                // ADR-049 stage C (issue #401): the Control Plane registered,
                // verified and saw the bond, but only the provider's OWN
                // activate() can make it Active. Submit it with the Agent's
                // key, then retry the join (which then sees Active).
                warn!(
                    attempt,
                    %status,
                    "join hit the self-activation precondition (ADR-049): submitting the \
                     Agent's own activate, then retrying join on a bounded backoff"
                );
                if !bond_verifier_unavailable {
                    ensure_join_verifier(
                        &config,
                        &mut bond_verifier,
                        &mut bond_verifier_unavailable,
                    )
                    .await;
                    if let Some(verifier) = bond_verifier.as_ref() {
                        match agent_chain::activate::activate_once(
                            &**verifier,
                            &identity,
                            &account,
                            &agent_chain::submit::SubmitTiming::default(),
                        )
                        .await
                        {
                            Ok(outcome) => {
                                info!(?outcome, "join activation step: provider is Active")
                            }
                            Err(error) => warn!(
                                %error,
                                "DEGRADED: the join's activation step did not activate the \
                                 provider (the reason is named above); retrying join"
                            ),
                        }
                    }
                }
                if attempt == JOIN_MAX_ATTEMPTS {
                    anyhow::bail!(
                        "join did not complete after {JOIN_MAX_ATTEMPTS} attempts on the \
                         self-activation precondition: the provider must call activate with \
                         its own key (a verify/pull-mode daemon does it automatically) -- \
                         re-run `openinfra-agent join` afterwards to persist the provider id"
                    );
                }
                let backoff = (JOIN_RETRY_BASE_BACKOFF * 2u32.saturating_pow(attempt as u32 - 1))
                    .min(JOIN_RETRY_MAX_BACKOFF);
                tokio::time::sleep(backoff).await;
            }
            Err(status) if is_passing_join_fault(&status) => {
                warn!(attempt, %status, "join: the Control Plane asked for a retry; retrying on a bounded backoff");
                if attempt == JOIN_MAX_ATTEMPTS {
                    anyhow::bail!(
                        "join did not complete after {JOIN_MAX_ATTEMPTS} attempts: the Control Plane kept asking \
                         for a retry ({status})"
                    );
                }
                let backoff = (JOIN_RETRY_BASE_BACKOFF * 2u32.saturating_pow(attempt as u32 - 1))
                    .min(JOIN_RETRY_MAX_BACKOFF);
                tokio::time::sleep(backoff).await;
            }
            Err(status) => return Err(status.into()),
        }
    }
    // The loop either broke with the response or bailed/returned: the
    // final attempt's bond-precondition branch bails with the bounded-retry
    // guidance, so reaching here without a response is impossible.
    let joined =
        joined_response.expect("the join loop either breaks with a response or bails/returns");
    if joined.status != sharedv1::NodeStatus::Active as i32 {
        anyhow::bail!("Control Plane returned non-active provider status")
    }
    if bootstrap.is_some() && joined.certificate_pem.is_empty() {
        anyhow::bail!(
            "the Control Plane issued no certificate for this enrolling Agent: it has no certificate authority \
             (CA_KEY_FILE), so nothing was stored; ask the operator to configure the Control Plane's CA, then run join again"
        );
    }
    // The answer is checked before anything is written: the id, and a certificate this Agent would store.
    store_join_answer(
        std::path::Path::new("config.yaml"),
        &account,
        &join_tls_key,
        &joined.provider_id,
        &joined.certificate_pem,
        bootstrap.is_some(),
    )?;

    // ADR-027 §2/§5: persist the issued leaf identity so heartbeat/start
    // use it instead of any static TLS_CERT_FILE from here on, and so the
    // renewal loop (handle_start) knows there is something to renew. Only
    // happens when the Control Plane actually issued one (non-empty
    // certificate_pem) -- a Control Plane not running in ADR-027 mTLS PKI
    // mode (CA_KEY_FILE unset) leaves this empty, and the Agent keeps
    // using its static TLS_CERT_FILE identity exactly as before, per the
    // ADR §6 migration sequencing note.
    if let (Some(keypair), false) = (&bootstrap, joined.certificate_pem.is_empty()) {
        let expires_at_unix = joined
            .certificate_expires_at
            .as_ref()
            .map(|timestamp| timestamp.seconds)
            .ok_or_else(|| anyhow::anyhow!("Control Plane issued a certificate with no expiry"))?;
        let serial = pki::leaf_certificate_serial(&joined.certificate_pem)?;
        // The leaf certificate is the join's own write: it reuses the bond step's
        // handle when there is one, and otherwise opens the state as before.
        let owned_state;
        let state: &LocalState = match (open_state, bond_access) {
            (Some(state), _) => state,
            (None, BondStateAccess::Writer(state)) => {
                owned_state = *state;
                &owned_state
            }
            (None, _) => {
                owned_state = LocalState::open_bounded(&config.executor.state_path)?;
                &owned_state
            }
        };
        state.store_leaf_certificate_of(
            portal,
            &LeafCertificate {
                private_key_pem: keypair.private_key_pem.clone(),
                certificate_pem: joined.certificate_pem.clone(),
                serial,
                expires_at_unix,
            },
        )?;
        info!("mTLS leaf certificate issued and persisted (ADR-027 enrollment)");
    }

    // ADR-049 §2 (issue #337): the Control Plane no longer publishes offers, so
    // a provider that just became Active publishes its own right away -- the
    // join's one-shot, best effort (never fails the join). The daemon's loop in
    // verify/pull modes keeps the offer in sync afterwards.
    if config.chain.chain_mode == agent_core::ChainMode::Off {
        info!("chain_mode off: the join publishes no offer (ADR-044 Amendment 8)");
    } else if !agent_core::pause::takes_work(&config.executor.state_path) {
        info!("paused by the operator: the join publishes no offer");
    } else if certificate_only {
        info!("the automatic join leaves the offer to the daemon's own loop");
    } else if let Err(error) = probe_image::ensure(&config.executor.isolation_probe_image).await {
        warn!(
            %error,
            "the join publishes no offer: this host cannot start a workload yet; the verify/pull-mode \
             daemon publishes it once it can"
        );
    } else if !bond_verifier_unavailable {
        ensure_join_verifier(&config, &mut bond_verifier, &mut bond_verifier_unavailable).await;
        if let Some(verifier) = bond_verifier.as_ref() {
            let desired = inventory_offer(&config, &inventory, retained_gb);
            if let Err(error) = publish_offer(&**verifier, &identity, &account, &desired).await {
                warn!(
                    %error,
                    "DEGRADED: the join's offer step did not publish this \
                     provider's on-chain offer; a verify/pull-mode daemon \
                     publishes it, or re-run join"
                );
            }
        }
    }

    info!(provider_id = %joined.provider_id, "provider joined Control Plane");
    println!("Provider ACTIVE: {}", joined.provider_id);
    Ok(())
}

/// Whether a failed CompleteJoin is ADR-044 Amendment 1 rule 4's bond
/// precondition: `FailedPrecondition` whose message names the self-service
/// on-chain bond (providerjoin's CompleteJoin bond error, PR #303:
/// "provider activation requires a self-service on-chain bond (ADR-036);
/// registration is recorded, bond the provider then retry").
///
/// The wire carries no structured reason (CompleteJoin's error is a bare
/// gRPC status), so the message IS the signal. The coupling is deliberate
/// and one-directional: a reworded Control Plane message degrades this to
/// the pre-amendment behaviour (the join fails loudly, exactly as before
/// this amendment), never to a wrong bond -- the safe direction. The match
/// is case-insensitive on "bond" under `FailedPrecondition`, the one
/// CompleteJoin error class that carries it.
/// The Control Plane's "try again" answers. They are passing faults (a head older than a stored read, a concurrent
/// write, the registrar, places per address, a deadline), so the join retries them. Everything else stays final.
fn is_passing_join_fault(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unavailable
            | tonic::Code::ResourceExhausted
            | tonic::Code::DeadlineExceeded
            | tonic::Code::Aborted
            // tonic reports the Agent's own call timeout as Cancelled, and a
            // reply it cannot classify as Unknown; both are transport-side
            // faults, not the Control Plane's answer.
            | tonic::Code::Cancelled
            | tonic::Code::Unknown
    )
}

/// The trailer the Control Plane sends with a refusal the Agent acts on by itself
///: the certificate is not on record, or was issued before a key rotation.
const JOIN_AGAIN_TRAILER: &str = "openinfra-refusal";
const JOIN_AGAIN_VALUE: &str = "join-again";

/// This Agent's own leaf certificate has run out by its own clock. The TLS handshake then fails with no answer
/// from the Control Plane, so no trailer can come back: the Agent joins again by itself, on the same waits as a refusal.
#[derive(Debug)]
struct LeafExpired;

impl std::fmt::Display for LeafExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "this Agent's certificate has expired on its own clock")
    }
}

impl std::error::Error for LeafExpired {}

/// Whether the stored leaf has run out by this Agent's own clock. Nothing stored, or a leaf that cannot be read,
/// is left to the heartbeat, which reports it as it does now.
fn leaf_expired_on_this_clock(state: &LocalState, portal: Option<[u8; 32]>) -> bool {
    let Ok(Some(leaf)) = state.leaf_certificate_of(portal) else {
        return false;
    };
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    pki::leaf_expired(&leaf.certificate_pem, now.as_secs() as i64).unwrap_or(false)
}

/// Whether the stored leaf is used at all: not by a --dev Agent, and not by one that has TLS_CERT_FILE set.
fn stored_leaf_is_used(dev: bool, tls_cert_file_set: bool) -> bool {
    !dev && !tls_cert_file_set
}

/// The Control Plane's refusal text for a certificate issued before a key rotation (the Control Plane's pki registry).
const PRE_ROTATION_REFUSAL: &str = "issued before a key rotation";

/// What a failed heartbeat makes this Agent do about its certificate.
#[derive(Debug, PartialEq, Eq)]
enum RejoinAction {
    /// Join again by itself: the stored certificate is what the Control Plane refused, and the join stores a new one.
    JoinAgain,
    /// TLS_CERT_FILE is set, so a join stores no new certificate, and the next heartbeat presents the refused one again: joining
    /// again cannot cure a refusal for a certificate issued before a key rotation. The operator must change the setting.
    RefuseStaticIdentity,
    /// Nothing to do about the certificate (a transport fault, or a refusal this Agent does not act on by itself).
    None,
}

/// What the operator is told when a join cannot cure the refusal because TLS_CERT_FILE is set. A certificate that an earlier
/// join stored is presented before the one of TLS_CERT_FILE (`control_plane_client_identity`), so the text names the right one.
fn static_identity_advice(state: &LocalState, portal: Option<[u8; 32]>) -> String {
    let presented = match state.leaf_certificate_of(portal) {
        Ok(Some(_)) => "the certificate that an earlier join stored, not the one of TLS_CERT_FILE",
        _ => "the certificate of TLS_CERT_FILE",
    };
    format!(
        "the Control Plane refuses this Agent's certificate. This Agent presents {presented}, and a join stores no new \
         certificate while TLS_CERT_FILE is set, so the Agent cannot recover by itself. Unset TLS_CERT_FILE and TLS_KEY_FILE \
         in this Agent's environment and restart it: it then joins again and presents the certificate it stores. Its \
         containers keep running, and its heartbeats go on."
    )
}

/// Decides the rejoin for one failed heartbeat. The provider's configured identity is never replaced by another one.
fn rejoin_action(static_identity: bool, error: &anyhow::Error) -> RejoinAction {
    if static_identity && refused_before_rotation(error) {
        return RejoinAction::RefuseStaticIdentity;
    }
    if asks_to_join_again(error) {
        return RejoinAction::JoinAgain;
    }
    RejoinAction::None
}

/// Whether the Control Plane refused this Agent's certificate because it was issued before a key rotation.
fn refused_before_rotation(error: &anyhow::Error) -> bool {
    error.downcast_ref::<tonic::Status>().is_some_and(|status| {
        status
            .metadata()
            .get(JOIN_AGAIN_TRAILER)
            .and_then(|value| value.to_str().ok())
            == Some(JOIN_AGAIN_VALUE)
            && status.message().contains(PRE_ROTATION_REFUSAL)
    })
}

/// Whether a failed heartbeat asks this Agent to join again by itself: a refusal the Control Plane marked with its
/// trailer, or the Agent's own expired leaf.
fn asks_to_join_again(error: &anyhow::Error) -> bool {
    if error.downcast_ref::<LeafExpired>().is_some() {
        return true;
    }
    error.downcast_ref::<tonic::Status>().is_some_and(|status| {
        status
            .metadata()
            .get(JOIN_AGAIN_TRAILER)
            .and_then(|value| value.to_str().ok())
            == Some(JOIN_AGAIN_VALUE)
    })
}

/// Stops a join the daemon runs at an operator step: registration, bond,
/// verification or activation. Only the operator's own join may place those;
/// the automatic join reports the reason and submits nothing.
fn stop_at_operator_step(certificate_only: bool, step: &str, status: &tonic::Status) -> Result<()> {
    if certificate_only {
        anyhow::bail!(
            "the automatic join stops at the {step} step, which only the operator's join may run \
             (run `openinfra-agent join` by hand): {status}"
        );
    }
    Ok(())
}

const REJOIN_BASE_DELAY: Duration = Duration::from_secs(5);
const REJOIN_MAX_DELAY: Duration = Duration::from_secs(600);

/// The wait before the Agent's n-th join again (n counts from 0). It doubles
/// from 5 s up to 10 min; `jitter` in [0, 1] takes between half of that wait and
/// all of it, so Agents refused together do not all join at the same moment.
fn rejoin_delay(attempt: u32, jitter: f64) -> Duration {
    let ceiling = REJOIN_BASE_DELAY
        .saturating_mul(1u32 << attempt.min(16))
        .min(REJOIN_MAX_DELAY);
    ceiling.mul_f64(0.5 + 0.5 * jitter.clamp(0.0, 1.0))
}

/// A uniform value in [0, 1] from a fresh random UUID.
fn jitter_fraction() -> f64 {
    let bytes = *uuid::Uuid::new_v4().as_bytes();
    let mut head = [0u8; 8];
    head.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(head) as f64 / u64::MAX as f64
}

fn is_activation_bond_precondition(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::FailedPrecondition
        && status.message().to_ascii_lowercase().contains("bond")
}

/// What this Agent publishes as its on-chain offer, from its host inventory and
/// zone (ADR-049 §2): shared by the daemon's offer loop and the join's one-shot.
/// the offer is read at each pass, since the VM backend may start after the Agent did.
fn offer_reader(
    config: &AgentConfig,
    inventory: &agent_inventory::SystemResources,
    state: Arc<LocalState>,
) -> impl Fn() -> agent_chain::offer::DesiredOffer + Send + 'static {
    // Everything but the VM backend's state and the retained volumes is fixed for the Agent's life.
    let base = inventory_offer(config, inventory, 0);
    let vm_capable = inventory.virtualization_capable && config.executor.vm_enabled;
    let volume_limit_mb = config.executor.max_volume_disk_mb;
    move || {
        let mut offer = base.clone();
        offer.virtualization_capable =
            vm_capable && VM_BACKEND_UP.load(std::sync::atomic::Ordering::SeqCst);
        // ADR-075 Amendment 1: read at each pass, so a volume kept after its lease leaves the offer
        // and returns to it once it is wiped.
        let retained_gb = retained_storage_gb(&state, volume_limit_mb);
        offer.storage_gb = offer.storage_gb.saturating_sub(retained_gb as u64);
        offer
    }
}

/// What this Agent offers on chain for storage (ADR-049 §2). `retained_gb` is the disk the kept
/// database volumes hold (ADR-075 Amendment 1): it counts against the capacity, so it comes off the total.
fn inventory_offer(
    config: &AgentConfig,
    inventory: &agent_inventory::SystemResources,
    retained_gb: i64,
) -> agent_chain::offer::DesiredOffer {
    let offer = agent_chain::offer::DesiredOffer::from_inventory(
        inventory.cpu_cores,
        inventory.total_memory_mb,
        (inventory.total_storage_gb - retained_gb).max(0),
        &config.agent.zone,
        // a VM-capable offer needs the VM option too; the KVM probe alone is not that.
        inventory.virtualization_capable
            && config.executor.vm_enabled
            && VM_BACKEND_UP.load(std::sync::atomic::Ordering::SeqCst),
    );
    // Offer GPUs only if this Agent would actually pass them through.
    if !config.executor.gpu_passthrough {
        return offer;
    }
    if let Some(error) = &inventory.gpu.error {
        warn!(
            %error,
            "could not read this host's GPUs: the GPU part of the on-chain offer stays as it is"
        );
        return offer.with_unknown_gpus();
    }
    offer.with_gpus(agent_inventory::offered_gpus(&inventory.gpu.devices))
}

/// Whether a failed CompleteJoin is ADR-049 stage C's self-activation
/// precondition: `FailedPrecondition` whose message names the provider's own
/// `activate` (providerjoin's `ErrActivationSelfService` mapping). The message
/// is the signal, same deliberate coupling as the bond precondition; a reworded
/// Control Plane message degrades to a loud join failure, never a wrong call.
fn is_activation_self_service_precondition(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::FailedPrecondition
        && status
            .message()
            .to_ascii_lowercase()
            .contains("own activate")
}

/// Whether a failed CompleteJoin is ADR-049 stage D's self-registration
/// precondition: `FailedPrecondition` whose message names the provider's own
/// `register_provider` (providerjoin's `ErrRegistrationSelfService` mapping).
/// Same deliberate message coupling as the other two preconditions; the three
/// messages are mutually exclusive (asserted by a test).
fn is_registration_self_service_precondition(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::FailedPrecondition
        && status
            .message()
            .to_ascii_lowercase()
            .contains("own register_provider")
}

/// Whether a failed CompleteJoin is ADR-049 Amendment 3's governed-verification
/// wait: `FailedPrecondition` whose message says the validators must verify the
/// provider (providerjoin's `ErrVerificationGoverned` mapping,
/// `WaitingForValidatorVerificationMessage`). Nothing for the Agent to submit:
/// the validators' governance proposal does it. Same deliberate message
/// coupling as the other preconditions; the four messages are mutually
/// exclusive (asserted by a test).
fn is_verification_governed_precondition(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::FailedPrecondition
        && status
            .message()
            .to_ascii_lowercase()
            .contains("validators must verify")
}

/// Builds the join flow's chain source at most once per run (shared by the bond
/// and activation steps); a source that cannot be built is reported DEGRADED
/// once and never rebuilt per retry.
async fn ensure_join_verifier(
    config: &AgentConfig,
    verifier: &mut Option<Arc<dyn agent_chain::ChainVerifier>>,
    unavailable: &mut bool,
) {
    if verifier.is_some() {
        return;
    }
    match agent_chain::build_verifier_any_mode(&config.chain).await {
        Ok(built) => *verifier = Some(built),
        Err(error) => {
            *unavailable = true;
            warn!(
                %error,
                "DEGRADED: cannot build a chain source for the join's bond/activation \
                 steps; the provider stays Verified until the bond and activation land by \
                 any path -- fund the account (dev: deployments/scripts/fund-dev-providers.sh), \
                 then `openinfra-agent bond`, or run a verify/pull-mode daemon"
            );
        }
    }
}

/// The TLS public key the join sends (formats §3): an enrolling Agent's bootstrap key, the key of the static certificate
/// of a TLS_CERT_FILE Agent, or, in development, a key made at start that no connection uses.
fn join_tls_public_key(bootstrap: Option<&pki::FreshKeypair>) -> Result<[u8; 32]> {
    if let Some(keypair) = bootstrap {
        return Ok(keypair.public_key_raw);
    }
    match env::var("TLS_CERT_FILE") {
        Ok(path) => {
            let pem =
                fs::read(&path).with_context(|| format!("TLS_CERT_FILE {path} cannot be read"))?;
            let chain = mtls::load_cert_chain(&pem)?;
            let leaf = chain
                .first()
                .context("TLS_CERT_FILE holds no certificate")?;
            mtls::extract_ed25519_raw_public_key(leaf.as_ref()).context(
                "the static certificate's key is not Ed25519: the join needs its public key",
            )
        }
        Err(_) => Ok(pki::generate_leaf_keypair()?.public_key_raw),
    }
}

/// The genesis this join signs for, and the counter the chain shows for the account, from this Agent's own chain. The
/// verifier is built on first use, and dropped after any failure so the next attempt builds a fresh one.
async fn join_chain_inputs(
    slot: &mut Option<Arc<dyn agent_chain::ChainVerifier>>,
    config: &AgentConfig,
    account: [u8; 32],
    own_key: [u8; 32],
    join_deadline: tokio::time::Instant,
) -> Result<([u8; 32], u64)> {
    // One client serves the whole join and is kept over errors: a light client walks from genesis at each start, so a new
    // one would begin again at zero. Only a client that could not be built is built again.
    if slot.is_none() {
        let built = agent_chain::build_verifier_any_mode(&config.chain)
            .await
            .map_err(|error| match error {
                agent_chain::ChainError::ChainSpec(_) | agent_chain::ChainError::Source(_) => {
                    anyhow::Error::new(JoinRefusal(format!(
                        "this Agent's chain source cannot be built, and waiting cannot change that: {error}"
                    )))
                }
                other => anyhow::Error::from(other),
            })?;
        *slot = Some(built);
    }
    let verifier = slot
        .clone()
        .context("the join's chain verifier was not built")?;
    // A client that is still syncing is waited for, so a head that is still behind is never read as the present one.
    // readiness() alone does not prove that: a client at genesis can pass it, so the finalized head's own clock must be
    // close to this one as well. Only after the bound does the join refuse.
    let remaining = join_deadline.saturating_duration_since(tokio::time::Instant::now());
    wait_until_ready(
        || {
            join_probe(chain_caught_up(verifier.as_ref()), async {
                verifier.readiness().await.map_err(anyhow::Error::from)
            })
        },
        remaining,
        Duration::from_secs(5),
        chain_refusal,
    )
    .await?;
    let genesis = verifier.signing_genesis_hash().await?;
    let rotations = read_join_rotations(verifier.as_ref(), account, own_key).await?;
    Ok((genesis, rotations))
}

/// One readiness probe of the join, in the order the refusal rule needs: the finalized head's clock first, and the
/// readiness only after it. A version mismatch read from a head that is still behind is therefore waited for, and it is
/// final only on a probe whose clock check passed.
async fn join_probe<C, R>(clock: C, readiness: R) -> Result<()>
where
    C: std::future::Future<Output = Result<()>>,
    R: std::future::Future<Output = Result<()>>,
{
    clock.await?;
    readiness.await?;
    Ok(())
}

/// The finalized head's `Timestamp::Now` must be no more than `JOIN_MAX_CHAIN_LAG` behind this clock. A block time that far
/// behind means the client has not caught up, whatever its readiness says.
async fn chain_caught_up(verifier: &dyn agent_chain::ChainVerifier) -> Result<()> {
    let bytes = verifier
        .read_storage_finalized(&agent_chain::codec::timestamp_now_storage_key())
        .await?
        .context("Timestamp::Now has no value at the finalized head")?;
    let chain_ms = agent_chain::codec::decode_timestamp_now(&bytes)?;
    let local_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?;
    check_chain_clock(chain_ms, local_ms)
}

/// Pure form of the clock check in `chain_caught_up`: both times in milliseconds since the Unix epoch.
fn check_chain_clock(chain_ms: u64, local_ms: u64) -> Result<()> {
    let behind_ms = local_ms.saturating_sub(chain_ms);
    anyhow::ensure!(
        u128::from(behind_ms) <= JOIN_MAX_CHAIN_LAG.as_millis(),
        "the finalized head is {} s behind this clock: the chain is still catching up",
        behind_ms / 1000
    );
    Ok(())
}

/// How long one join waits for its chain to be ready (a light client's first sync takes minutes).
const JOIN_CHAIN_READY_BOUND: Duration = Duration::from_secs(600);

/// How far the finalized head's clock may trail this one before the join waits for the chain to catch up.
const JOIN_MAX_CHAIN_LAG: Duration = Duration::from_secs(300);

/// A refusal that ends the join at once, with its own words: a key the chain has replaced, or a Control Plane that follows
/// another chain. Retrying cannot change either.
#[derive(Debug)]
struct JoinRefusal(String);

impl std::fmt::Display for JoinRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for JoinRefusal {}

/// A readiness failure that waiting cannot change ends the join at once: a runtime version this Agent was not built
/// for, or an eclipse refusal. Other failures (no finalized head yet, a head that lags or stalls) are waited for.
fn chain_refusal(error: &anyhow::Error) -> Option<anyhow::Error> {
    let fatal = matches!(
        error.downcast_ref::<agent_chain::ChainError>(),
        Some(agent_chain::ChainError::Readiness(
            agent_chain::verifier::ReadinessRefusal::SpecVersionMismatch { .. }
                | agent_chain::verifier::ReadinessRefusal::TransactionVersionMismatch { .. }
                | agent_chain::verifier::ReadinessRefusal::EclipseRisk { .. },
        ))
    );
    fatal.then(|| {
        anyhow::Error::new(JoinRefusal(format!(
            "this Agent's chain cannot serve the join, and waiting cannot change that: {error}"
        )))
    })
}

/// Polls `probe` until it succeeds, every `interval`, for at most `bound`. Each failure is reported with its own words.
async fn wait_until_ready<F, Fut, E>(
    mut probe: F,
    bound: Duration,
    interval: Duration,
    refusal: impl Fn(&E) -> Option<anyhow::Error>,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<(), E>>,
    E: std::fmt::Display,
{
    let deadline = tokio::time::Instant::now() + bound;
    loop {
        match probe().await {
            Ok(()) => return Ok(()),
            Err(error) => {
                if let Some(refused) = refusal(&error) {
                    return Err(refused);
                }
                if tokio::time::Instant::now() >= deadline {
                    anyhow::bail!(
                        "this Agent's chain is not ready after {} s: {error}",
                        bound.as_secs()
                    );
                }
                info!(%error, "join: this Agent's chain is not ready yet; the join waits for it");
                tokio::time::sleep(interval).await;
            }
        }
    }
}

/// ADR-053 Amendment 4: signs the provider's key statement with the local
/// composite identity, bound to the given genesis.
fn parse_genesis(genesis_hex: &str) -> Result<[u8; 32]> {
    hex::decode(genesis_hex.trim_start_matches("0x"))
        .map_err(|error| anyhow::anyhow!("--genesis-hex is not hex: {error}"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("--genesis-hex must be 32 bytes"))
}

fn handle_confirm_chain(genesis_hex: &str) -> Result<()> {
    let genesis = parse_genesis(genesis_hex)?;
    let state_path = load_trusted_config()?.executor.state_path;
    let pending = agent_core::chain_change::confirm(&state_path, genesis)?;
    println!(
        "confirmed: the Agent will stop {} workload(s) of another chain and keep their data until \
         their lease's end, and at least 24 hours",
        pending.workloads.len()
    );
    for (workload_id, lease_id) in pending.workloads {
        println!("  workload {workload_id} (lease {lease_id} of the other chain)");
    }
    Ok(())
}

/// Only a volume that has no account takes one.
fn give_volume_account(
    state_path: &std::path::Path,
    volume_id: &str,
    account: [u8; 32],
) -> Result<()> {
    if volume_id.len() != 36 || uuid::Uuid::parse_str(volume_id).is_err() {
        anyhow::bail!("--volume-id must be a UUID");
    }
    let state = LocalState::open(state_path).map_err(|error| {
        anyhow::anyhow!("could not open the Agent's state (is the Agent stopped?): {error}")
    })?;
    let name = agent_core::local_state::docker_volume_name(volume_id);
    if !state.claim_volume(&name, account)? {
        anyhow::bail!("{name} already belongs to another account");
    }
    Ok(())
}

fn parse_hex32(flag: &str, value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value.trim_start_matches("0x"))
        .map_err(|error| anyhow::anyhow!("{flag} is not hex: {error}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{flag} must be 32 bytes"))
}

/// ADR-084 amendment 1: the replica certificate, written offline. The identity signs
/// it with its present key; the account is the one the certificate names.
/// QG45: a certificate names only this provider's own account, the one the identity
/// acts for. Another account would be a certificate the producer refuses.
fn ensure_certificate_account(own: [u8; 32], account: [u8; 32]) -> Result<()> {
    if own != account {
        anyhow::bail!("--account-hex is not this provider's account; a certificate names only its own account");
    }
    Ok(())
}

/// QG46: a certificate may not start more than five minutes ahead of now, so a stolen
/// set of files cannot hold a run of later weeks.
fn resolve_issued_at(requested: Option<u64>, now: u64) -> Result<u64> {
    let issued = requested.unwrap_or(now);
    if issued > now + 300 {
        anyhow::bail!("--issued-at is more than five minutes ahead of now");
    }
    Ok(issued)
}

async fn handle_replica_certificate(
    genesis_hex: &str,
    account_hex: &str,
    node_key_hex: &str,
    issued_at: Option<u64>,
    not_after: u64,
    out: &std::path::Path,
) -> Result<()> {
    let config = load_trusted_config()?;
    let genesis = parse_hex32("--genesis-hex", genesis_hex)?;
    let account = parse_hex32("--account-hex", account_hex)?;
    let node_key = parse_hex32("--node-key-hex", node_key_hex)?;
    let identity = Ed25519IdentityManager::new(config.security.key_path.clone())?;
    ensure_certificate_account(identity.account().await?, account)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let issued_at = resolve_issued_at(issued_at, now)?;
    let cert = agent_core::queue_replica_cert::issue(
        &identity, account, genesis, node_key, issued_at, not_after,
    )?;
    let file = agent_core::queue_replica_cert::CertificateFile::from(&cert);
    let mut body = serde_json::to_vec_pretty(&file)?;
    body.push(b'\n');
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut handle = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .map_err(|error| anyhow::anyhow!("write {}: {error}", out.display()))?;
    handle.write_all(&body)?;
    handle.sync_all()?;
    println!("wrote the replica certificate to {}", out.display());
    Ok(())
}

async fn handle_provider_key_statement(
    genesis_hex: &str,
    out: Option<&std::path::Path>,
) -> Result<()> {
    let config = load_trusted_config()?;
    let genesis = parse_genesis(genesis_hex)?;
    let identity = Ed25519IdentityManager::new(config.security.key_path.clone())?;
    let key = identity.composite_identity()?;
    // Version 2 binds the account and the counter, both read with the key in force at one finalized head.
    let chain = agent_chain::build_verifier_any_mode(&config.chain).await?;
    if chain.signing_genesis_hash().await? != genesis {
        anyhow::bail!("the genesis hash given is not this chain's genesis hash");
    }
    let account = chain_account_from_identity(&identity).await?;
    let own: [u8; 32] = key.public_key()[..32].try_into()?;
    let (present, rotations) = agent_chain::rotation::key_in_force(&*chain, &account).await?;
    if present != own {
        anyhow::bail!("this Agent's key is not the key in force for its account on this chain, so it cannot make a statement");
    }
    let statement =
        agent_core::provider_key_statement::sign_statement_v2(&key, &genesis, &account, rotations)?;
    match out {
        Some(path) => {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|error| anyhow::anyhow!("write {}: {error}", path.display()))?;
            file.write_all(&statement)?;
            file.sync_all()?;
            println!("wrote the key statement to {}", path.display());
        }
        None => println!("{}", hex::encode(statement)),
    }
    Ok(())
}

async fn handle_heartbeat(dev: bool) -> Result<()> {
    // It signs, so it reads config.yaml as `start` does.
    let config = if dev {
        load_config()?
    } else {
        load_trusted_config()?
    };
    let state = LocalState::open(&config.executor.state_path)?;
    // A one-shot `heartbeat` CLI invocation has no running mTLS server to
    // update, so this allowlist handle is discarded after the call; it
    // only matters to the long-running loop `handle_start` spawns.
    let mut failed = None;
    for portal in config.control_plane.contacted_portals() {
        let mut link = config.clone();
        link.control_plane = config.control_plane.for_portal(portal);
        if let Err(error) =
            report_heartbeat_with_state(&link, dev, &state, &ValidatorAllowlist::new()).await
        {
            error!(%error, "heartbeat failed");
            failed = Some(error);
        }
    }
    failed.map_or(Ok(()), Err)
}

async fn report_heartbeat_with_state(
    config: &AgentConfig,
    dev: bool,
    state: &LocalState,
    validator_allowlist: &ValidatorAllowlist,
) -> Result<()> {
    let provider_id = config
        .agent
        .id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("provider is not joined; run join first"))?;
    let identity = Ed25519IdentityManager::new(config.security.key_path.clone())?;
    let inventory = storage::host_inventory(&InventoryManager::new(), config)?;
    let sequence = state.next_heartbeat_sequence()?;
    // ADR-027 §3: present the persisted Control-Plane-issued leaf
    // certificate once enrolled, instead of the static TLS_CERT_FILE
    // identity every earlier Agent still falls back to.
    let identity_override =
        control_plane_client_identity(state, config.control_plane.sole_portal())?;
    if let (Some(account), None) = (config.control_plane.sole_portal(), &identity_override) {
        anyhow::ensure!(
            env::var("TLS_CERT_FILE").is_ok(),
            "no certificate for the Portal of account {}: stop the Agent and run `openinfra-agent join`",
            hex::encode(account)
        );
    }
    // Connected before the payload is built: what it lists depends on whose
    // address answers (ADR-064 Amendment 2).
    let (channel, index) =
        connect_control_plane_with_failover(config, |url| {
            let identity_override = identity_override.clone();
            let settings = &config.control_plane;
            async move {
                connect_control_plane_with_identity(settings, &url, dev, identity_override).await
            }
        })
        .await?;
    let url = with_pool(config, |pool| pool.url(index).map(str::to_owned)).unwrap_or_default();
    let shown = workloads_shown_to(config, &url, state);
    let is_shown = |id: &str| shown.as_ref().is_none_or(|ids| ids.contains(id));
    let mut workload_bandwidth = workload_bandwidth_usage(state).await;
    workload_bandwidth.retain(|usage| is_shown(&usage.workload_id));
    let mut workload_status = workload_status_summary(state);
    workload_status.retain(|summary| is_shown(&summary.workload_id));
    let observed_at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let payload = controlplanev1::HeartbeatSigningPayload {
        request_id: Uuid::new_v4().to_string(),
        provider_id: provider_id.clone(),
        sequence,
        observed_at: Some(prost_types::Timestamp {
            seconds: observed_at.as_secs().try_into()?,
            nanos: observed_at.subsec_nanos().try_into()?,
        }),
        capabilities: Some(resource_capability(
            config,
            &inventory,
            retained_storage_gb(state, config.executor.max_volume_disk_mb),
        )),
        workload_bandwidth,
        workload_status,
    };
    let mut signed = Vec::with_capacity(HEARTBEAT_DOMAIN.len() + payload.encoded_len());
    signed.extend_from_slice(HEARTBEAT_DOMAIN);
    payload.encode(&mut signed)?;
    let signature = identity.sign(&signed).await?;
    let mut client =
        controlplanev1::control_plane_service_client::ControlPlaneServiceClient::new(channel);
    let mut request = tonic::Request::new(controlplanev1::ReportHeartbeatRequest {
        payload: Some(payload),
        signature,
    });
    request.set_timeout(Duration::from_secs(10));
    let response = match client.report_heartbeat(request).await {
        Ok(response) => {
            record_endpoint_success(config, index);
            response.into_inner()
        }
        Err(status) => {
            record_endpoint_failure(config, index);
            return Err(status.into());
        }
    };
    if response.status != sharedv1::NodeStatus::Active as i32 {
        anyhow::bail!("Control Plane returned non-active heartbeat status")
    }
    // ADR-013 §3: replace -- never merge into -- the mTLS allowlist with
    // exactly what this heartbeat carried, so a validator the Control
    // Plane no longer reports as active stops being trusted starting with
    // the very next inbound handshake. A malformed (non-32-byte) entry is
    // dropped with a warning, not treated as fatal: one bad entry must not
    // take every other legitimate validator off the allowlist.
    let active_validators = response
        .active_validators
        .iter()
        .filter_map(|key| match <[u8; 32]>::try_from(key.as_slice()) {
            Ok(key) => Some(key),
            Err(_) => {
                warn!(
                    length = key.len(),
                    "dropping malformed active_validators entry"
                );
                None
            }
        })
        .collect::<Vec<_>>();
    validator_allowlist.set(active_validators);
    info!(%provider_id, sequence, "heartbeat accepted");
    println!("Provider ACTIVE: {provider_id} (heartbeat {sequence})");
    Ok(())
}

/// ADR-027 §3's renewal timer, run as its own long-running background
/// task for the lifetime of `handle_start` (mirroring the heartbeat
/// loop's shape, but on its own independent cadence -- renewal happens
/// roughly once a day, heartbeats every ~15s, and the two must not block
/// each other). Polls every `poll_interval` for whether the persisted
/// leaf certificate (if any) has crossed its renewal threshold
/// (`pki::RENEWAL_OVERLAP` before `expires_at_unix`, i.e. 50% of a 24h
/// certificate's lifetime elapsed); on a failed attempt, backs off
/// (`pki::RENEWAL_BACKOFF_BASE` doubling to `pki::RENEWAL_BACKOFF_CAP`)
/// before checking again, resetting to `poll_interval` after any success.
/// Never returns -- runs for the life of the process, the same contract
/// the heartbeat loop above already has.
async fn run_renewal_loop(
    config: AgentConfig,
    dev: bool,
    state: Arc<LocalState>,
    identity_manager: Arc<Ed25519IdentityManager>,
) {
    const POLL_INTERVAL: Duration = Duration::from_secs(60);
    let mut backoff = pki::RENEWAL_BACKOFF_BASE;
    loop {
        let leaf = match state.leaf_certificate_of(config.control_plane.sole_portal()) {
            Ok(Some(leaf)) => leaf,
            Ok(None) => {
                // Not yet enrolled (or talking to a Control Plane not
                // running in ADR-027 mTLS PKI mode) -- nothing to renew.
                tokio::time::sleep(POLL_INTERVAL).await;
                continue;
            }
            Err(error) => {
                error!(%error, "failed to read the persisted mTLS leaf certificate");
                tokio::time::sleep(POLL_INTERVAL).await;
                continue;
            }
        };
        let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(duration) => duration.as_secs() as i64,
            Err(_) => {
                tokio::time::sleep(POLL_INTERVAL).await;
                continue;
            }
        };
        let renew_at = leaf.expires_at_unix - pki::RENEWAL_OVERLAP.as_secs() as i64;
        if now < renew_at {
            tokio::time::sleep(POLL_INTERVAL).await;
            continue;
        }
        if now >= leaf.expires_at_unix {
            // ADR-027 §3: "no soft grace period past NotAfter" -- once
            // expired, this Agent can no longer open a new mTLS
            // connection to the Control Plane at all (a hard boundary,
            // deliberately, per the ADR). Kept logging on every poll
            // rather than giving up the task entirely: an operator fixing
            // connectivity (or the Agent's clock) should see renewal
            // resume without needing a process restart.
            error!("mTLS leaf certificate has expired without a successful renewal; the Agent cannot open new connections to the Control Plane until the operator intervenes (see ADR-027 §3 / ADR-028 disconnected mode)");
            tokio::time::sleep(POLL_INTERVAL).await;
            continue;
        }
        match attempt_renewal(&config, dev, &state, &identity_manager, &leaf).await {
            Ok(expires_at_unix) => {
                info!(expires_at_unix, "mTLS leaf certificate renewed");
                backoff = pki::RENEWAL_BACKOFF_BASE;
                tokio::time::sleep(POLL_INTERVAL).await;
            }
            Err(error) => {
                warn!(%error, backoff_secs = backoff.as_secs(), "certificate renewal attempt failed; retrying with backoff");
                tokio::time::sleep(backoff).await;
                backoff = pki::next_backoff(backoff);
            }
        }
    }
}

/// A single ADR-027 §3 renewal attempt: signs a fresh
/// `RenewCertificateRequest` with the long-term identity key (never the
/// TLS key itself), calls it over a connection authenticated with
/// `current` (the still-valid, previously issued leaf certificate --
/// never the bootstrap path, which is reserved for `handle_join`'s first
/// enrollment), and on success persists the new leaf identity, replacing
/// `current`. Returns the new certificate's expiry on success.
async fn attempt_renewal(
    config: &AgentConfig,
    dev: bool,
    state: &LocalState,
    identity_manager: &Ed25519IdentityManager,
    current: &LeafCertificate,
) -> Result<i64> {
    let provider_id = config
        .agent
        .id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("provider is not joined; run join first"))?;
    let new_keypair = pki::generate_leaf_keypair()?;
    let nonce = state.next_renewal_nonce()?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let timestamp_seconds: i64 = now.as_secs().try_into()?;
    let timestamp_nanos: i32 = now.subsec_nanos().try_into()?;
    let signed = pki::renewal_signing_payload(
        &new_keypair.public_key_raw,
        &current.serial,
        timestamp_seconds,
        timestamp_nanos,
        nonce,
    );
    let signature = identity_manager.sign(&signed).await?;

    let renewal_identity = Some((
        current.certificate_pem.clone(),
        current.private_key_pem.clone(),
    ));
    let (channel, index) =
        connect_control_plane_with_failover(config, |url| {
            let renewal_identity = renewal_identity.clone();
            let settings = &config.control_plane;
            async move {
                connect_control_plane_with_identity(settings, &url, dev, renewal_identity).await
            }
        })
        .await?;
    let mut client =
        controlplanev1::control_plane_service_client::ControlPlaneServiceClient::new(channel);
    let mut request = tonic::Request::new(controlplanev1::RenewCertificateRequest {
        request_id: Uuid::new_v4().to_string(),
        provider_id: provider_id.clone(),
        new_tls_public_key: new_keypair.public_key_raw.to_vec(),
        current_certificate_serial: current.serial.clone(),
        timestamp: Some(prost_types::Timestamp {
            seconds: timestamp_seconds,
            nanos: timestamp_nanos,
        }),
        nonce,
        signature,
    });
    request.set_timeout(Duration::from_secs(15));
    let response = match client.renew_certificate(request).await {
        Ok(response) => {
            record_endpoint_success(config, index);
            response.into_inner()
        }
        Err(status) => {
            record_endpoint_failure(config, index);
            return Err(status.into());
        }
    };
    let expires_at_unix = response
        .certificate_expires_at
        .as_ref()
        .map(|timestamp| timestamp.seconds)
        .ok_or_else(|| anyhow::anyhow!("renewed certificate response has no expiry"))?;
    // As at the join: a certificate this Agent could not use never replaces the one that works.
    pki::check_leaf_identity(
        &response.certificate_pem,
        &new_keypair.public_key_raw,
        &provider_id,
    )
    .context("the renewed certificate is not this Agent's: nothing was stored")?;
    state.store_leaf_certificate_of(
        config.control_plane.sole_portal(),
        &LeafCertificate {
            private_key_pem: new_keypair.private_key_pem,
            certificate_pem: response.certificate_pem,
            serial: response.certificate_serial,
            expires_at_unix,
        },
    )?;
    Ok(expires_at_unix)
}

/// ADR-025 §2: this heartbeat's `workload_bandwidth` entries.
///
/// No per-entry signature exists on `WorkloadBandwidthUsage` (see that
/// message's proto doc comment): it lives inside `HeartbeatSigningPayload`,
/// so the one Ed25519 signature `report_heartbeat_with_state` already
/// computes over the whole payload (`HEARTBEAT_DOMAIN` ++
/// `payload.encode()`) covers these entries too. A second signature here
/// would be the same key signing the same data on the same transport --
/// deliberately not built, per the WIP commit that added this field.
///
/// Connecting to Docker is attempted fresh on every call rather than
/// reusing a long-lived engine, so this works uniformly from both
/// `handle_start`'s background loop and the one-shot `handle_heartbeat`
/// CLI command (which never otherwise touches Docker). A connection
/// failure degrades to an empty list with a warning rather than failing
/// the heartbeat -- liveness (this RPC's core job) must not depend on
/// Docker being reachable, the same reasoning the Control Plane's
/// `activeValidators` already applies to its own optional heartbeat data.
async fn workload_bandwidth_usage(
    state: &LocalState,
) -> Vec<controlplanev1::WorkloadBandwidthUsage> {
    let engine = match agent_executor::BollardEngine::connect() {
        Ok(engine) => engine,
        Err(error) => {
            warn!(%error, "Docker unavailable; reporting this heartbeat without workload bandwidth usage");
            return Vec::new();
        }
    };
    agent_executor::collect_workload_bandwidth(state, &engine)
        .await
        .into_iter()
        .filter(|(workload_id, _)| !agent_core::local_state::is_database_record_id(workload_id))
        .filter_map(|(workload_id, reading)| {
            let window_started_at = match reading
                .window_started_at
                .duration_since(std::time::UNIX_EPOCH)
            {
                Ok(duration) => duration,
                Err(error) => {
                    warn!(%workload_id, %error, "workload window_started_at predates the UNIX epoch; omitting from this heartbeat");
                    return None;
                }
            };
            let (seconds, nanos) = match (
                i64::try_from(window_started_at.as_secs()),
                i32::try_from(window_started_at.subsec_nanos()),
            ) {
                (Ok(seconds), Ok(nanos)) => (seconds, nanos),
                _ => {
                    warn!(%workload_id, "workload window_started_at overflows a protobuf Timestamp; omitting from this heartbeat");
                    return None;
                }
            };
            Some(controlplanev1::WorkloadBandwidthUsage {
                workload_id,
                ingress_bytes_total: reading.ingress_bytes_total,
                egress_bytes_total: reading.egress_bytes_total,
                window_started_at: Some(prost_types::Timestamp { seconds, nanos }),
            })
        })
        .collect()
}

/// ADR-064 Amendment 2: the workloads a heartbeat sent to `url` may list.
/// `None`: all of them. A state that cannot be read lists none.
fn workloads_shown_to(
    config: &AgentConfig,
    url: &str,
    state: &LocalState,
) -> Option<std::collections::HashSet<String>> {
    match config.control_plane.endpoint_scope(url) {
        EndpointScope::Everything => None,
        EndpointScope::Nothing => Some(Default::default()),
        EndpointScope::Account(account) => {
            Some(state.workload_ids_of(account).unwrap_or_else(|error| {
                warn!(%error, "cannot tell whose workloads are held: this heartbeat lists none");
                Default::default()
            }))
        }
    }
}

/// ADR-028 §4: this heartbeat's `workload_status` snapshot -- every
/// locally-known workload, always, not a special "resuming after
/// disconnect" message. Bounded by exactly the same set `LocalState`
/// itself holds (already capped by `ExecutorSettings::max_workloads`), so
/// no separate truncation is needed here. A record that fails to encode
/// cleanly (should not happen; spec_hash is always exactly 32 bytes) is
/// skipped with a warning rather than failing the whole heartbeat --
/// liveness must not depend on every workload's status being reportable.
fn workload_status_summary(state: &LocalState) -> Vec<controlplanev1::WorkloadStatusSummary> {
    let workloads = match state.workloads() {
        Ok(workloads) => workloads,
        Err(error) => {
            warn!(%error, "failed to list local workloads; omitting workload_status from this heartbeat");
            return Vec::new();
        }
    };
    workloads
        .into_iter()
        // a managed database's record is not a tenant workload; the Control Plane has no
        // workload of that id, so it is left out of the heartbeat instead of confusing its view.
        .filter(|record| !agent_core::local_state::is_database_record_id(&record.workload_id))
        .map(|record| controlplanev1::WorkloadStatusSummary {
            workload_id: record.workload_id,
            phase: map_workload_phase(record.phase) as i32,
            container_id: record.container_id.unwrap_or_default(),
            spec_hash: record.spec_hash.to_vec(),
        })
        .collect()
}

/// One-to-one mapping from agent-core's local phase vocabulary to the
/// wire enum -- see AgentWorkloadPhase's proto doc comment for why this
/// is a distinct enum from the Control Plane's own WorkloadState, not a
/// reuse of it.
fn map_workload_phase(
    phase: agent_core::local_state::WorkloadPhase,
) -> controlplanev1::AgentWorkloadPhase {
    use controlplanev1::AgentWorkloadPhase as Wire;
    match phase {
        WorkloadPhase::Provisioning => Wire::Provisioning,
        WorkloadPhase::Starting => Wire::Starting,
        WorkloadPhase::Running => Wire::Running,
        WorkloadPhase::Stopping => Wire::Stopping,
        WorkloadPhase::Stopped => Wire::Stopped,
        WorkloadPhase::Failed => Wire::Failed,
        WorkloadPhase::Lost => Wire::Lost,
        // A retained database volume is an ended database: the Control Plane sees it as stopped.
        WorkloadPhase::Retained => Wire::Stopped,
        // a database the write gate paused is not running; the Control Plane sees it as stopped.
        WorkloadPhase::Fenced => Wire::Stopped,
    }
}

/// ADR-075 Amendment 1: the disk the kept database volumes hold, in whole GB (rounded up). A kept volume
/// counts against the capacity until it is wiped, so the storage offered and reported free leaves it out.
/// The named volumes kept after their leases are over leave it out the same way (ADR-034 Amendment 1).
/// When it can't be read, all the storage counts as held: nothing new is sold, and the heartbeat goes on,
/// since the workloads that run still need it.
fn retained_storage_gb(state: &LocalState, volume_limit_mb: i64) -> i64 {
    const GIB: i64 = 1024 * 1024 * 1024;
    // A named volume made before sizes were recorded counts for the limit each volume has now, as it does
    // when the Agent decides whether it has room for one more.
    let volume_limit = volume_limit_mb.saturating_mul(1024 * 1024);
    let bytes = state.retained_volume_bytes().and_then(|db| {
        state
            .kept_named_volume_bytes(volume_limit)
            .map(|named| db.saturating_add(named))
    });
    match bytes {
        Ok(bytes) => bytes.saturating_add(GIB - 1) / GIB,
        Err(error) => {
            warn!(%error, "the kept volumes can't be read: no storage is offered or reported free");
            i64::MAX
        }
    }
}

/// The same for a join, on the handle this process already has: a second one is refused, and it would fail
/// the join. When a running Agent holds the state, the kept volumes are not read here: its own heartbeat and
/// offer loop take them off at their next turn.
fn retained_gb_at_join(
    open_state: Option<&LocalState>,
    bond_access: &BondStateAccess,
    volume_limit_mb: i64,
) -> i64 {
    match (open_state, bond_access) {
        (Some(state), _) => retained_storage_gb(state, volume_limit_mb),
        (None, BondStateAccess::Writer(state)) => retained_storage_gb(state, volume_limit_mb),
        (None, _) => 0,
    }
}

/// Builds the ResourceCapability reported on both CompleteJoin and every
/// ReportHeartbeat, so the two call sites can't drift out of sync with
/// each other. cpu/ram/storage come from InventoryManager's live OS
/// reads; bandwidth is the operator-declared config value (see
/// AgentSettings::bandwidth_ingress_mbps's doc comment for why bandwidth
/// isn't auto-detected the same way). `retained_gb` is the disk the kept database volumes hold
/// (see `retained_storage_gb`); it comes off the free storage.
fn resource_capability(
    config: &AgentConfig,
    inventory: &agent_inventory::SystemResources,
    retained_gb: i64,
) -> sharedv1::ResourceCapability {
    let bandwidth =
        if config.agent.bandwidth_ingress_mbps > 0 || config.agent.bandwidth_egress_mbps > 0 {
            Some(sharedv1::Bandwidth {
                ingress_mbps: config.agent.bandwidth_ingress_mbps,
                egress_mbps: config.agent.bandwidth_egress_mbps,
                ..Default::default()
            })
        } else {
            None
        };
    // Paused, in `off`, or short of fees: nothing is free, so the Control Plane's
    // scheduler places nothing here either. The totals stay, and with them what
    // already runs.
    let paused = config.chain.chain_mode == agent_core::ChainMode::Off
        || !agent_core::pause::takes_work(&config.executor.state_path)
        || agent_core::fees::read_status(&config.executor.state_path, lease_records::unix_now())
            .is_some_and(|fees| !fees.takes_orders);
    sharedv1::ResourceCapability {
        cpu_total: inventory.cpu_cores,
        cpu_available: if paused { 0.0 } else { inventory.cpu_cores },
        ram_total_mb: inventory.total_memory_mb,
        ram_available_mb: if paused {
            0
        } else {
            inventory.available_memory_mb
        },
        storage_total_gb: inventory.total_storage_gb,
        storage_available_gb: if paused {
            0
        } else {
            (inventory.available_storage_gb - retained_gb).max(0)
        },
        bandwidth,
        zone: config.agent.zone.clone(),
        // ADR-033 §7: sourced straight from the same fail-closed
        // KVM_GET_API_VERSION probe InventoryManager::get_inventory just
        // ran -- never separately re-derived or defaulted true here.
        // VM-capable only with the VM option on; the KVM probe alone says nothing about it.
        virtualization_capable: inventory.virtualization_capable
            && config.executor.vm_enabled
            && VM_BACKEND_UP.load(std::sync::atomic::Ordering::SeqCst),
        // ADR-054 §3.2-3.3: GPU inventory rides the same ResourceCapability.
        // Sent only as enumerated by the Agent; a discovery error is logged and
        // sent as zero devices (fail closed), never as a guess.
        gpu: Some(gpu_capability(&inventory.gpu)),
    }
}

/// ADR-054 §5: the devices the executor may assign. Probes only when
/// passthrough is enabled; a failed probe leaves no assignable GPU.
fn enumerated_gpu_refs(
    settings: &agent_core::ExecutorSettings,
    probe: &dyn agent_inventory::GpuProbe,
) -> Vec<String> {
    if !settings.gpu_passthrough {
        return Vec::new();
    }
    let inventory = agent_inventory::gpu_inventory(probe);
    if let Some(error) = &inventory.error {
        warn!(%error, "GPU passthrough enabled but discovery failed; no GPU is assignable");
    }
    inventory
        .devices
        .into_iter()
        .map(|device| device.device_ref)
        .collect()
}

/// ADR-054 §3.2: `count` is authoritative and equals `devices.len()`.
fn gpu_capability(gpu: &agent_inventory::GpuInventory) -> sharedv1::GpuCapability {
    if let Some(error) = &gpu.error {
        warn!(%error, "GPU discovery failed; reporting zero GPUs");
    }
    let devices: Vec<sharedv1::GpuDevice> = gpu
        .devices
        .iter()
        .map(|device| sharedv1::GpuDevice {
            model: device.model.clone(),
            vram_total_mb: device.vram_total_mb,
            device_ref: device.device_ref.clone(),
        })
        .collect();
    sharedv1::GpuCapability {
        count: devices.len() as i32,
        devices,
        ..Default::default()
    }
}

/// Upper bound on a `config.yaml` read through `load_trusted_config`.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

fn load_config() -> Result<AgentConfig> {
    parse_config(&fs::read_to_string("config.yaml")?)
}

/// `load_config`, refusing a file that another account can write.
/// `attestation stops` and `attestation clear-stop`. Both read the local state
/// only; clearing never signs anything.
fn handle_attestation(command: AttestationCommand) -> Result<()> {
    let config = load_trusted_config()?;
    let state = LocalState::open(&config.executor.state_path)?;
    match command {
        AttestationCommand::Stops => {
            let stops = state.list_event_refused()?;
            if stops.is_empty() {
                println!("No attestation stops.");
            }
            for (subject, reason) in stops {
                println!("{subject}: {reason}");
            }
        }
        AttestationCommand::ClearStop { workload_id } => {
            let provider_id = config.agent.id.clone().ok_or_else(|| {
                anyhow::anyhow!("provider is not joined; no provider id to clear a stop for")
            })?;
            let subject = format!("{provider_id}:{workload_id}");
            state.clear_event_refused("PROVIDER_ATTESTED", subject.as_bytes())?;
            println!("Cleared the stop of {workload_id}. Its stored entry is sent again first.");
        }
    }
    Ok(())
}

fn load_trusted_config() -> Result<AgentConfig> {
    parse_config(&agent_core::trusted_file::read_trusted(
        std::path::Path::new("config.yaml"),
        MAX_CONFIG_BYTES,
    )?)
}

fn parse_config(contents: &str) -> Result<AgentConfig> {
    let mut config: AgentConfig = serde_yaml::from_str(contents)?;
    config
        .control_plane
        .validate()
        .map_err(|reason| anyhow::anyhow!("invalid config.yaml: {reason}"))?;
    apply_executor_env_overrides(&mut config)?;
    if let Some(path) = parse_env::<std::path::PathBuf>("OPENINFRA_AGENT_PORTAL_KEYS_FILE")? {
        config.control_plane.portal_keys_file = Some(path);
    }
    Ok(config)
}

// Overrides the five ExecutorSettings fields from environment variables when
// set, matching the docker-compose.yml OPENINFRA_AGENT_* vars an operator
// expects to take effect. An unset var leaves config.yaml's value untouched;
// a set-but-unparseable var is a hard error rather than a silently ignored
// or defaulted value.
fn apply_executor_env_overrides(config: &mut AgentConfig) -> Result<()> {
    if let Some(value) = parse_env("OPENINFRA_AGENT_MAX_WORKLOADS")? {
        config.executor.max_workloads = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_MAX_CPU_CORES")? {
        config.executor.max_cpu_cores = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_MAX_MEMORY_MB")? {
        config.executor.max_memory_mb = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_PIDS_LIMIT")? {
        config.executor.pids_limit = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_MAX_EGRESS_MBPS")? {
        config.executor.max_egress_mbps = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_DEFAULT_EGRESS_MBPS")? {
        config.executor.default_egress_mbps = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_MAX_CONTAINER_DISK_MB")? {
        config.executor.max_container_disk_mb = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_MAX_VOLUME_DISK_MB")? {
        config.executor.max_volume_disk_mb = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_ALLOW_UNENFORCED_DISK_QUOTA_DEV")? {
        config.executor.allow_unenforced_disk_quota_dev = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_TENANT_NETWORKS")? {
        config.executor.tenant_networks = value;
    }
    if let Some(list) = parse_env::<String>("OPENINFRA_AGENT_TENANT_NETWORK_DENIED_ACCOUNTS")?
        .and_then(|raw| parse_denied_accounts(&raw))
    {
        config.executor.tenant_network_denied_accounts = Some(list);
    }
    // ADR-051 §3/§5: where workload secrets are materialized (must be tmpfs).
    if let Some(value) = parse_env::<std::path::PathBuf>("OPENINFRA_AGENT_SECRETS_DIR")? {
        config.executor.secrets_dir = value;
    }
    // ADR-051 §4: the secret-sync pass. Off unless set; the interval is floored
    // by SecretSyncSettings::effective_interval_secs.
    // ADR-065 §9: the mesh. Off unless set.
    if let Some(value) = parse_env("OPENINFRA_MESH_ENABLED")? {
        config.mesh.enabled = value;
    }
    if let Some(value) = parse_env::<std::path::PathBuf>("OPENINFRA_MESH_HELPER_SOCKET")? {
        config.mesh.helper_socket = value;
    }
    if let Some(value) = parse_env("OPENINFRA_MESH_PORTS")? {
        config.mesh.ports = value;
    }
    if let Some(value) = parse_env("OPENINFRA_MESH_ENDPOINT")? {
        config.mesh.endpoint = Some(value);
    }
    if let Some(value) = parse_env("OPENINFRA_MESH_ALLOW_NON_PUBLIC_DEV")? {
        config.mesh.allow_non_public_dev = value;
    }
    if let Some(value) = parse_env("OPENINFRA_SECRET_SYNC_ENABLED")? {
        config.secret_sync.enabled = value;
    }
    if let Some(value) = parse_env("OPENINFRA_SECRET_SYNC_INTERVAL_SECS")? {
        config.secret_sync.interval_secs = value;
    }
    // ADR-033 §7 / issue #168 point 4: the operator's explicit,
    // separate-from-hardware-capability opt-in to running VM workloads at
    // all -- see ExecutorSettings::vm_enabled's own doc comment for why
    // this is not folded into max_vm_workloads.
    if let Some(value) = parse_env("OPENINFRA_AGENT_VM_ENABLED")? {
        config.executor.vm_enabled = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_MAX_VM_WORKLOADS")? {
        config.executor.max_vm_workloads = value;
    }
    if let Some(value) = parse_env("OPENINFRA_AGENT_VM_DISK_LIMIT_BYTES")? {
        config.executor.vm_disk_limit_bytes = value;
    }
    if let Ok(value) = std::env::var("OPENINFRA_AGENT_VM_SUBNET") {
        config.executor.vm_subnet = Some(value);
    }
    if let Ok(value) = std::env::var("OPENINFRA_AGENT_VM_ID_RANGE") {
        config.executor.vm_id_range = Some(value);
    }
    if let Ok(value) = std::env::var("OPENINFRA_AGENT_VM_FIRMWARE") {
        config.executor.vm_firmware = Some(std::path::PathBuf::from(value));
    }
    if let Ok(value) = std::env::var("OPENINFRA_AGENT_VM_SERIAL_LOG") {
        config.executor.vm_serial_log = matches!(value.as_str(), "1" | "true");
    }
    // Empty is unset: compose passes a variable it was not given as an empty one.
    if let Ok(value) = std::env::var("OPENINFRA_AGENT_VM_IMAGE_TRUST_ROOT") {
        config.executor.vm_image_trust_root =
            (!value.is_empty()).then(|| std::path::PathBuf::from(value));
    }
    Ok(())
}

fn parse_env<T: std::str::FromStr>(name: &str) -> Result<Option<T>>
where
    T::Err: std::fmt::Display,
{
    match env::var(name) {
        Ok(raw) => raw
            .parse()
            .map(Some)
            .map_err(|error| anyhow::anyhow!("{name}={raw:?} is not valid: {error}")),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(anyhow::anyhow!("{name} is set but unreadable: {error}")),
    }
}

/// Comma-separated accounts, or `none` for an explicitly empty list. A blank
/// value counts as not set, because Compose passes one for an unset variable.
fn parse_denied_accounts(raw: &str) -> Option<Vec<String>> {
    if raw.trim() == "none" {
        return Some(Vec::new());
    }
    let accounts: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|account| !account.is_empty())
        .map(String::from)
        .collect();
    (!accounts.is_empty()).then_some(accounts)
}

fn persist_config(config: &AgentConfig) -> Result<()> {
    persist_config_at(std::path::Path::new("config.yaml"), config)
}

fn persist_config_at(path: &std::path::Path, config: &AgentConfig) -> Result<()> {
    let temporary = path.with_extension("yaml.tmp");
    fs::write(&temporary, serde_yaml::to_string(config)?)?;
    drop_shared_write(&temporary)?;
    fs::rename(&temporary, path)?;
    Ok(())
}

/// Writes the id a join returned. A join retries for minutes, so the file is
/// read again here: writing back what was read at its start would undo an edit
/// the operator made meanwhile, such as `chain_mode`. A file that already
/// names the id is not written: an Agent with several Portals may join them
/// again at the same moment, and those joins share one temporary file.
fn record_provider_id(path: &std::path::Path, provider_id: &str) -> Result<()> {
    // The second reading of the file is strict too: a join never writes an id into a file another account can write.
    let mut config = parse_config(&agent_core::trusted_file::read_trusted(
        path,
        MAX_CONFIG_BYTES,
    )?)?;
    if config.agent.id.as_deref() == Some(provider_id) {
        return Ok(());
    }
    config.agent.id = Some(provider_id.to_string());
    persist_config_at(path, &config)
}

/// Checks a join's answer, then writes its provider id. The id must be sha256 of this account, and a certificate that the
/// Agent would store must name that id and carry this Agent's own TLS key. A refused answer writes nothing, so config.yaml
/// keeps what it had.
fn store_join_answer(
    path: &std::path::Path,
    account: &[u8; 32],
    tls_public_key: &[u8; 32],
    provider_id: &str,
    certificate_pem: &str,
    stores_certificate: bool,
) -> Result<()> {
    let expected = hex::encode(Sha256::digest(account));
    anyhow::ensure!(
        provider_id == expected,
        "the Control Plane answered provider id {provider_id}, but this account's provider id is {expected}: nothing was stored"
    );
    if stores_certificate && !certificate_pem.is_empty() {
        pki::check_leaf_identity(certificate_pem, tls_public_key, &expected).context(
            "the certificate the Control Plane returned is not this Agent's: nothing was stored",
        )?;
    }
    record_provider_id(path, provider_id)
}

/// Whatever the umask, the Agent's own config.yaml must pass
/// `load_trusted_config`. Other permission bits are left alone.
#[cfg(unix)]
fn drop_shared_write(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode();
    fs::set_permissions(path, fs::Permissions::from_mode(mode & !0o022))?;
    Ok(())
}

#[cfg(not(unix))]
fn drop_shared_write(_: &std::path::Path) -> Result<()> {
    Ok(())
}

/// ADR-064 §4: one process-wide endpoint pool per configured list (each Portal
/// has its own, ADR-064 Amendment 2), so quarantine state survives across
/// heartbeat, renewal and join calls.
fn with_pool<R>(config: &AgentConfig, f: impl FnOnce(&mut EndpointPool) -> R) -> R {
    static POOLS: OnceLock<Mutex<HashMap<Vec<String>, EndpointPool>>> = OnceLock::new();
    let mut pools = POOLS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let pool = pools
        .entry(config.control_plane.endpoint_list())
        .or_insert_with_key(|list| EndpointPool::new(list));
    f(pool)
}

fn record_endpoint_success(config: &AgentConfig, index: usize) {
    with_pool(config, |pool| pool.record_success(index));
}

fn record_endpoint_failure(config: &AgentConfig, index: usize) {
    with_pool(config, |pool| pool.record_failure(index, Instant::now()));
}

/// [`connect_control_plane_with_failover`] among the endpoints of one
/// Portal's account (ADR-064 Amendment 2), or among all of them with `None`.
async fn connect_control_plane_of<T, F, Fut>(
    config: &AgentConfig,
    account: Option<[u8; 32]>,
    mut connect: F,
) -> Result<(T, usize)>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let order = with_pool(config, |pool| pool.attempt_order(Instant::now()));
    let mut last_error = None;
    for index in order {
        let Some(url) = with_pool(config, |pool| pool.url(index).map(str::to_owned)) else {
            continue;
        };
        if account.is_some_and(|account| {
            config.control_plane.endpoint_scope(&url) != EndpointScope::Account(account)
        }) {
            continue;
        }
        match connect(url.clone()).await {
            Ok(connected) => return Ok((connected, index)),
            Err(error) => {
                warn!(endpoint = %url, %error, "Control Plane endpoint unreachable; trying the next");
                record_endpoint_failure(config, index);
                last_error = Some(error);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no Control Plane endpoint configured")))
}

/// ADR-064 §4: tries the configured endpoints in order, at most once each per
/// call, and returns the first connection `connect` establishes together with
/// its index. A failed connection is recorded against its endpoint, which
/// quarantines it after repeated failures. Callers record the outcome of the
/// request that follows: success clears the endpoint's streak, failure counts.
async fn connect_control_plane_with_failover<T, F, Fut>(
    config: &AgentConfig,
    connect: F,
) -> Result<(T, usize)>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    connect_control_plane_of(config, None, connect).await
}

/// Connects to the Control Plane. `identity_override`, when set to
/// `(certificate_pem, private_key_pem)`, is presented as the client's
/// mTLS identity instead of reading `TLS_CERT_FILE`/`TLS_KEY_FILE` from
/// disk. Used for two ADR-027 cases: `handle_join`'s bootstrap self-signed
/// certificate (§2), and the persisted Control-Plane-issued leaf
/// certificate once one has been enrolled/renewed (§3) -- see
/// `control_plane_client_identity`. `TLS_CA_FILE`/`TLS_SERVER_NAME` are
/// unaffected either way: both cases still need to verify the Control
/// Plane's own long-lived server identity against the same CA.
async fn connect_control_plane_with_identity(
    settings: &ControlPlaneSettings,
    endpoint: &str,
    dev: bool,
    identity_override: Option<(String, String)>,
) -> Result<Channel> {
    // No channel-level `.timeout()` here on purpose. tonic 0.12 applies
    // the SHORTER of the channel timeout and each request's `grpc-timeout`
    // (GrpcTimeout takes the min of the two), so a 10s channel cap used to
    // silently truncate CompleteJoin's deliberate 30s deadline -- on-chain
    // registration spans several blocks plus GRANDPA finality, so every
    // join died at exactly 10s with a transport "Timeout expired" while the
    // Control Plane kept waiting, and the Agent crash-looped. Every request
    // this channel makes sets its own explicit per-request timeout instead
    // (BeginJoin 10s, CompleteJoin 30s, ReportHeartbeat 10s,
    // RenewCertificate 15s); connect_timeout below still bounds establishing
    // the connection.
    let mut connection =
        Endpoint::from_shared(endpoint.to_string())?.connect_timeout(Duration::from_secs(5));

    if endpoint.starts_with("https://") {
        let (certificate, private_key) = match identity_override {
            Some((certificate_pem, private_key_pem)) => {
                (certificate_pem.into_bytes(), private_key_pem.into_bytes())
            }
            None => (
                fs::read(env::var("TLS_CERT_FILE")?)?,
                fs::read(env::var("TLS_KEY_FILE")?)?,
            ),
        };
        let (ca, domain) = server_trust(settings, endpoint)?;
        connection = connection.tls_config(
            ClientTlsConfig::new()
                .identity(Identity::from_pem(certificate, private_key))
                .ca_certificate(Certificate::from_pem(ca))
                .domain_name(domain),
        )?;
    } else if !dev
        || !(endpoint.starts_with("http://127.0.0.1") || endpoint.starts_with("http://localhost"))
    {
        anyhow::bail!("plaintext Control Plane connections require --dev and a loopback endpoint")
    }

    Ok(connection.connect().await?)
}

/// The CA and server name an address is checked against: those of its Portal
/// (ADR-064 Amendment 2), or the one pair of a single Portal.
fn server_trust(settings: &ControlPlaneSettings, endpoint: &str) -> Result<(Vec<u8>, String)> {
    const MAX_CA_BYTES: u64 = 64 * 1024;
    let (name, ca_file) = match settings.portal_trust(endpoint) {
        Some((name, ca_file)) => (name.to_string(), ca_file),
        None if settings.portals.is_empty() => (env::var("TLS_SERVER_NAME")?, None),
        None => anyhow::bail!("{endpoint} belongs to no Portal of control_plane.portals"),
    };
    let ca = match ca_file {
        Some(path) => agent_core::trusted_file::read_trusted(path, MAX_CA_BYTES)?.into_bytes(),
        None => fs::read(env::var("TLS_CA_FILE")?)?,
    };
    Ok((ca, name))
}

/// The join's connection (ADR-050 stage 1, RFC 9266). Over `https://` it uses
/// `channel_binding::BoundTlsConnector`, so the exporter value of the
/// connection carrying BeginJoin and CompleteJoin is available for the
/// channel-bound composite signature; the TLS policy is the same one
/// `connect_control_plane_with_identity` applies (the Control Plane CA as the
/// only root, the same client identity, TLS 1.3, the ADR-048 crypto provider).
/// Any other endpoint (plaintext `--dev`) has no TLS session, hence no binding.
async fn connect_control_plane_for_join(
    settings: &ControlPlaneSettings,
    endpoint: &str,
    dev: bool,
    identity_override: Option<(String, String)>,
) -> Result<(Channel, Option<channel_binding::BindingCell>)> {
    if !endpoint.starts_with("https://") {
        return Ok((
            connect_control_plane_with_identity(settings, endpoint, dev, identity_override).await?,
            None,
        ));
    }
    let (certificate, private_key) = match identity_override {
        Some((certificate_pem, private_key_pem)) => {
            (certificate_pem.into_bytes(), private_key_pem.into_bytes())
        }
        None => (
            fs::read(env::var("TLS_CERT_FILE")?)?,
            fs::read(env::var("TLS_KEY_FILE")?)?,
        ),
    };
    let (ca, domain) = server_trust(settings, endpoint)?;
    let config = channel_binding::client_config(&ca, &certificate, &private_key)?;
    let server_name = rustls::pki_types::ServerName::try_from(domain)
        .map_err(|error| anyhow::anyhow!("not a valid server name: {error}"))?;
    let connector = channel_binding::BoundTlsConnector::new(Arc::new(config), server_name);
    let binding = connector.binding();
    // The connector does the TLS itself, so tonic is given an `http://` URI
    // (tonic refuses `https://` without its own TLS config); the host and port
    // are the original endpoint's, and the scheme is only used by tonic to pick
    // that branch.
    let plain_endpoint = format!("http://{}", &endpoint["https://".len()..]);
    let channel = Endpoint::from_shared(plain_endpoint)?
        .connect_timeout(Duration::from_secs(5))
        .connect_with_connector(connector)
        .await?;
    Ok((channel, Some(binding)))
}

/// Resolves the mTLS client identity `report_heartbeat_with_state` and the
/// renewal loop should present: the persisted ADR-027 leaf certificate
/// when one exists (regardless of how close to expiry it is -- an
/// almost-expired certificate is still valid until the Control Plane says
/// otherwise, and the renewal loop's own job, not this function's, is to
/// replace it before that happens), or `None` to fall back to
/// `TLS_CERT_FILE`/`TLS_KEY_FILE`, matching every Agent that hasn't
/// enrolled (or is talking to a Control Plane not running in ADR-027 mTLS
/// PKI mode) unaffected.
fn control_plane_client_identity(
    state: &LocalState,
    portal: Option<[u8; 32]>,
) -> Result<Option<(String, String)>> {
    Ok(state
        .leaf_certificate_of(portal)?
        .map(|leaf| (leaf.certificate_pem, leaf.private_key_pem)))
}

/// The pull watcher's actions on a deployed workload go through the executor:
/// the stop the gRPC Stop path runs (ADR-043 K5). A kept container is
/// restarted through the delivery handler (ADR-079 §4).
struct ExecutorLeaseActions {
    executor: Arc<dyn agent_api::Executor>,
    /// `None` without a delivery component: nothing is restarted.
    restarts: Option<Arc<agent_api::specdelivery::SpecDeliveryHandler>>,
    /// `None` unless provider-signed attestation is on: nothing is recorded.
    attestor: Option<Arc<agent_api::providerevents::ProviderEventEmitter>>,
}

#[async_trait::async_trait]
impl agent_chain::pull::LeaseActions for ExecutorLeaseActions {
    async fn stop_workload(&self, workload_id: &str) -> Result<(), String> {
        self.executor
            .stop(workload_id)
            .await
            .map_err(|error| error.to_string())
    }

    async fn stop_at_term(&self, workload_id: &str) -> Result<(), String> {
        self.executor
            .stop_at_term(workload_id)
            .await
            .map_err(|error| error.to_string())
    }

    async fn stop_disputed(&self, workload_id: &str) -> Result<(), String> {
        self.executor
            .stop_keeping_volumes(workload_id)
            .await
            .map(|_stopped_now| ())
            .map_err(|error| error.to_string())
    }

    /// Layout 2, LEASE_COMPLETED: the lease is Completed at the finalized head
    /// and its terminal block is at or before it. Who asked is read from the
    /// tenant's call, not claimed here.
    fn record_lease_completed(&self, workload_id: &str, lease_id: u64) {
        if let Some(emitter) = self.attestor.as_ref() {
            let payload = agent_api::attestation_payload::stopped(
                agent_api::attestation_payload::StopReason::LeaseCompleted,
            );
            emitter.record(workload_id, lease_id, "STOPPED", payload);
        }
    }

    async fn restart_kept(&self, workload_id: &str, consumer: [u8; 32]) -> Result<bool, String> {
        match self.restarts.as_ref() {
            Some(handler) => handler.restart_kept(workload_id, consumer).await,
            None => Ok(false),
        }
    }
}

/// ADR-051 §4: start the secret-sync pass. Runs one lease at a time on the
/// configured interval, with per-lease backoff after a failure. The task ends
/// with the Agent process, like the other pull-mode loops.
/// Set once the sync pass has started in this process.
static SECRET_SYNC_STARTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// True for the first caller in this process only.
fn claim_secret_sync_start() -> bool {
    SECRET_SYNC_STARTED
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_ok()
}

/// A SIGHUP reloads the replaced keys from the key file, so a key whose file
/// was deleted stops opening envelopes without a restart. In a container that is
/// `docker kill -s HUP`. Installing the handler also means a closed terminal no longer
/// stops a foreground Agent: it reloads instead.
fn spawn_key_reload(
    path: PathBuf,
    store: agent_chain::previous_keys::PreviousKeys,
) -> anyhow::Result<()> {
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .context("install the SIGHUP handler for the replaced keys")?;
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            if let Err(error) = agent_chain::encryption::reload_previous_keys(&path, &store) {
                warn!(%error, "replaced-keys reload failed; the keys already held stay");
            }
        }
    });
    Ok(())
}

fn spawn_secret_sync(
    verifier: Arc<dyn agent_chain::verifier::ChainVerifier>,
    delivery: Arc<agent_chain::delivery::SpecDelivery>,
    opener: agent_chain::secret_opener::ProviderEnvelopeOpener,
    local_state: Arc<agent_core::local_state::LocalState>,
    config: &agent_core::AgentConfig,
) -> Result<()> {
    // The version store is opened once per process: a second start would open the
    // same sled database again, which fails and stops the Agent at startup.
    if !claim_secret_sync_start() {
        anyhow::bail!("secret-sync: the pass was already started in this process");
    }
    use agent_chain::secret_round::{
        backoff_ms, mailbox_sources, sync_pass, LeaseFailures, SyncPolicy,
    };
    use std::collections::HashMap;

    let versions_path = PathBuf::from(format!(
        "{}-secret-versions",
        config.executor.state_path.display()
    ));
    let mut versions = agent_core::secret_rotation::SledVersions::open(&versions_path)
        .map_err(|_| anyhow::anyhow!("secret-sync: the version store could not be opened"))?;
    let secrets_dir = config.executor.secrets_dir.clone();
    // This pass dials plain http only: an https mailbox is left to the others.
    let (mailboxes, https): (Vec<String>, Vec<String>) =
        config.chain.mailboxes.iter().cloned().partition(|url| {
            !url.get(..8)
                .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        });
    if !https.is_empty() {
        warn!(
            skipped = https.len(),
            "secret-sync: https operator mailboxes are not dialled by this pass"
        );
    }
    let allow_dev = config.chain.allow_non_public_locators_dev;
    let interval = std::time::Duration::from_secs(config.secret_sync.effective_interval_secs());
    let policy = SyncPolicy::default();
    info!(
        interval_secs = interval.as_secs(),
        operator_mailboxes = mailboxes.len(),
        dev_locator_opt_in = allow_dev,
        "secret-sync: pass started"
    );

    tokio::spawn(async move {
        let mut failures = LeaseFailures::default();
        let mut next_attempt: HashMap<u64, std::time::Instant> = HashMap::new();
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            // The pass waits until the chain has bound its genesis (the light source binds
            // it after its sync). The update's signature covers the genesis, so no value
            // is compared here.
            let Some(genesis) = agent_chain::verifier::bound_genesis_for_sync(&*verifier).await
            else {
                warn!("secret-sync: the chain reports no genesis: pass skipped");
                continue;
            };
            versions = versions.on_chain(genesis);
            let bindings = match local_state.rotation_bindings() {
                Ok(bindings) => bindings,
                Err(_) => {
                    warn!("secret-sync: the rotation bindings could not be read: pass skipped");
                    continue;
                }
            };
            if bindings.is_empty() {
                info!("secret-sync: pass: no lease on this Agent has a rotation binding");
            }
            let now = std::time::Instant::now();
            // A lease still in backoff is left out of this pass.
            let due: Vec<_> = bindings
                .into_iter()
                .filter(|(lease, _)| !next_attempt.get(lease).is_some_and(|at| *at > now))
                // The versions of an adopted lease come along first: without them an
                // older secret would be taken again.
                .filter(
                    |(lease, binding)| match local_state.lease_was_adopted(*lease) {
                        Ok(adopted)
                            if versions
                                .on_lease(*lease, binding.commitment, adopted)
                                .is_ok() =>
                        {
                            true
                        }
                        _ => {
                            warn!(
                                lease_id = *lease,
                                "secret-sync: the lease's versions could not be read: skipped"
                            );
                            false
                        }
                    },
                )
                .collect();
            // Each lease's locators are resolved on their own task, at most SYNC_THREADS at
            // once and each under a deadline, so one slow lookup does not hold up the others.
            let gather_delivery = Arc::clone(&delivery);
            let gather_mailboxes = mailboxes.clone();
            let sources = agent_chain::secret_round::gather_sources(
                due.iter().map(|(lease, _)| *lease).collect(),
                move |lease| {
                    let delivery = Arc::clone(&gather_delivery);
                    let mailboxes = gather_mailboxes.clone();
                    async move {
                        let onchain = match delivery.onchain_locators(lease).await {
                            Ok(onchain) => onchain,
                            Err(_) => {
                                warn!(
                                    lease_id = lease,
                                    "secret-sync: the on-chain locators could not be read; the operator mailboxes are asked"
                                );
                                Vec::new()
                            }
                        };
                        let list = mailbox_sources(
                            &agent_chain::delivery::SystemHostResolver,
                            allow_dev,
                            &onchain,
                            &mailboxes,
                            std::time::Duration::from_secs(10),
                            256 * 1024,
                        )
                        .await;
                        if list.is_empty() {
                            warn!(
                                lease_id = lease,
                                "secret-sync: no mailbox to ask for this lease (no usable on-chain locator, no operator mailbox)"
                            );
                        }
                        list
                    }
                },
            )
            .await;
            let mount_base = secrets_dir.clone();
            let state_for_mount = Arc::clone(&local_state);
            let results = sync_pass(
                verifier.as_ref(),
                &due,
                sources,
                &versions,
                &opener,
                &|_lease| {
                    Box::new(agent_executor::secret_store::LeaseSecretMount {
                        store: agent_executor::secret_store::SecretStore::new(mount_base.clone()),
                        workload_for_lease: {
                            let state = Arc::clone(&state_for_mount);
                            move |lease_id: u64| {
                                state
                                    .workloads_for_lease(&lease_id.to_string())
                                    .ok()?
                                    .into_iter()
                                    .next()
                                    .map(|record| record.workload_id)
                            }
                        },
                    }) as Box<dyn agent_core::secret_rotation::SecretMount>
                },
            )
            .await;
            for (lease, pass) in &results {
                match pass {
                    agent_chain::secret_round::LeasePass::Skipped(error) => {
                        warn!(lease_id = *lease, "secret-sync: lease skipped: {error}");
                    }
                    agent_chain::secret_round::LeasePass::Synced(entries) => {
                        for entry in entries {
                            info!(
                                lease_id = *lease,
                                secret = entry.secret_name.as_str(),
                                outcome = ?entry.outcome,
                                "secret-sync: secret checked"
                            );
                        }
                    }
                }
            }
            for (lease, pass) in results {
                if let agent_chain::secret_round::LeasePass::Skipped(
                    agent_chain::secret_round::RoundError::LeaseEnded { .. },
                ) = &pass
                {
                    // SU6: an ended lease keeps no binding or version entries. A failed
                    // removal is retried on the next pass, which finds the lease ended again.
                    let removed = local_state
                        .remove_rotation_binding(&lease.to_string())
                        .is_ok()
                        && versions.remove_lease(lease).is_ok();
                    if !removed {
                        warn!(
                            "secret-sync: an ended lease's entries could not be removed; retrying"
                        );
                    }
                    next_attempt.remove(&lease);
                    continue;
                }
                let failed = agent_chain::secret_round::pass_failed(&pass);
                if failed {
                    let count = failures.record_failure(lease);
                    let delay = backoff_ms(&policy, count, u64::from(count).wrapping_mul(7919));
                    next_attempt.insert(
                        lease,
                        std::time::Instant::now() + std::time::Duration::from_millis(delay),
                    );
                } else {
                    failures.record_success(lease);
                    next_attempt.remove(&lease);
                }
            }
        }
    });
    Ok(())
}

/// Whether the log output gets colour codes. Colour only on a terminal: a log
/// redirected to a file keeps each `field=value` pair whole, which the end-to-end
/// suites grep for. `NO_COLOR` (no-color.org) turns colour off as well.
fn log_colour_enabled(stdout_is_terminal: bool, no_color_set: bool) -> bool {
    stdout_is_terminal && !no_color_set
}

/// The log filter: `RUST_LOG` when it is set and valid, INFO otherwise. This is what
/// `tracing_subscriber::fmt::init()` does without the env-filter feature, which the
/// Agent does not enable; the coloured builder above would otherwise drop `RUST_LOG`.
fn log_filter(rust_log: Option<&str>) -> tracing_subscriber::filter::Targets {
    use std::str::FromStr;
    use tracing_subscriber::filter::Targets;
    match rust_log {
        Some(value) => Targets::from_str(value).unwrap_or_else(|error| {
            eprintln!("Ignoring `RUST_LOG={value:?}`: {error}");
            Targets::new().with_default(tracing::Level::INFO)
        }),
        None => Targets::new().with_default(tracing::Level::INFO),
    }
}

#[cfg(test)]
mod log_colour_tests {
    use super::{log_colour_enabled, log_filter};
    use tracing::Level;

    #[test]
    fn log_filter_follows_rust_log_and_defaults_to_info() {
        let unset = log_filter(None);
        assert!(unset.would_enable("agent_cli", &Level::INFO));
        assert!(!unset.would_enable("agent_cli", &Level::DEBUG));
        let debug = log_filter(Some("debug"));
        assert!(debug.would_enable("agent_cli", &Level::DEBUG));
    }

    #[test]
    fn colour_only_on_a_terminal_and_without_no_color() {
        assert!(log_colour_enabled(true, false));
        assert!(!log_colour_enabled(false, false));
        assert!(!log_colour_enabled(true, true));
        assert!(!log_colour_enabled(false, true));
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
    let colour = log_colour_enabled(
        std::io::IsTerminal::is_terminal(&std::io::stdout()),
        no_color,
    );
    use tracing_subscriber::{layer::SubscriberExt as _, util::SubscriberInitExt as _, Layer as _};
    let rust_log = std::env::var("RUST_LOG").ok();
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(colour)
                .with_filter(log_filter(rust_log.as_deref())),
        )
        .init();
    // Must run before any TLS config is built (mtls::build_server_config,
    // or handle_join/handle_heartbeat's ClientTlsConfig) -- see
    // mtls::install_default_crypto_provider's doc comment for why this
    // can't be left to rustls's automatic feature-based resolution in
    // this workspace.
    mtls::install_default_crypto_provider();
    let cli = Cli::parse();

    match cli.command {
        Commands::Init {
            chain_spec,
            chain_mode,
        } => handle_init(chain_spec, chain_mode).await?,
        Commands::Doctor => handle_doctor().await?,
        Commands::ProviderKeyStatement { genesis_hex, out } => {
            handle_provider_key_statement(&genesis_hex, out.as_deref()).await?
        }
        Commands::ReplicaCertificate {
            genesis_hex,
            account_hex,
            node_key_hex,
            issued_at,
            not_after,
            out,
        } => {
            handle_replica_certificate(
                &genesis_hex,
                &account_hex,
                &node_key_hex,
                issued_at,
                not_after,
                &out,
            )
            .await?
        }
        Commands::ConfirmChain { genesis_hex } => handle_confirm_chain(&genesis_hex)?,
        Commands::VolumeAccount {
            volume_id,
            account_hex,
        } => {
            let account = parse_hex32("--account-hex", &account_hex)?;
            give_volume_account(
                &load_trusted_config()?.executor.state_path,
                &volume_id,
                account,
            )?;
            println!("volume {volume_id} now belongs to account {account_hex}");
        }
        Commands::DatabaseVolumes(command) => handle_database_volumes(command).await?,
        Commands::Pause => handle_pause().await?,
        Commands::Resume => handle_resume().await?,
        Commands::Start { lease_records } => handle_start(cli.dev, lease_records).await?,
        Commands::Join => handle_join(cli.dev).await?,
        Commands::Heartbeat => handle_heartbeat(cli.dev).await?,
        Commands::Bond { amount } => handle_bond(amount).await?,
        Commands::Register => handle_register().await?,
        Commands::Activate => handle_activate().await?,
        Commands::Account => handle_account().await?,
        Commands::RotateKey => handle_rotate_key().await?,
        Commands::NetworkPolicy(command) => network_policy::run(command).await?,
        Commands::Attestation(command) => handle_attestation(command)?,
        Commands::Status => handle_status()?,
    }
    Ok(())
}

/// OPENINFRA_AGENT_ATTESTATION_ENABLED=true turns on the provider-signed
/// deploy and stop entries (ADR-039 Amendment 1, ADR-076). Anything else
/// leaves them off. This stays off until the Control Plane serves
/// GetProviderSubjectHead (PR #677): the Agent reads that head at start and
/// before its first signature for a workload, so it must be in place first.
fn provider_events_enabled() -> bool {
    provider_events_flag(
        std::env::var("OPENINFRA_AGENT_ATTESTATION_ENABLED")
            .ok()
            .as_deref(),
    )
}

/// The emitter's settings from the Agent config. Snapshots are emitted only
/// when `provider_snapshot_emission` is set, so by default the emitter behaves
/// as before. An invalid interval is an error, not a silent default.
fn snapshot_emission_settings(
    config: &AgentConfig,
) -> Result<agent_api::providerevents::EmitterSettings> {
    let snapshot_policy = if config.agent.provider_snapshot_emission {
        Some(
            agent_core::provider_snapshot::SnapshotPolicy::new(
                config.agent.provider_snapshot_interval,
            )
            .map_err(|e| anyhow::anyhow!("provider_snapshot_interval: {e}"))?,
        )
    } else {
        None
    };
    Ok(agent_api::providerevents::EmitterSettings {
        snapshot_policy,
        ..Default::default()
    })
}

/// Only the exact value "true" turns the flag on.
fn provider_events_flag(value: Option<&str>) -> bool {
    value == Some("true")
}

#[cfg(test)]
mod provider_events_flag_tests {
    use super::provider_events_flag;

    #[test]
    fn attestation_is_off_unless_the_flag_is_exactly_true() {
        assert!(!provider_events_flag(None));
        assert!(!provider_events_flag(Some("")));
        assert!(!provider_events_flag(Some("1")));
        assert!(!provider_events_flag(Some("TRUE")));
        assert!(provider_events_flag(Some("true")));
    }
}

#[cfg(test)]
mod storage_address_tests {
    use super::storage_address;

    #[test]
    fn a_private_storage_address_is_published_only_on_a_test_network() {
        assert_eq!(
            storage_address("https://Node.Example.org:50060/", false).unwrap(),
            "node.example.org:50060"
        );
        for private in ["127.0.0.1:50060", "192.168.1.10:50060", "localhost:50060"] {
            assert!(storage_address(private, false).is_err(), "{private}");
            assert_eq!(storage_address(private, true).unwrap(), private);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_blank_denied_list_is_not_set_and_none_is_empty() {
        for blank in ["", "  ", ","] {
            assert_eq!(super::parse_denied_accounts(blank), None, "{blank:?}");
        }
        assert_eq!(super::parse_denied_accounts("none"), Some(Vec::new()));
        assert_eq!(
            super::parse_denied_accounts(" aa, bb ,"),
            Some(vec!["aa".to_string(), "bb".to_string()])
        );
    }

    use super::*;

    #[test]
    fn only_a_volume_without_an_account_takes_one() {
        let directory = tempfile::tempdir().expect("directory");
        let id = "6f0e3f0a-0000-4000-8000-000000000000";
        give_volume_account(directory.path(), id, [1; 32]).expect("no account yet");
        give_volume_account(directory.path(), id, [1; 32]).expect("the same one");
        assert!(give_volume_account(directory.path(), id, [2; 32]).is_err());
        assert!(give_volume_account(directory.path(), "data", [1; 32]).is_err());
    }
    use std::sync::Mutex;

    fn write_spec(dir: &std::path::Path) -> PathBuf {
        let path = dir.join("spec.json");
        let spec = format!(
            r#"{{"name":"OpenInfra Local Testnet","id":"openinfra-local","genesis":{{"stateRootHash":"0x{}"}},"bootNodes":[]}}"#,
            "ab".repeat(32)
        );
        std::fs::write(&path, spec).unwrap();
        path
    }

    /// A provider in `off` is told it will not be paid; `verify` and `pull`
    /// earn through the Agent's own statements, so they get no warning.
    #[test]
    fn only_off_mode_is_told_it_will_not_be_paid() {
        let notice = unpaid_notice(agent_core::ChainMode::Off).expect("a notice");
        assert!(notice.contains("will not be paid"));
        assert!(notice.contains("refuses new workloads"));
        assert!(unpaid_notice(agent_core::ChainMode::Verify).is_none());
        assert!(unpaid_notice(agent_core::ChainMode::Pull).is_none());
    }

    /// An existing `config.yaml` with no `chain` section is still read as `off`
    /// (an upgrade never moves an install), so `start` and `join` still tell it
    /// that it will not be paid.
    #[test]
    fn a_config_without_a_chain_section_is_still_told_it_will_not_be_paid() {
        let mut value = serde_yaml::to_value(AgentConfig::default()).unwrap();
        let removed = value.as_mapping_mut().unwrap().remove("chain");
        assert!(removed.is_some(), "the default config has a chain section");
        let config: AgentConfig = serde_yaml::from_value(value).unwrap();
        assert_eq!(config.chain.chain_mode, agent_core::ChainMode::Off);
        assert!(unpaid_notice(config.chain.chain_mode).is_some());
        assert!(payment_status(Some(&config)).starts_with("NOT PAID"));
    }

    /// `doctor` states it, from the config; an unreadable config is UNKNOWN.
    #[test]
    fn doctor_payment_line_follows_the_chain_mode() {
        let mut config = AgentConfig::default();
        assert!(payment_status(Some(&config)).starts_with("NOT PAID"));
        config.chain.chain_mode = agent_core::ChainMode::Pull;
        assert!(payment_status(Some(&config)).starts_with("NOT CHECKED"));
        assert!(payment_status(None).starts_with("UNKNOWN"));
    }

    /// ADR-044 Amendment 2 test 1: a named chain spec yields `pull`, and the
    /// written YAML round-trips to the same mode and an absolute spec path.
    #[test]
    fn init_with_a_chain_spec_writes_pull_mode() {
        let dir = tempfile::tempdir().unwrap();
        let spec = write_spec(dir.path());
        let config = initial_config(Some(&spec), None).unwrap();
        assert_eq!(config.chain.chain_mode, agent_core::ChainMode::Pull);
        assert!(config.chain.chain_spec_path.is_absolute());
        let yaml = serde_yaml::to_string(&config).unwrap();
        assert!(yaml.contains("chain_mode: pull"));
        let reloaded: AgentConfig = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(reloaded.chain.chain_mode, agent_core::ChainMode::Pull);
    }

    /// Without a chain spec `pull` cannot start, so `init` refuses to write a
    /// config that would not be paid, unless `off` is asked for by name.
    #[test]
    fn init_without_a_chain_spec_needs_off_to_be_asked_for() {
        use agent_core::ChainMode;
        let error = initial_config(None, None).unwrap_err().to_string();
        assert!(error.contains("--chain-spec") && error.contains("--chain-mode off"));
        assert!(initial_config(None, Some(ChainMode::Pull)).is_err());
        assert!(initial_config(None, Some(ChainMode::Verify)).is_err());
        let config = initial_config(None, Some(ChainMode::Off)).unwrap();
        assert_eq!(config.chain.chain_mode, ChainMode::Off);
        assert!(serde_yaml::to_string(&config)
            .unwrap()
            .contains("chain_mode: off"));
    }

    /// A chain spec with `verify` keeps verify; `off` with a spec is a contradiction.
    #[test]
    fn init_chain_mode_combines_with_a_chain_spec() {
        use agent_core::ChainMode;
        let dir = tempfile::tempdir().unwrap();
        let spec = write_spec(dir.path());
        let verify = initial_config(Some(&spec), Some(ChainMode::Verify)).unwrap();
        assert_eq!(verify.chain.chain_mode, ChainMode::Verify);
        assert!(initial_config(Some(&spec), Some(ChainMode::Off)).is_err());
        assert_eq!(parse_chain_mode("pull"), Ok(ChainMode::Pull));
        assert!(parse_chain_mode("banana").is_err());
    }

    /// The log switch's start check, on a config read by the real loader (ADR-053 OW1b).
    #[test]
    fn the_log_switch_checks_a_config_read_by_the_real_loader() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        persist_config_at(&path, &AgentConfig::default()).unwrap();
        let read = || parse_config(&fs::read_to_string(&path).unwrap()).unwrap();

        assert!(log_wiring::check_for_start(&read(), false, false, false, false).is_ok());

        let error = log_wiring::check_for_start(&read(), true, false, false, false).unwrap_err();
        assert!(error.contains("OPENINFRA_TENANT_LOGS_ENABLED"));
        assert!(error.contains("a chain source"));
        assert!(error.contains("storage mailbox"));
        assert!(error.contains("encryption key"));

        let mut configured = read();
        configured.chain.mailboxes = vec!["https://storage.example:8443".to_string()];
        configured.chain.chain_mode = agent_core::ChainMode::Pull;
        let error = log_wiring::check_for_start(&configured, true, true, false, true).unwrap_err();
        assert!(error.contains("encryption key"));
        assert!(!error.contains("storage mailbox"));

        // Verify mode starts the log path nowhere (SG79): it is refused, not silent.
        let mut verify = configured.clone();
        verify.chain.chain_mode = agent_core::ChainMode::Verify;
        let error = log_wiring::check_for_start(&verify, true, true, true, true).unwrap_err();
        assert!(error.contains("pull"));

        assert!(log_wiring::check_for_start(&configured, true, true, true, true).is_ok());
    }

    /// The operator moves `chain_mode` while a join is still retrying: the id goes
    /// into the file as it is when the join ends, not as it was when it started.
    #[test]
    fn a_config_changed_during_the_join_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        persist_config_at(&path, &AgentConfig::default()).unwrap();
        let at_start = parse_config(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(at_start.chain.chain_mode, agent_core::ChainMode::Off);

        let edited = fs::read_to_string(&path)
            .unwrap()
            .replace("chain_mode: off", "chain_mode: pull")
            .replace("chain_spec_path: ''", "chain_spec_path: /run/spec.json");
        fs::write(&path, &edited).unwrap();
        record_provider_id(&path, "ab").unwrap();

        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            edited.replacen("id: null", "id: ab", 1)
        );
    }

    #[test]
    fn a_join_that_returns_the_recorded_id_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        persist_config_at(&path, &AgentConfig::default()).unwrap();
        record_provider_id(&path, "ab").unwrap();
        // A comment would be lost by any write of the file.
        let recorded = fs::read_to_string(&path).unwrap() + "# kept\n";
        fs::write(&path, &recorded).unwrap();

        record_provider_id(&path, "ab").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), recorded);
    }

    /// A missing or invalid chain spec fails at init, never at first start,
    /// and never silently falls back to `off`.
    #[test]
    fn init_refuses_a_missing_or_invalid_chain_spec() {
        let dir = tempfile::tempdir().unwrap();
        assert!(initial_config(Some(&dir.path().join("absent.json")), None).is_err());
        let bad = dir.path().join("bad.json");
        std::fs::write(&bad, "not json").unwrap();
        assert!(initial_config(Some(&bad), None).is_err());
    }

    /// ADR-050 stage 1: the join challenge is signed under the literal context
    /// the Control Plane verifies (providerjoin.JoinCompositeContext), and the
    /// composite identity verifies it with the library the Control Plane's
    /// vectors are pinned to.
    #[test]
    fn join_challenge_composite_signature_uses_the_shared_context() {
        assert_eq!(JOIN_COMPOSITE_CONTEXT, "openinfra/join/v2");
        let directory = tempfile::tempdir().unwrap();
        let identity =
            Ed25519IdentityManager::generate(directory.path().join("identity.key")).unwrap();
        let composite = identity.composite_identity().unwrap();
        let mut signed = JOIN_DOMAIN.to_vec();
        signed.extend_from_slice(&[7u8; 32]);
        let signature = composite.sign(JOIN_COMPOSITE_CONTEXT, &signed).unwrap();
        assert!(agent_core::composite::verify(
            &composite.public_key(),
            JOIN_COMPOSITE_CONTEXT,
            &signed,
            &signature
        )
        .is_ok());
    }

    /// ADR-050 stage 1 (RFC 9266): the bound join signature uses the pinned
    /// context over `signed || exporter`; it is produced only when the Control
    /// Plane advertised support and the exporter value is known, and in every
    /// other case the unbound form is kept (dual-accept, mixed versions).
    #[test]
    fn join_composite_signature_binds_only_when_supported_and_known() {
        assert_eq!(JOIN_BOUND_COMPOSITE_CONTEXT, "openinfra/join-tls/v2");
        let directory = tempfile::tempdir().unwrap();
        let identity =
            Ed25519IdentityManager::generate(directory.path().join("identity.key")).unwrap();
        let composite = identity.composite_identity().unwrap();
        let mut signed = JOIN_DOMAIN.to_vec();
        signed.extend_from_slice(&[7u8; 32]);
        let exporter = [9u8; channel_binding::CHANNEL_BINDING_LEN];
        let verify = |context: &str, message: &[u8], signature: &[u8]| {
            agent_core::composite::verify(&composite.public_key(), context, message, signature)
                .is_ok()
        };

        let (signature, bound) =
            composite_join_signature(&composite, &signed, Some(exporter), true, false).unwrap();
        assert!(bound);
        let mut bound_message = signed.clone();
        bound_message.extend_from_slice(&exporter);
        assert!(verify(
            JOIN_BOUND_COMPOSITE_CONTEXT,
            &bound_message,
            &signature
        ));
        // Not valid unbound, nor for another session's exporter value.
        assert!(!verify(JOIN_COMPOSITE_CONTEXT, &signed, &signature));
        let mut other_session = signed.clone();
        other_session.extend_from_slice(&[1u8; channel_binding::CHANNEL_BINDING_LEN]);
        assert!(!verify(
            JOIN_BOUND_COMPOSITE_CONTEXT,
            &other_session,
            &signature
        ));

        for (binding, supported) in [(Some(exporter), false), (None, true), (None, false)] {
            let (signature, bound) =
                composite_join_signature(&composite, &signed, binding, supported, false).unwrap();
            assert!(!bound, "binding={binding:?} supported={supported}");
            assert!(verify(JOIN_COMPOSITE_CONTEXT, &signed, &signature));
            // With Portal groups nothing unbound is signed.
            let refused = composite_join_signature(&composite, &signed, binding, supported, true)
                .unwrap_err();
            assert!(refused.downcast_ref::<JoinRefusal>().is_some());
        }
        let (_, bound) =
            composite_join_signature(&composite, &signed, Some(exporter), true, true).unwrap();
        assert!(bound);
    }

    /// The two join preconditions are told apart by the Control Plane's
    /// message (providerjoin's CompleteJoin mapping); each must select exactly
    /// its own branch, never the other's.
    #[test]
    fn join_preconditions_select_exactly_one_branch() {
        let bond = tonic::Status::failed_precondition(
            "provider activation requires a self-service on-chain bond (ADR-036); registration \
             is recorded, bond the provider then retry",
        );
        let own_activate = tonic::Status::failed_precondition(
            "provider activation requires the provider's own activate (ADR-049); the Agent \
             submits it, then retry",
        );
        let own_register = tonic::Status::failed_precondition(
            "provider registration requires the provider's own register_provider (ADR-049); the \
             Agent submits it, then retry",
        );
        assert!(is_registration_self_service_precondition(&own_register));
        assert!(!is_activation_bond_precondition(&own_register));
        assert!(!is_activation_self_service_precondition(&own_register));
        assert!(!is_registration_self_service_precondition(&bond));
        assert!(!is_registration_self_service_precondition(&own_activate));
        assert!(!is_registration_self_service_precondition(
            &tonic::Status::unavailable("provider registration is not finalized")
        ));
        assert!(is_activation_bond_precondition(&bond));
        assert!(!is_activation_self_service_precondition(&bond));
        assert!(is_activation_self_service_precondition(&own_activate));
        assert!(!is_activation_bond_precondition(&own_activate));
        let governed = tonic::Status::failed_precondition(
            "provider verification requires the validators' approval (ADR-049 Amendment 3): the \
             validators must verify this provider through a governance proposal, then retry the \
             join",
        );
        assert!(is_verification_governed_precondition(&governed));
        assert!(!is_activation_bond_precondition(&governed));
        assert!(!is_activation_self_service_precondition(&governed));
        assert!(!is_registration_self_service_precondition(&governed));
        for other in [&bond, &own_activate, &own_register] {
            assert!(!is_verification_governed_precondition(other));
        }
        assert!(!is_verification_governed_precondition(
            &tonic::Status::unavailable("the validators must verify this provider")
        ));
        let other = tonic::Status::unavailable("provider registration is not finalized");
        assert!(!is_activation_bond_precondition(&other));
        assert!(!is_activation_self_service_precondition(&other));
    }

    #[tokio::test]
    async fn plaintext_endpoint_requires_dev_mode() {
        let settings: ControlPlaneSettings = serde_yaml::from_str("{}").expect("settings");
        let error =
            connect_control_plane_with_identity(&settings, "http://127.0.0.1:50051", false, None)
                .await
                .expect_err("plaintext must be rejected");
        assert!(error.to_string().contains("require --dev"));
    }

    #[tokio::test]
    async fn plaintext_endpoint_rejects_non_loopback() {
        let settings: ControlPlaneSettings = serde_yaml::from_str("{}").expect("settings");
        let error =
            connect_control_plane_with_identity(&settings, "http://192.0.2.1:50051", true, None)
                .await
                .expect_err("non-loopback plaintext must be rejected");
        assert!(error.to_string().contains("loopback"));
    }

    // The four OPENINFRA_AGENT_* tests below mutate process-global env vars,
    // so they're serialized against each other via this lock to avoid
    // cross-test races under cargo test's default parallelism.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvVarGuard {
        name: &'static str,
    }

    impl EnvVarGuard {
        fn set(name: &'static str, value: &str) -> Self {
            env::set_var(name, value);
            Self { name }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            env::remove_var(self.name);
        }
    }

    struct FakeGpus(Option<Vec<agent_inventory::GpuDevice>>);

    impl agent_inventory::GpuProbe for FakeGpus {
        fn list_devices(
            &self,
        ) -> Result<Vec<agent_inventory::GpuDevice>, agent_inventory::gpu::GpuProbeError> {
            self.0.clone().ok_or_else(|| {
                agent_inventory::gpu::GpuProbeError::CommandUnavailable("fake".to_string())
            })
        }
    }

    fn fake_gpu(device_ref: &str) -> agent_inventory::GpuDevice {
        agent_inventory::GpuDevice {
            model: "Tesla T4".to_string(),
            vram_total_mb: 15_360,
            device_ref: device_ref.to_string(),
        }
    }

    #[test]
    fn gpus_are_assignable_only_when_passthrough_is_on_and_the_probe_succeeds() {
        let mut settings = agent_core::ExecutorSettings::default();
        let found = FakeGpus(Some(vec![fake_gpu("0"), fake_gpu("1")]));
        assert!(enumerated_gpu_refs(&settings, &found).is_empty());
        settings.gpu_passthrough = true;
        assert_eq!(enumerated_gpu_refs(&settings, &found), ["0", "1"]);
        assert!(enumerated_gpu_refs(&settings, &FakeGpus(None)).is_empty());
    }

    #[test]
    fn the_advertised_count_matches_the_devices() {
        let inventory = agent_inventory::gpu_inventory(&FakeGpus(Some(vec![fake_gpu("0")])));
        let capability = gpu_capability(&inventory);
        assert_eq!(capability.count, 1);
        assert_eq!(capability.devices.len(), 1);
        assert_eq!(capability.devices[0].device_ref, "0");
    }

    #[test]
    fn max_workloads_env_override_applies() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _guard = EnvVarGuard::set("OPENINFRA_AGENT_MAX_WORKLOADS", "16");
        let mut config = AgentConfig::default();
        apply_executor_env_overrides(&mut config).expect("override should apply");
        assert_eq!(config.executor.max_workloads, 16);
    }

    #[test]
    fn max_cpu_cores_env_override_applies() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _guard = EnvVarGuard::set("OPENINFRA_AGENT_MAX_CPU_CORES", "4.5");
        let mut config = AgentConfig::default();
        apply_executor_env_overrides(&mut config).expect("override should apply");
        assert_eq!(config.executor.max_cpu_cores, 4.5);
    }

    #[test]
    fn max_memory_mb_env_override_applies() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _guard = EnvVarGuard::set("OPENINFRA_AGENT_MAX_MEMORY_MB", "32768");
        let mut config = AgentConfig::default();
        apply_executor_env_overrides(&mut config).expect("override should apply");
        assert_eq!(config.executor.max_memory_mb, 32768);
    }

    #[test]
    fn pids_limit_env_override_applies() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _guard = EnvVarGuard::set("OPENINFRA_AGENT_PIDS_LIMIT", "256");
        let mut config = AgentConfig::default();
        apply_executor_env_overrides(&mut config).expect("override should apply");
        assert_eq!(config.executor.pids_limit, 256);
    }

    #[test]
    fn max_egress_mbps_env_override_applies() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _guard = EnvVarGuard::set("OPENINFRA_AGENT_MAX_EGRESS_MBPS", "500");
        let mut config = AgentConfig::default();
        apply_executor_env_overrides(&mut config).expect("override should apply");
        assert_eq!(config.executor.max_egress_mbps, 500);
    }

    // ADR-033 §7 / issue #168 point 4: the operator's explicit VM-support
    // opt-in, distinct from the KVM hardware-capability probe -- defaults
    // to false and is only ever flipped on by this exact env var.
    #[test]
    fn vm_enabled_env_override_applies() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _guard = EnvVarGuard::set("OPENINFRA_AGENT_VM_ENABLED", "true");
        let mut config = AgentConfig::default();
        assert!(!config.executor.vm_enabled, "default must be off");
        apply_executor_env_overrides(&mut config).expect("override should apply");
        assert!(config.executor.vm_enabled);
    }

    #[test]
    fn max_vm_workloads_env_override_applies() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _guard = EnvVarGuard::set("OPENINFRA_AGENT_MAX_VM_WORKLOADS", "3");
        let mut config = AgentConfig::default();
        apply_executor_env_overrides(&mut config).expect("override should apply");
        assert_eq!(config.executor.max_vm_workloads, 3);
    }

    #[test]
    fn unset_env_leaves_config_value_untouched() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        env::remove_var("OPENINFRA_AGENT_MAX_WORKLOADS");
        env::remove_var("OPENINFRA_AGENT_MAX_CPU_CORES");
        env::remove_var("OPENINFRA_AGENT_MAX_MEMORY_MB");
        env::remove_var("OPENINFRA_AGENT_PIDS_LIMIT");
        env::remove_var("OPENINFRA_AGENT_MAX_EGRESS_MBPS");
        env::remove_var("OPENINFRA_AGENT_VM_ENABLED");
        env::remove_var("OPENINFRA_AGENT_MAX_VM_WORKLOADS");

        let mut config = AgentConfig::default();
        config.executor.max_workloads = 3;
        config.executor.max_cpu_cores = 1.5;
        config.executor.max_memory_mb = 2048;
        config.executor.pids_limit = 64;
        config.executor.max_egress_mbps = 100;
        config.executor.vm_enabled = true;
        config.executor.max_vm_workloads = 2;

        apply_executor_env_overrides(&mut config).expect("no env vars set, nothing to apply");

        assert_eq!(config.executor.max_workloads, 3);
        assert_eq!(config.executor.max_cpu_cores, 1.5);
        assert_eq!(config.executor.max_memory_mb, 2048);
        assert_eq!(config.executor.pids_limit, 64);
        assert_eq!(config.executor.max_egress_mbps, 100);
        assert!(config.executor.vm_enabled);
        assert_eq!(config.executor.max_vm_workloads, 2);
    }

    #[test]
    fn a_kept_database_volume_comes_off_the_storage_offered_and_reported_free() {
        let dir = tempfile::tempdir().expect("dir");
        let mut config = AgentConfig::default();
        config.executor.state_path = dir.path().join("state");
        config.chain.chain_mode = agent_core::ChainMode::Pull;
        let inventory = agent_inventory::SystemResources {
            cpu_cores: 8.0,
            total_memory_mb: 16_000,
            available_memory_mb: 12_000,
            total_storage_gb: 100,
            available_storage_gb: 40,
            virtualization_capable: false,
            gpu: Default::default(),
        };
        assert_eq!(inventory_offer(&config, &inventory, 0).storage_gb, 100);
        assert_eq!(inventory_offer(&config, &inventory, 30).storage_gb, 70);
        assert_eq!(inventory_offer(&config, &inventory, 500).storage_gb, 0);
        let reported = resource_capability(&config, &inventory, 30);
        assert_eq!(
            (reported.storage_total_gb, reported.storage_available_gb),
            (100, 10),
            "the total stays the host's; the free storage leaves the kept volumes out"
        );
        assert_eq!(
            resource_capability(&config, &inventory, 500).storage_available_gb,
            0,
            "the free storage never goes negative"
        );
    }

    #[test]
    fn only_kept_volumes_count_and_they_round_up_to_whole_gb() {
        const GIB: i64 = 1024 * 1024 * 1024;
        const LIMIT_MB: i64 = 3 * 1024;
        let dir = tempfile::tempdir().expect("dir");
        let state = LocalState::open(dir.path().join("state")).expect("state");
        let entry = |name: &str, retained_until: Option<i64>, volume_bytes: i64| {
            agent_core::local_state::VolumeRetention {
                tenant: [1; 32],
                volume_name: name.to_string(),
                retained_until,
                volume_bytes,
                chain_period_secs: 0,
                chain_until: None,
            }
        };
        assert_eq!(retained_storage_gb(&state, LIMIT_MB), 0);
        state
            .begin_volume_retention("db-kept", &entry("v-kept", Some(1_000), GIB + 1))
            .expect("kept");
        state
            .begin_volume_retention("db-pending", &entry("v-pending", None, 5 * GIB))
            .expect("pending");
        assert_eq!(
            retained_storage_gb(&state, LIMIT_MB),
            2,
            "a pending volume is a live placement, already in the lease's commitment; a kept one rounds up"
        );
        // A customer's named volume, kept after its lease and made before sizes were recorded, counts for the
        // limit of one volume: the rest of the disk stays on offer.
        let name = "openinfra-volume-old";
        state.note_volume_lease(name, "7").expect("lease");
        assert_eq!(retained_storage_gb(&state, LIMIT_MB), 2, "still leased");
        let seen = state.volume_lifetime(name).expect("read");
        let mut idle = seen.clone();
        idle.idle = Some(agent_core::local_state::VolumeDeadline {
            chain_until: 100,
            wall_until: 100,
        });
        assert!(state
            .replace_volume_lifetime(name, &seen, &idle)
            .expect("idle"));
        assert_eq!(retained_storage_gb(&state, LIMIT_MB), 5);
        state.forget_volume(name).expect("deleted");
        // The join reads them on the handle it already holds, and goes on when a running Agent has it.
        assert_eq!(
            retained_gb_at_join(Some(&state), &BondStateAccess::HeldByAgent, LIMIT_MB),
            2
        );
        let access = BondStateAccess::Writer(Box::new(state));
        assert_eq!(retained_gb_at_join(None, &access, LIMIT_MB), 2);
        assert_eq!(
            retained_gb_at_join(None, &BondStateAccess::HeldByAgent, LIMIT_MB),
            0
        );
    }

    #[test]
    fn kept_volumes_that_cannot_be_read_leave_nothing_to_sell_and_do_not_stop_the_heartbeat() {
        let dir = tempfile::tempdir().expect("dir");
        let state = LocalState::open(dir.path().join("state")).expect("state");
        state.drop_tree_for_tests("database-volume-retention-v1");
        let retained = retained_storage_gb(&state, 10 * 1024);
        assert_eq!(retained, i64::MAX);
        let mut config = AgentConfig::default();
        config.executor.state_path = dir.path().join("state");
        config.chain.chain_mode = agent_core::ChainMode::Pull;
        let inventory = agent_inventory::SystemResources {
            cpu_cores: 8.0,
            total_memory_mb: 16_000,
            available_memory_mb: 12_000,
            total_storage_gb: 100,
            available_storage_gb: 40,
            virtualization_capable: false,
            gpu: Default::default(),
        };
        assert_eq!(inventory_offer(&config, &inventory, retained).storage_gb, 0);
        let reported = resource_capability(&config, &inventory, retained);
        assert_eq!(
            (reported.storage_total_gb, reported.storage_available_gb),
            (100, 0)
        );
    }

    #[test]
    fn an_agent_paused_or_in_off_reports_nothing_free_and_keeps_its_totals() {
        let dir = tempfile::tempdir().expect("dir");
        let mut config = AgentConfig::default();
        config.executor.state_path = dir.path().join("state");
        config.chain.chain_mode = agent_core::ChainMode::Pull;
        let inventory = agent_inventory::SystemResources {
            cpu_cores: 8.0,
            total_memory_mb: 16_000,
            available_memory_mb: 12_000,
            total_storage_gb: 100,
            available_storage_gb: 40,
            virtualization_capable: false,
            gpu: Default::default(),
        };
        let free = |config: &AgentConfig| {
            let reported = resource_capability(config, &inventory, 0);
            assert_eq!(
                (
                    reported.cpu_total,
                    reported.ram_total_mb,
                    reported.storage_total_gb
                ),
                (8.0, 16_000, 100)
            );
            (
                reported.cpu_available,
                reported.ram_available_mb,
                reported.storage_available_gb,
            )
        };
        assert_eq!(free(&config), (8.0, 12_000, 40));
        agent_core::pause::pause(&config.executor.state_path).expect("pause");
        assert_eq!(free(&config), (0.0, 0, 0));
        agent_core::pause::resume(&config.executor.state_path).expect("resume");
        assert_eq!(free(&config), (8.0, 12_000, 40));
        let mut fees = agent_core::fees::FeeStatus {
            free: 20,
            open_orders: 1,
            reserved: 15,
            needed: 34,
            takes_orders: false,
            read_at_unix: lease_records::unix_now(),
        };
        let path = &config.executor.state_path;
        agent_core::fees::write_status(path, &fees).expect("status");
        assert_eq!(free(&config), (0.0, 0, 0));
        assert_eq!(
            fees_status(Some(&config), lease_records::unix_now()),
            "NO NEW ORDER IS TAKEN (20 units free, 15 kept to close and collect 1 open order(s), \
             34 needed for a new one). Fund this Agent's account (`agent-cli account`)"
        );
        fees.free = 34;
        fees.takes_orders = true;
        agent_core::fees::write_status(path, &fees).expect("status");
        assert_eq!(free(&config), (8.0, 12_000, 40));
        assert!(
            fees_status(Some(&config), lease_records::unix_now()).starts_with("OK (34 units free")
        );
        // An Agent that stopped long ago says nothing about now.
        assert!(fees_status(Some(&config), lease_records::unix_now() + 3600).starts_with("UNKNOWN"));
        config.chain.chain_mode = agent_core::ChainMode::Off;
        assert_eq!(free(&config), (0.0, 0, 0));
    }

    #[test]
    fn unparseable_env_value_produces_clear_error() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _guard = EnvVarGuard::set("OPENINFRA_AGENT_MAX_WORKLOADS", "not-a-number");
        let mut config = AgentConfig::default();
        let error = apply_executor_env_overrides(&mut config)
            .expect_err("unparseable value must be rejected, not silently ignored");
        assert!(error.to_string().contains("OPENINFRA_AGENT_MAX_WORKLOADS"));
        assert!(error.to_string().contains("not-a-number"));
    }

    // ADR-025 §2's exact signed byte layout: this fixture is the
    // cross-language pin. `WorkloadBandwidthUsage` has no signature field
    // of its own (see its proto doc comment) -- it rides inside
    // `HeartbeatSigningPayload`, so the ONE existing heartbeat signature
    // (HEARTBEAT_DOMAIN ++ payload.encode(), exactly what
    // report_heartbeat_with_state computes above) already covers it. The
    // actual cross-language risk is therefore not a hand-rolled byte
    // layout (there isn't one) but whether prost's `encode` here and
    // protobuf-go's `proto.MarshalOptions{Deterministic: true}.Marshal`
    // agree byte-for-byte on the same field values, including the new
    // repeated `workload_bandwidth` field.
    //
    // This test builds a fixed payload (literal, not random, field
    // values -- so it's reproducible) and pins its encoded hex and the
    // Ed25519 signature over it with a fixed 32-byte seed key. Both
    // constants are asserted byte-for-byte identical in
    // control-plane/internal/providerjoin/bandwidth_test.go's
    // TestHeartbeatSigningPayloadWireBytesMatchRustFixture -- a mismatch
    // there means Go's deterministic marshal has drifted from prost's
    // encode, which would silently break every heartbeat signature
    // verification once an Agent starts sending workload_bandwidth.
    #[tokio::test]
    async fn heartbeat_signing_payload_wire_bytes_are_a_pinned_cross_language_fixture() {
        let payload = controlplanev1::HeartbeatSigningPayload {
            request_id: "11111111-1111-1111-1111-111111111111".to_string(),
            provider_id: "a".repeat(64),
            sequence: 7,
            observed_at: Some(prost_types::Timestamp {
                seconds: 1_700_000_000,
                nanos: 0,
            }),
            capabilities: Some(sharedv1::ResourceCapability {
                cpu_total: 8.0,
                cpu_available: 6.0,
                ram_total_mb: 16_384,
                ram_available_mb: 12_000,
                ..Default::default()
            }),
            workload_bandwidth: vec![controlplanev1::WorkloadBandwidthUsage {
                workload_id: "22222222-2222-2222-2222-222222222222".to_string(),
                ingress_bytes_total: 123_456,
                egress_bytes_total: 654_321,
                window_started_at: Some(prost_types::Timestamp {
                    seconds: 1_699_999_000,
                    nanos: 0,
                }),
            }],
            // Empty: proto3 does not encode an empty repeated field, so
            // this addition (ADR-028 §4) leaves EXPECTED_WIRE_BYTES_HEX
            // below unchanged -- verified by this test still passing
            // unmodified.
            workload_status: vec![],
        };
        let mut signed = Vec::with_capacity(HEARTBEAT_DOMAIN.len() + payload.encoded_len());
        signed.extend_from_slice(HEARTBEAT_DOMAIN);
        payload.encode(&mut signed).expect("encode payload");

        const EXPECTED_WIRE_BYTES_HEX: &str = "6f70656e696e6672612d6865617274626561742d7631000a2431313131313131312d313131312d313131312d313131312d313131313131313131313131124061616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161180722060880e2cfaa062a110d00000041150000c0401880800120e05d32360a2432323232323232322d323232322d323232322d323232322d32323232323232323232323210c0c40718f1f72722060898dacfaa06";
        assert_eq!(
            hex::encode(&signed),
            EXPECTED_WIRE_BYTES_HEX,
            "encoded wire bytes changed -- update this fixture and the \
             mirrored one in bandwidth_test.go together"
        );

        let directory = tempfile::tempdir().expect("temp dir");
        let key_path = directory.path().join("identity.key");
        agent_core::keyfile::write_private_key(&key_path, &[0x01u8; 32]).expect("write fixed key");
        let identity = Ed25519IdentityManager::new(key_path).expect("load fixed-seed identity");
        let public_key = identity.get_public_key().await.expect("public key");
        let signature = identity.sign(&signed).await.expect("sign fixture payload");

        assert!(identity
            .verify(&signed, &signature, &hex::decode(&public_key).expect("hex"))
            .await
            .expect("verify"));

        println!("wire_bytes_hex = {}", hex::encode(&signed));
        println!("public_key_hex = {public_key}");
        println!("signature_hex = {}", hex::encode(&signature));
    }

    // --- ADR-044 Amendment 1: the one-shot bond (required test 5) ----------

    /// A fake JSON-RPC operator node on loopback (the slice-1 R2/D1
    /// fake-node idiom submit.rs's tests use), shaped for the bond flow:
    /// genesis binding, finalized head, runtime version, the three storage
    /// reads rule 2 makes (registration present, bond absent, funded
    /// balance), its nonce, and an `author_submitExtrinsic` that
    /// captures the extrinsic and simulates inclusion by writing the
    /// ProviderBonds record.
    struct FakeBondNode {
        addr: String,
        submissions: Arc<Mutex<Vec<String>>>,
        bond: Arc<Mutex<Option<Vec<u8>>>>,
    }

    impl FakeBondNode {
        async fn start(account: [u8; 32]) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind fake operator node");
            let addr = format!("http://{}", listener.local_addr().expect("addr"));
            let genesis = [0xbbu8; 32];
            let finalized = [0xccu8; 32];
            let submissions: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let bond: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));

            let submissions_sink = Arc::clone(&submissions);
            let bond_sink = Arc::clone(&bond);
            let account_sink = account;
            tokio::spawn(async move {
                // The Providers[account] record the fake chain carries:
                // owner(32) ++ public_key(32) ++ status(1 = Verified). The
                // Agent only reads EXISTENCE, the shape is for honesty.
                let mut provider_record = Vec::with_capacity(65);
                provider_record.extend_from_slice(&account_sink);
                provider_record.extend_from_slice(&account_sink);
                provider_record.push(1);
                let providers_key = format!(
                    "0x{}",
                    hex::encode(agent_chain::bond::providers_storage_key(&account_sink))
                );
                let bonds_key = format!(
                    "0x{}",
                    hex::encode(agent_chain::bond::provider_bonds_storage_key(&account_sink))
                );
                let balance_key = format!(
                    "0x{}",
                    hex::encode(agent_chain::bond::account_storage_key(&account_sink))
                );
                // frame_system Account value (the runtime's AccountStore =
                // System): nonce(u32) + consumers/providers/sufficients(u32
                // each) + AccountData { free = 1100 (MinProviderStake +
                // float), reserved/frozen 0, flags } -- free at byte offset
                // 16, the layout decode_account_free_balance reads.
                let mut account_data = Vec::with_capacity(56);
                account_data.extend_from_slice(&0u32.to_le_bytes()); // nonce
                account_data.extend_from_slice(&0u32.to_le_bytes()); // consumers
                account_data.extend_from_slice(&1u32.to_le_bytes()); // providers
                account_data.extend_from_slice(&0u32.to_le_bytes()); // sufficients
                account_data.extend_from_slice(&1100u64.to_le_bytes());
                account_data.extend_from_slice(&0u64.to_le_bytes()); // reserved
                account_data.extend_from_slice(&0u64.to_le_bytes()); // frozen
                account_data
                    .extend_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        break;
                    };
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut buf = vec![0u8; 16384];
                    let Ok(read) = socket.read(&mut buf).await else {
                        break;
                    };
                    let request = String::from_utf8_lossy(&buf[..read]).to_string();
                    let body = request
                        .split_once("\r\n\r\n")
                        .map(|(_, body)| body.to_string())
                        .unwrap_or_default();
                    // Method dispatch by substring -- the repo's fake-node
                    // idiom (submit.rs's tests match method names the same
                    // way). The requests are machine-generated JSON-RPC with
                    // a single string parameter, so the param extraction
                    // below (the first "0x..." string in the body) is exact
                    // for them; no JSON dependency needed in this crate.
                    let response = if body.contains("chain_getBlockHash") {
                        format!(
                            r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#,
                            hex::encode(genesis)
                        )
                    } else if body.contains("chain_getFinalizedHead") {
                        format!(
                            r#"{{"jsonrpc":"2.0","id":2,"result":"0x{}"}}"#,
                            hex::encode(finalized)
                        )
                    } else if body.contains("chain_getHeader") {
                        // finalized_head() pairs the finalized hash with its
                        // header (the block number lives there -- the fake
                        // node models a settled chain at height 100).
                        r#"{"jsonrpc":"2.0","id":8,"result":{"number":"0x64","hash":"0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","parentHash":"0x00","stateRoot":"0x00","extrinsicsRoot":"0x00"}}"#
                            .to_string()
                    } else if body.contains("state_getRuntimeVersion") {
                        // The runtime this build knows: the Agent signs for no other.
                        format!(
                            r#"{{"jsonrpc":"2.0","id":3,"result":{{"specVersion":{},"transactionVersion":{}}}}}"#,
                            agent_chain::verifier::EXPECTED_SPEC_VERSION,
                            agent_chain::verifier::EXPECTED_TRANSACTION_VERSION,
                        )
                    } else if body.contains("system_accountNextIndex") {
                        // The finalized nonce of the account: no transaction is on its way.
                        r#"{"jsonrpc":"2.0","id":4,"result":0}"#.to_string()
                    } else if body.contains("state_getStorage") {
                        // Which key the read targets: the request carries it
                        // as its first params string (the three keys are
                        // distinct, fixed derivations of the test account).
                        let value = if body.contains(&providers_key) {
                            Some(provider_record.clone())
                        } else if body.contains(&bonds_key) {
                            bond_sink.lock().unwrap().clone()
                        } else if body.contains(&balance_key) {
                            Some(account_data.clone())
                        } else {
                            None
                        };
                        match value {
                            Some(bytes) => format!(
                                r#"{{"jsonrpc":"2.0","id":5,"result":"0x{}"}}"#,
                                hex::encode(bytes)
                            ),
                            None => r#"{"jsonrpc":"2.0","id":5,"result":null}"#.to_string(),
                        }
                    } else if body.contains("author_submitExtrinsic") {
                        // Capture and simulate inclusion: a bond_stake call
                        // writes the ProviderBonds record (stake = the call's
                        // amount, BondStatus::Active). The extrinsic hex is
                        // the request's first "0x..." string (captured WITH
                        // its prefix -- the test strips it).
                        let hex_start = body.find("0x").expect("hex extrinsic in the request");
                        let end = hex_start
                            + 2
                            + body[hex_start + 2..].find('"').expect("closed hex string");
                        let extrinsic_hex = body[hex_start..end].to_string();
                        submissions_sink.lock().unwrap().push(extrinsic_hex.clone());
                        let extrinsic =
                            hex::decode(extrinsic_hex.strip_prefix("0x").expect("0x prefix"))
                                .expect("hex extrinsic from the request");
                        let call = &extrinsic[extrinsic.len() - 10..];
                        if call[..2]
                            == [
                                agent_chain::codec::PROVIDER_REGISTRY_PALLET_INDEX,
                                agent_chain::bond::BOND_STAKE_CALL_INDEX,
                            ]
                        {
                            let mut amount = [0u8; 8];
                            amount.copy_from_slice(&call[2..]);
                            let mut record = u64::from_le_bytes(amount).to_le_bytes().to_vec();
                            record.push(0); // BondStatus::Active
                            *bond_sink.lock().unwrap() = Some(record);
                        }
                        r#"{"jsonrpc":"2.0","id":6,"result":"0xabababababababababababababababababababababababababababababababababab"}"#
                            .to_string()
                    } else {
                        r#"{"jsonrpc":"2.0","id":7,"result":null}"#.to_string()
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                        response.len()
                    );
                    let _ = socket.write_all(http.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            });

            Self {
                addr,
                submissions,
                bond,
            }
        }
    }

    #[tokio::test]
    async fn off_mode_bond_uses_the_same_submitter_without_the_daemons_chain_loop() {
        // Required test 5: `agent-cli bond` in chain_mode = off bonds
        // WITHOUT starting the daemon's chain loop. Both halves:
        //  (a) the daemon's mode-gated build builds NOTHING in off mode --
        //      the promise an off daemon never touches the chain is intact
        //      (this is the function `handle_start` calls);
        //  (b) the one-shot path builds the configured source regardless of
        //      mode (`build_verifier_any_mode` -- what `handle_bond` and the
        //      join's bond step call) and places exactly one
        //      bond_stake(MinProviderStake) from the Agent's own account,
        //      proven by the extrinsic the fake node captured.
        let seed = [0x35u8; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("identity.key");
        agent_core::keyfile::write_private_key(&key_path, &seed).expect("write seed key");
        let identity = Ed25519IdentityManager::new(key_path).expect("identity from seed");
        let account = chain_account_from_identity(&identity)
            .await
            .expect("account derivation");

        let node = FakeBondNode::start(account).await;
        let mut config = AgentConfig::default();
        config.chain.chain_mode = agent_core::ChainMode::Off;
        config.chain.source = agent_core::ChainSource::OperatorNode;
        config.chain.operator_node_endpoint = node.addr.clone();
        // The one-shot records the durable bond-satisfied marker (owner
        // directive 2026-12-09) in the executor state path -- a tempdir here,
        // never the crate directory.
        config.executor.state_path = dir.path().join("state");

        // (a) The daemon's chain machinery: nothing in off mode.
        assert!(
            agent_chain::build_verifier(&config.chain)
                .await
                .expect("off mode must not fail")
                .is_none(),
            "an off-mode daemon builds no chain connection (the promise holds)"
        );

        // (b) The one-shot: any-mode build + the shared bond body.
        let verifier = agent_chain::build_verifier_any_mode(&config.chain)
            .await
            .expect("the one-shot builds the configured source in off mode");
        // One handle for the one-shot, as in production: the marker is read
        // back through the same handle, never through a reopened directory.
        let access = BondStateAccess::Writer(Box::new(
            LocalState::open_bounded(&config.executor.state_path)
                .expect("open the one-shot's local state"),
        ));
        run_bond_once(
            &config,
            &identity,
            &account,
            agent_chain::bond::MIN_PROVIDER_STAKE,
            &*verifier,
            &access,
        )
        .await
        .expect("the off-mode one-shot bonds");
        let BondStateAccess::Writer(state) = &access else {
            panic!("the one-shot holds its own state in this test");
        };

        let submissions = node.submissions.lock().unwrap().clone();
        assert_eq!(submissions.len(), 1, "exactly one extrinsic submitted");
        let extrinsic =
            hex::decode(submissions[0].strip_prefix("0x").expect("0x")).expect("hex extrinsic");
        // Envelope: compact(len) ++ [0x84, era, account(32), 0x00, signature
        // (64), extra, call]. The call is the tail; the account at body[2..34].
        let (body_len, consumed) =
            agent_chain::codec::compact_decode(&extrinsic).expect("length prefix");
        assert_eq!(consumed + body_len as usize, extrinsic.len());
        let body = &extrinsic[consumed..];
        assert_eq!(
            &body[2..34],
            &account[..],
            "the bond extrinsic is FROM the Agent's own chain account"
        );
        let call = &body[body.len() - 10..];
        assert_eq!(
            call,
            &agent_chain::bond::bond_stake_call(agent_chain::bond::MIN_PROVIDER_STAKE),
            "exactly one bond_stake(MinProviderStake): pallet 10, call index 3, the amount"
        );
        // The effect landed (the fake node's inclusion simulation) and the
        // one-shot re-read it as its evidence.
        assert!(node.bond.lock().unwrap().is_some());
        // Owner directive 2026-12-09: the one-shot recorded the durable
        // bond-satisfied marker (a later daemon start never auto-re-bonds a
        // bond this one-shot placed).
        assert!(
            state
                .bond_satisfied_observed(&[0xbbu8; 32])
                .expect("read marker"),
            "the one-shot recorded the durable bond-satisfied marker"
        );
    }

    #[test]
    fn bond_amount_floor_refuses_below_min_provider_stake() {
        // Required test 4's CLI half: an explicit --amount below the
        // minimum is refused, never silently clamped; the configured amount
        // goes through resolve_bond_amount's same refusal.
        let config = AgentConfig::default();
        assert_eq!(
            bond_amount_for(&config, Some(agent_chain::bond::MIN_PROVIDER_STAKE))
                .expect("at the minimum is accepted"),
            agent_chain::bond::MIN_PROVIDER_STAKE
        );
        let error = bond_amount_for(&config, Some(agent_chain::bond::MIN_PROVIDER_STAKE - 1))
            .expect_err("below the minimum must refuse");
        assert!(
            error.to_string().contains("MinProviderStake"),
            "the refusal must name the rule: {error}"
        );
        // A below-minimum CONFIGURED amount refuses the same way (None =
        // the MinProviderStake default resolves cleanly).
        assert_eq!(
            bond_amount_for(&config, None).expect("the default resolves"),
            agent_chain::bond::MIN_PROVIDER_STAKE
        );
        let mut configured = config.clone();
        configured.chain.bond_amount = Some(500);
        assert!(bond_amount_for(&configured, None).is_err());
    }

    #[test]
    fn activation_bond_precondition_detection_is_code_and_message_bound() {
        // Rule 4's wire signal: FailedPrecondition naming the bond. Any
        // other code, or a FailedPrecondition that does not name the bond,
        // degrades to the pre-amendment behaviour (fail loudly), never to a
        // wrong bond.
        let bond = tonic::Status::failed_precondition(
            "provider activation requires a self-service on-chain bond (ADR-036); registration \
             is recorded, bond the provider then retry",
        );
        assert!(is_activation_bond_precondition(&bond));
        let unavailable = tonic::Status::unavailable("provider registration is not finalized");
        assert!(!is_activation_bond_precondition(&unavailable));
        let other_precondition = tonic::Status::failed_precondition("provider is not active");
        assert!(!is_activation_bond_precondition(&other_precondition));
        let internal = tonic::Status::internal("bond machinery exploded");
        assert!(
            !is_activation_bond_precondition(&internal),
            "code must match too"
        );
    }
}

#[cfg(test)]
mod secret_sync_start_tests {
    use super::claim_secret_sync_start;

    #[test]
    fn the_sync_pass_starts_at_most_once_per_process() {
        // Only this test claims the start, so the first claim succeeds and the second is refused.
        assert!(claim_secret_sync_start());
        assert!(!claim_secret_sync_start());
    }
}

#[cfg(test)]
mod bond_state_access_tests {
    use super::*;

    #[test]
    fn a_state_held_by_a_running_agent_is_named_and_does_not_refuse_the_bond() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state");
        // The running Agent keeps its handle for its whole life.
        let _agent = LocalState::open_bounded(&path).expect("the running Agent's handle");
        let access = open_bond_state_access(&path);
        assert!(
            matches!(access, BondStateAccess::HeldByAgent),
            "a lock held by the Agent must not be an error"
        );
        let verify = bond_marker_notice(agent_core::ChainMode::Verify, &access)
            .expect("a notice when the marker is not written here");
        assert!(verify.contains("the bond is placed"), "{verify}");
        assert!(verify.contains("next auto-bond tick"), "{verify}");
        assert!(verify.contains("Do not release"), "{verify}");
        let pull = bond_marker_notice(agent_core::ChainMode::Pull, &access).expect("a notice");
        assert!(pull.contains("next auto-bond tick"), "{pull}");
        let off = bond_marker_notice(agent_core::ChainMode::Off, &access).expect("a notice");
        assert!(off.contains("off mode"), "{off}");
        assert!(off.contains("places the bond again"), "{off}");
    }

    #[test]
    fn a_state_that_cannot_be_opened_is_named_and_does_not_refuse_the_bond() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("not-a-directory");
        std::fs::write(&path, b"x").expect("write");
        let access = open_bond_state_access(&path);
        assert!(
            matches!(access, BondStateAccess::Unavailable(_)),
            "an unopenable state is named, not a refusal"
        );
        let notice = bond_marker_notice(agent_core::ChainMode::Pull, &access).expect("a notice");
        assert!(notice.contains("could not record"), "{notice}");
    }

    #[test]
    fn an_open_state_writes_the_marker_here_and_has_no_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state");
        let access = open_bond_state_access(&path);
        assert!(matches!(access, BondStateAccess::Writer(_)));
        assert!(bond_marker_notice(agent_core::ChainMode::Off, &access).is_none());
    }
}

#[cfg(test)]
mod replica_certificate_checks {
    use super::{chown_right_missing_in, ensure_certificate_account, resolve_issued_at};

    #[test]
    fn only_the_providers_own_account_is_accepted() {
        // QG45
        assert!(ensure_certificate_account([1; 32], [1; 32]).is_ok());
        assert!(ensure_certificate_account([1; 32], [2; 32]).is_err());
    }

    #[test]
    fn issued_at_defaults_to_now_and_refuses_the_future() {
        // QG46
        assert_eq!(resolve_issued_at(None, 1_000).unwrap(), 1_000);
        assert_eq!(resolve_issued_at(Some(1_300), 1_000).unwrap(), 1_300);
        assert!(resolve_issued_at(Some(1_301), 1_000).is_err());
        assert!(resolve_issued_at(Some(1_000 + 365 * 24 * 3600), 1_000).is_err());
    }

    #[test]
    fn a_chown_right_that_cannot_be_read_is_refused_by_name() {
        let root = "Name:\tagent\nCapEff:\t00000000000000ff\n";
        let none = "Name:\tagent\nCapEff:\t0000000000000000\n";
        // no status file at all: refused, not assumed
        assert!(chown_right_missing_in(None).is_some_and(|why| why.contains("cannot read")));
        // no CapEff line, or a value that is not hex: refused, not assumed
        assert!(chown_right_missing_in(Some("Name:\tagent\n"))
            .is_some_and(|why| why.contains("cannot read")));
        assert!(chown_right_missing_in(Some("CapEff:\tnot-hex\n"))
            .is_some_and(|why| why.contains("cannot read")));
        // a readable set without CAP_CHOWN is refused for that reason
        assert!(
            chown_right_missing_in(Some(none)).is_some_and(|why| why.contains("lacks CAP_CHOWN"))
        );
        // a readable set with CAP_CHOWN passes
        assert_eq!(chown_right_missing_in(Some(root)), None);
    }
}

/// `Some(reason)` when this process has neither root nor CAP_CHOWN in its effective set, or when
/// its capabilities cannot be read: an unknown right is refused, not assumed.
fn missing_chown_right() -> Option<&'static str> {
    chown_right_missing_in(std::fs::read_to_string("/proc/self/status").ok().as_deref())
}

/// The check on the text of `/proc/self/status`; `None` when the file could not be read.
fn chown_right_missing_in(status: Option<&str>) -> Option<&'static str> {
    const UNREADABLE: &str = "cannot read its capabilities (/proc/self/status), so it cannot show CAP_CHOWN: it cannot hand a database's server key to the image's user";
    let Some(status) = status else {
        return Some(UNREADABLE);
    };
    let Some(cap_eff) = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
    else {
        return Some(UNREADABLE);
    };
    const CAP_CHOWN: u64 = 1 << 0;
    if cap_eff & CAP_CHOWN == 0 {
        Some("lacks CAP_CHOWN (run it as root, or grant CAP_CHOWN): it cannot hand a database's server key to the image's user")
    } else {
        None
    }
}

/// The security-group step of a managed database start: the tenant's groups, then Running (agent-pgdb
/// `started`, executor `managed_started`).
struct TenantGroupsHook(
    Arc<DockerExecutor>,
    Option<Arc<agent_chain::submit::ConfirmationSubmitter>>,
);

#[async_trait::async_trait]
impl agent_pgdb::started::StartedHook for TenantGroupsHook {
    async fn starting(&self, container_id: &str) -> Result<(), String> {
        self.0.owe_managed_groups(container_id).await.map(|_| ())
    }
    async fn started(&self, container_id: &str) -> Result<(), String> {
        let lease_id = self.0.managed_started(container_id).await?;
        // ADR-058 Amendment 7: the first successful start confirms the lease. The submitter dedupes
        // in flight and the chain refuses a second confirmation, so a later start only repeats a no-op.
        if let (Some(submitter), Ok(lease)) = (self.1.as_ref(), lease_id.parse::<u64>()) {
            submitter.enqueue(lease);
        }
        Ok(())
    }
}

/// The database admission the delivery uses when managed databases are on (see the switch above). It reads
/// the chain through the Agent's verifier, takes the same policy and limits as the executor, and holds the
/// executor's operation lock for the database gate.
#[allow(clippy::too_many_arguments)] // the admission takes the Agent's handles, one each
async fn managed_database_admission(
    operations: Arc<tokio::sync::Mutex<()>>,
    executor: Arc<DockerExecutor>,
    settings: &agent_core::ExecutorSettings,
    verifier: &Arc<dyn agent_chain::verifier::ChainVerifier>,
    local_state: &Arc<LocalState>,
    account: [u8; 32],
    pause_gate: agent_core::gate::Gate,
    board: Arc<agent_pgdb::epoch_source::EpochBoard>,
    confirmations: Option<Arc<agent_chain::submit::ConfirmationSubmitter>>,
) -> Result<Arc<dyn agent_api::specdelivery::DatabaseAdmission>> {
    // a database's server key goes to the image's user, which needs chown: root or CAP_CHOWN.
    // Checked here, so a missing right is named at start, not at the first database.
    if let Some(missing) = missing_chown_right() {
        anyhow::bail!("managed databases are on, but this Agent {missing}");
    }
    // ADR-058: the switch stays on only with every prerequisite present; otherwise the Agent refuses
    // to start and names what is missing, so databases are never on half-configured.
    let missing = database_prerequisites_missing(&settings.secrets_dir).await;
    if !missing.is_empty() {
        warn!(
            "managed databases are on, but {} missing: new databases are refused until it is back",
            missing.join(", ")
        );
    }
    let gate = Arc::new(agent_pgdb::epoch_source::PrerequisiteGate::new(missing));
    let genesis = verifier.signing_genesis_hash().await.map_err(|error| {
        anyhow::anyhow!("managed databases need the chain's genesis hash: {error}")
    })?;
    // The same pause gate as the Agent's, so a snapshot's pause stops a database start too,
    // and the same probe image as the Agent's own engine.
    let engine = agent_executor::BollardEngine::connect_with_gate(pause_gate)
        .map_err(|error| anyhow::anyhow!("connect to Docker for managed databases: {error}"))?
        .with_probe_image(settings.isolation_probe_image.clone());
    // the Agent's start: a setup container a crashed Agent left is stopped, confirmed and removed.
    // A refusal is logged and the start goes on: the database it belonged to stays refused.
    match agent_pgdb::setup_cleanup::clear_unfinished_setups(&engine, local_state.as_ref()).await {
        Ok(removed) if !removed.is_empty() => {
            info!(
                count = removed.len(),
                "removed setup containers a crashed Agent left"
            )
        }
        Ok(_) => {}
        Err(error) => warn!(%error, "leftover database setup containers were not cleared"),
    }
    let policy = agent_executor::TenantNetworkPolicy::from_settings(settings).map_err(|error| {
        anyhow::anyhow!("the tenant network policy for managed databases: {error}")
    })?;
    let chain: Arc<dyn agent_pgdb::epoch_source::EpochChain> = Arc::new(
        agent_pgdb::epoch_source::VerifierChain(Arc::clone(verifier)),
    );
    const MIB: i64 = 1024 * 1024;
    // Every start of a managed database goes through the tenant's groups (fail closed: the hook is set).
    let engine = agent_pgdb::started::GuardedEngine::new(
        Arc::new(engine),
        Some(Arc::new(TenantGroupsHook(executor, confirmations))),
    );
    let admission = Arc::new(agent_pgdb::epoch_source::PgDatabaseAdmission {
        engine: Arc::new(engine),
        store: agent_executor::SecretStore::new(settings.secrets_dir.clone()),
        chain: Some(chain),
        genesis,
        board,
        operations,
        // The writer the chain reads is "0x" and lowercase hex (agent-pgdb epoch_source.rs); `me` must match it.
        me: format!(
            "0x{}",
            account
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ),
        enabled: true,
        container_bytes: settings.max_container_disk_mb * MIB,
        max_staleness_ms: 60_000,
        policy: Arc::new(policy),
        state: Arc::clone(local_state),
        max_workloads: settings.max_workloads,
        // At most one volume's worth of the cap for each workload slot; a volume beyond it is refused.
        disk_capacity_bytes: settings.max_volume_disk_mb * MIB * settings.max_workloads as i64,
        lease_chain: Some(Arc::clone(verifier)),
    });
    // The check is repeated, so new databases open by themselves once what is missing is back.
    // Started after every step that can fail: this function is tried again, and one loop is enough.
    {
        let gate = Arc::clone(&gate);
        let secrets_dir = settings.secrets_dir.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let missing = database_prerequisites_missing(&secrets_dir).await;
                match gate.update(missing) {
                    Some(agent_pgdb::epoch_source::GateChange::Closed(names)) => warn!(
                        "new managed databases are refused: {} missing",
                        names.join(", ")
                    ),
                    Some(agent_pgdb::epoch_source::GateChange::Opened) => {
                        info!("new managed databases are accepted again")
                    }
                    None => {}
                }
            }
        });
    }
    // DP50: the write fence and the start loop are separate tasks, so a slow or silent chain read in the start
    // pass cannot delay the fence. The fence publishes its state after each pass; the start pass reads a copy
    // and, before any start, the fence's own record under the operation lock (A), which is authoritative.
    let origin = std::time::Instant::now();
    let fence_state = Arc::new(tokio::sync::Mutex::new(
        agent_pgdb::caller::GateMemory::new(),
    ));
    {
        let fence_admission = Arc::clone(&admission);
        let fence_state = Arc::clone(&fence_state);
        tokio::spawn(async move {
            let mut memory = agent_pgdb::caller::GateMemory::new();
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                // read by the gate after each database's lock, not before the wait for it (DP37).
                let clock = || origin.elapsed().as_millis() as u64;
                match fence_admission.gate_pass(&mut memory, &clock).await {
                    Ok(pass) => {
                        for id in &pass.stopped {
                            warn!(workload = %id, "the write gate stopped a managed database: its fence refuses writes");
                        }
                        for id in &pass.restarted {
                            info!(workload = %id, "the write gate started a managed database again");
                        }
                    }
                    Err(error) => warn!(%error, "the write gate pass failed; the next one runs"),
                }
                *fence_state.lock().await = memory.clone();
            }
        });
    }
    {
        let start_admission = Arc::clone(&admission);
        tokio::spawn(async move {
            let mut start_memory = agent_pgdb::epoch_source::StartMemory::new();
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let fence_copy = fence_state.lock().await.clone();
                // The start loop: restarts a database whose container stopped on its own, after the
                // fence record, the fence and the lease check on the finalized chain.
                let pass = start_admission
                    .start_pass(&mut start_memory, &fence_copy, origin)
                    .await;
                for id in &pass.started {
                    info!(workload = %id, "the start loop started a managed database again");
                }
                for (id, reason) in &pass.refused {
                    warn!(workload = %id, %reason, "the start loop started nothing");
                }
            }
        });
    }
    Ok(Arc::new(agent_pgdb::epoch_source::GatedAdmission {
        inner: admission,
        gate,
    }))
}

#[cfg(test)]
mod image_layers_room_settings_tests {
    use super::*;

    #[test]
    fn the_unpacked_cap_is_ten_gib_unless_the_provider_sets_it() {
        // The variable is read on each call; the test only asserts the default when it is unset.
        if std::env::var("OPENINFRA_AGENT_IMAGE_UNPACKED_BYTES").is_err() {
            assert_eq!(image_layers_unpacked_bytes(), 10 * 1024 * 1024 * 1024);
        }
    }
}

/// The chain wait and the refusal that ends a join, tested without a chain.
#[cfg(test)]
mod join_chain_wait {
    use super::*;

    #[tokio::test]
    async fn a_chain_that_is_still_syncing_is_waited_for_on_the_same_probe() {
        let calls = std::cell::Cell::new(0u32);
        let result = wait_until_ready(
            || {
                let attempt = calls.get() + 1;
                calls.set(attempt);
                async move {
                    if attempt <= 3 {
                        Err("not synced")
                    } else {
                        Ok(())
                    }
                }
            },
            Duration::from_secs(5),
            Duration::from_millis(1),
            |_: &&str| None,
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(
            calls.get(),
            4,
            "one probe per attempt, the same wait throughout"
        );
    }

    #[tokio::test]
    async fn a_chain_that_never_gets_ready_ends_the_wait_within_its_bound() {
        let calls = std::cell::Cell::new(0u32);
        let result = wait_until_ready(
            || {
                calls.set(calls.get() + 1);
                async { Err::<(), _>("still behind") }
            },
            Duration::ZERO,
            Duration::from_millis(1),
            |_: &&str| None,
        )
        .await;
        let error = result.expect_err("a chain that never syncs must end the wait");
        assert!(error.to_string().contains("still behind"));
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn a_refusal_keeps_its_own_words_and_is_found_again() {
        let error: anyhow::Error = JoinRefusal("another chain".to_string()).into();
        assert!(error.downcast_ref::<JoinRefusal>().is_some());
        assert_eq!(error.to_string(), "another chain");
    }
}

/// The join message is checked against the vectors the Control Plane wrote (formats §5), not against itself.
#[cfg(test)]
mod a3_formats_vectors {
    use super::*;

    const VECTORS: &str = include_str!("../../../../control-plane/testdata/a3-formats.json");

    fn bytes_of(value: &serde_json::Value) -> Vec<u8> {
        hex::decode(value.as_str().expect("hex string")).expect("valid hex")
    }

    #[test]
    fn the_join_message_matches_the_control_plane_vectors() {
        let file: serde_json::Value = serde_json::from_str(VECTORS).expect("vectors parse");
        assert_eq!(
            file["join_domain"].as_str().unwrap(),
            hex::encode(JOIN_DOMAIN)
        );
        assert_eq!(
            file["composite_context"].as_str().unwrap(),
            JOIN_COMPOSITE_CONTEXT
        );
        assert_eq!(
            file["bound_composite_context"].as_str().unwrap(),
            JOIN_BOUND_COMPOSITE_CONTEXT
        );
        let joins = file["joins"].as_array().expect("joins");
        assert!(!joins.is_empty());
        for vector in joins {
            let genesis: [u8; 32] = bytes_of(&vector["chain_genesis"]).try_into().unwrap();
            let account: [u8; 32] = bytes_of(&vector["account"]).try_into().unwrap();
            let key: [u8; 32] = bytes_of(&vector["public_key"]).try_into().unwrap();
            let nonce = bytes_of(&vector["challenge_nonce"]);
            let composite = bytes_of(&vector["composite_public_key"]);
            let tls = bytes_of(&vector["tls_public_key"]);
            let endpoint = vector["agent_endpoint"].as_str().unwrap();
            let rotations = vector["rotations"].as_u64().unwrap();
            assert_eq!(
                vector["join_version"].as_u64().unwrap(),
                JOIN_VERSION as u64
            );
            let got = join_message_v2(JoinMessageFields {
                genesis: &genesis,
                nonce: &nonce,
                account: &account,
                public_key: &key,
                rotations,
                composite_public_key: &composite,
                tls_public_key: &tls,
                agent_endpoint: endpoint,
            })
            .expect("message");
            assert_eq!(
                hex::encode(&got),
                vector["signed_message"].as_str().unwrap(),
                "{}",
                vector["name"]
            );
            assert_eq!(got.len(), JOIN_DOMAIN.len() + 7 * 32 + 12);
        }
    }

    #[test]
    fn a_challenge_nonce_that_is_not_32_bytes_is_refused_before_signing() {
        let genesis = [0x11; 32];
        let account = [0x33; 32];
        for length in [0usize, 31, 33] {
            let nonce = vec![0x22; length];
            let refused = join_message_v2(JoinMessageFields {
                genesis: &genesis,
                nonce: &nonce,
                account: &account,
                public_key: &account,
                rotations: 0,
                composite_public_key: &[],
                tls_public_key: &[],
                agent_endpoint: "",
            });
            assert!(refused.is_err(), "a {length}-byte nonce was signed");
        }
    }

    #[test]
    fn an_absent_tls_key_signs_as_zeros() {
        let genesis = [0x11; 32];
        let account = [0x33; 32];
        let nonce = [0x22; 32];
        let fields = |tls: &'static [u8]| JoinMessageFields {
            genesis: &genesis,
            nonce: &nonce,
            account: &account,
            public_key: &account,
            rotations: 0,
            composite_public_key: &[],
            tls_public_key: tls,
            agent_endpoint: "",
        };
        let absent = join_message_v2(fields(&[])).unwrap();
        let zeros = join_message_v2(fields(&[0; 32])).unwrap();
        assert_eq!(absent, zeros);
    }
}

#[cfg(test)]
mod join_chain_clock {
    use super::check_chain_clock;

    const NOW_MS: u64 = 1_800_000_000_000;

    #[test]
    fn a_head_in_step_with_the_clock_passes() {
        assert!(check_chain_clock(NOW_MS, NOW_MS).is_ok());
        assert!(
            check_chain_clock(NOW_MS + 10_000, NOW_MS).is_ok(),
            "a head ahead of this clock is not behind it"
        );
    }

    #[test]
    fn a_head_just_inside_the_lag_passes() {
        assert!(check_chain_clock(NOW_MS - 299_000, NOW_MS).is_ok());
    }

    #[test]
    fn a_head_further_behind_than_the_lag_is_not_caught_up() {
        let error = check_chain_clock(NOW_MS - 301_000, NOW_MS)
            .unwrap_err()
            .to_string();
        assert!(error.contains("still catching up"), "{error}");
    }

    #[test]
    fn a_client_at_genesis_is_not_caught_up() {
        // Timestamp::Now is 0 at genesis: the client that is "ready" at block 0 must not pass.
        assert!(check_chain_clock(0, NOW_MS).is_err());
    }
}

#[cfg(test)]
mod join_answer {
    use super::store_join_answer;
    use sha2::{Digest, Sha256};

    fn config_file(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let path = dir.path().join("config.yaml");
        super::persist_config_at(&path, &super::AgentConfig::default()).unwrap();
        path
    }

    fn provider_id(account: &[u8; 32]) -> String {
        hex::encode(Sha256::digest(account))
    }

    fn certificate_for(key: &super::pki::FreshKeypair, name: &str) -> String {
        super::pki::certificate_naming(key, name)
    }

    #[test]
    fn a_wrong_provider_id_leaves_config_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = config_file(&dir);
        let before = std::fs::read_to_string(&path).unwrap();
        let account = [7u8; 32];
        let tls = [9u8; 32];
        let error = store_join_answer(&path, &account, &tls, &"ab".repeat(32), "", false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("nothing was stored"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn the_right_id_is_written_without_a_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let path = config_file(&dir);
        let account = [7u8; 32];
        let id = provider_id(&account);
        store_join_answer(&path, &account, &[9u8; 32], &id, "", true).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.contains(&format!("id: {id}")), "{written}");
    }

    #[test]
    fn a_certificate_for_another_key_or_name_is_not_stored() {
        let dir = tempfile::tempdir().unwrap();
        let account = [7u8; 32];
        let id = provider_id(&account);
        let own = super::pki::generate_leaf_keypair().unwrap();
        let other = super::pki::generate_leaf_keypair().unwrap();

        let wrong_name = certificate_for(&own, "not-this-provider");
        let path = config_file(&dir);
        let before = std::fs::read_to_string(&path).unwrap();
        assert!(
            store_join_answer(&path, &account, &own.public_key_raw, &id, &wrong_name, true)
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        let wrong_key = certificate_for(&other, &id);
        assert!(
            store_join_answer(&path, &account, &own.public_key_raw, &id, &wrong_key, true).is_err()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        let right = certificate_for(&own, &id);
        store_join_answer(&path, &account, &own.public_key_raw, &id, &right, true).unwrap();
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains(&format!("id: {id}")));
    }
}

#[cfg(test)]
mod join_chain_refusals {
    use super::{chain_refusal, wait_until_ready, JoinRefusal};
    use agent_chain::verifier::ReadinessRefusal;
    use agent_chain::ChainError;
    use std::time::Duration;

    fn readiness(refusal: ReadinessRefusal) -> anyhow::Error {
        anyhow::Error::from(ChainError::Readiness(refusal))
    }

    #[test]
    fn a_runtime_or_eclipse_refusal_ends_the_join_and_a_sync_gap_is_waited_for() {
        assert!(
            chain_refusal(&readiness(ReadinessRefusal::SpecVersionMismatch {
                expected: 1,
                actual: 2,
            }))
            .is_some()
        );
        assert!(
            chain_refusal(&readiness(ReadinessRefusal::TransactionVersionMismatch {
                expected: 1,
                actual: 2,
            }))
            .is_some()
        );
        assert!(chain_refusal(&readiness(ReadinessRefusal::EclipseRisk {
            boot_peers: 1,
            minimum: 2,
            pinned: false,
        }))
        .is_some());
        assert!(chain_refusal(&readiness(ReadinessRefusal::NoFinalizedHead)).is_none());
        assert!(
            chain_refusal(&readiness(ReadinessRefusal::FinalityLag { lag: 9, max: 3 })).is_none()
        );
    }

    #[tokio::test]
    async fn a_refusal_stops_the_wait_at_its_first_probe() {
        let calls = std::cell::Cell::new(0u32);
        let result = wait_until_ready(
            || {
                calls.set(calls.get() + 1);
                async {
                    Err::<(), _>(readiness(ReadinessRefusal::SpecVersionMismatch {
                        expected: 1,
                        actual: 2,
                    }))
                }
            },
            Duration::from_secs(600),
            Duration::from_millis(1),
            chain_refusal,
        )
        .await;
        let error = result.expect_err("a refusal ends the wait");
        assert!(error.downcast_ref::<JoinRefusal>().is_some(), "{error}");
        assert_eq!(calls.get(), 1, "a refusal is never waited out");
    }
}

#[cfg(test)]
mod join_probe_order {
    use super::{chain_refusal, is_passing_join_fault, join_probe, wait_until_ready, JoinRefusal};
    use agent_chain::verifier::ReadinessRefusal;
    use agent_chain::ChainError;
    use anyhow::{anyhow, Result};
    use std::cell::Cell;
    use std::time::Duration;

    fn mismatch() -> anyhow::Error {
        anyhow::Error::from(ChainError::Readiness(
            ReadinessRefusal::SpecVersionMismatch {
                expected: 1,
                actual: 2,
            },
        ))
    }

    /// Runs the join's wait with one scripted probe per call: `script(n)` gives (the head's clock is current, the readiness
    /// passes) for the n-th call. The readiness is only reached once the clock is current.
    async fn run(script: impl Fn(u32) -> (bool, bool)) -> (Result<()>, u32) {
        let calls = Cell::new(0u32);
        let result = wait_until_ready(
            || {
                let n = calls.get();
                calls.set(n + 1);
                let (clock_current, readiness_passes) = script(n);
                join_probe(
                    async move {
                        if clock_current {
                            Ok(())
                        } else {
                            Err(anyhow!("the finalized head is 400 s behind this clock"))
                        }
                    },
                    async move {
                        if readiness_passes {
                            Ok(())
                        } else {
                            Err(mismatch())
                        }
                    },
                )
            },
            Duration::from_secs(5),
            Duration::from_millis(1),
            chain_refusal,
        )
        .await;
        (result, calls.get())
    }

    #[tokio::test]
    async fn an_old_version_behind_the_clock_is_waited_for_and_the_same_client_joins() {
        // First probe: the head is still behind, so the old version it shows is not read as final.
        let (result, calls) = run(|n| if n == 0 { (false, false) } else { (true, true) }).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(calls, 2);
    }

    #[tokio::test]
    async fn a_wrong_version_at_a_current_head_ends_the_join_at_once() {
        let (result, calls) = run(|_| (true, false)).await;
        let error = result.expect_err("a wrong version at a current head is final");
        assert!(error.downcast_ref::<JoinRefusal>().is_some(), "{error}");
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn a_wrong_version_is_final_only_once_the_clock_has_passed() {
        let (result, calls) = run(|n| {
            if n == 0 {
                (false, false)
            } else {
                (true, false)
            }
        })
        .await;
        let error = result.expect_err("the second probe's clock passed, so the version is final");
        assert!(error.downcast_ref::<JoinRefusal>().is_some(), "{error}");
        assert_eq!(calls, 2);
    }

    #[test]
    fn an_automatic_join_stops_at_every_operator_step_and_submits_nothing() {
        use super::stop_at_operator_step;
        let status = tonic::Status::new(tonic::Code::FailedPrecondition, "precondition");
        // Each operator step, asked of the automatic join, stops it with the step named.
        for step in ["registration", "verification", "bond", "activation"] {
            let error = stop_at_operator_step(true, step, &status)
                .expect_err("an automatic join must not run the step");
            assert!(error.to_string().contains(step), "{error}");
        }
        // The operator's own join is not stopped.
        for step in ["registration", "verification", "bond", "activation"] {
            assert!(
                stop_at_operator_step(false, step, &status).is_ok(),
                "{step}"
            );
        }
    }

    // The stored leaf is checked only where it is used: never by --dev, never with TLS_CERT_FILE set.
    #[test]
    fn the_stored_leaf_is_used_only_by_an_enrolling_agent() {
        assert!(crate::stored_leaf_is_used(false, false));
        assert!(!crate::stored_leaf_is_used(true, false));
        assert!(!crate::stored_leaf_is_used(false, true));
        assert!(!crate::stored_leaf_is_used(true, true));
    }

    // A rotation with a Control Plane needs pull or verify mode; without one, any mode.
    #[test]
    fn rotate_key_with_a_control_plane_needs_pull_or_verify() {
        use agent_core::ChainMode;
        assert!(!crate::rotation_allowed_with_control_plane(
            true,
            ChainMode::Off
        ));
        assert!(crate::rotation_allowed_with_control_plane(
            true,
            ChainMode::Pull
        ));
        assert!(crate::rotation_allowed_with_control_plane(
            true,
            ChainMode::Verify
        ));
        assert!(crate::rotation_allowed_with_control_plane(
            false,
            ChainMode::Off
        ));
    }

    // An expired leaf asks for a join again too, though no trailer can come back for it.
    #[test]
    fn an_expired_own_leaf_asks_to_join_again() {
        assert!(super::asks_to_join_again(&anyhow::Error::new(
            super::LeafExpired
        )));
    }

    #[test]
    fn a_join_again_refusal_is_recognised_only_by_its_trailer() {
        use super::{asks_to_join_again, JOIN_AGAIN_TRAILER, JOIN_AGAIN_VALUE};
        let mut refused = tonic::Status::new(tonic::Code::Unauthenticated, "must join again");
        refused
            .metadata_mut()
            .insert(JOIN_AGAIN_TRAILER, JOIN_AGAIN_VALUE.parse().unwrap());
        assert!(asks_to_join_again(&anyhow::Error::new(refused)));

        // The same code without the trailer is a refusal the Agent does not act on.
        let plain = tonic::Status::new(tonic::Code::Unauthenticated, "must join again");
        assert!(!asks_to_join_again(&anyhow::Error::new(plain)));

        // Another trailer value, and a non-gRPC error, are not a join-again request.
        let mut other = tonic::Status::new(tonic::Code::Unauthenticated, "x");
        other
            .metadata_mut()
            .insert(JOIN_AGAIN_TRAILER, "try-later".parse().unwrap());
        assert!(!asks_to_join_again(&anyhow::Error::new(other)));
        assert!(!asks_to_join_again(&anyhow::anyhow!("connection reset")));
    }

    fn join_again_refusal(message: &str) -> anyhow::Error {
        use super::{JOIN_AGAIN_TRAILER, JOIN_AGAIN_VALUE};
        let mut status = tonic::Status::new(tonic::Code::Unauthenticated, message.to_string());
        status
            .metadata_mut()
            .insert(JOIN_AGAIN_TRAILER, JOIN_AGAIN_VALUE.parse().unwrap());
        anyhow::Error::new(status)
    }

    #[test]
    fn a_static_identity_refused_before_a_rotation_is_not_joined_again() {
        use super::{rejoin_action, RejoinAction};
        let refusal = join_again_refusal("this certificate was issued before a key rotation");
        assert_eq!(
            rejoin_action(true, &refusal),
            RejoinAction::RefuseStaticIdentity
        );
    }

    #[test]
    fn the_advice_names_the_certificate_the_agent_really_presents() {
        use super::{control_plane_client_identity, static_identity_advice};
        let dir = tempfile::tempdir().unwrap();
        let state = super::LocalState::open(dir.path().join("state")).unwrap();
        assert!(control_plane_client_identity(&state, None)
            .unwrap()
            .is_none());
        assert!(static_identity_advice(&state, None)
            .contains("presents the certificate of TLS_CERT_FILE,"));
        state
            .store_leaf_certificate_of(
                None,
                &super::LeafCertificate {
                    private_key_pem: "key".to_string(),
                    certificate_pem: "certificate".to_string(),
                    serial: "1".to_string(),
                    expires_at_unix: 1,
                },
            )
            .unwrap();
        assert!(control_plane_client_identity(&state, None)
            .unwrap()
            .is_some());
        assert!(static_identity_advice(&state, None).contains("not the one of TLS_CERT_FILE"));
    }

    #[test]
    fn a_stored_identity_refused_before_a_rotation_still_joins_again() {
        use super::{rejoin_action, RejoinAction};
        let refusal = join_again_refusal("this certificate was issued before a key rotation");
        assert_eq!(rejoin_action(false, &refusal), RejoinAction::JoinAgain);
    }

    #[test]
    fn a_static_identity_refused_for_another_reason_keeps_the_join_again_path() {
        use super::{rejoin_action, RejoinAction};
        let refusal = join_again_refusal("this certificate is not on record for its provider");
        assert_eq!(rejoin_action(true, &refusal), RejoinAction::JoinAgain);
    }

    #[test]
    fn a_transport_fault_asks_for_nothing_on_either_identity() {
        use super::{rejoin_action, RejoinAction};
        let fault = anyhow::anyhow!("connection reset");
        assert_eq!(rejoin_action(true, &fault), RejoinAction::None);
        assert_eq!(rejoin_action(false, &fault), RejoinAction::None);
    }

    #[test]
    fn the_refusal_text_must_match_as_well_as_the_trailer() {
        use super::refused_before_rotation;
        let mut untagged = tonic::Status::new(
            tonic::Code::Unauthenticated,
            "this certificate was issued before a key rotation".to_string(),
        );
        assert!(!refused_before_rotation(&anyhow::Error::new(
            untagged.clone()
        )));
        untagged
            .metadata_mut()
            .insert(super::JOIN_AGAIN_TRAILER, "try-later".parse().unwrap());
        assert!(!refused_before_rotation(&anyhow::Error::new(untagged)));
    }

    #[test]
    fn the_rejoin_wait_doubles_with_jitter_and_stops_at_ten_minutes() {
        use super::rejoin_delay;
        use std::time::Duration;
        // The whole wait is at the ceiling; jitter 0 takes half of it.
        assert_eq!(rejoin_delay(0, 1.0), Duration::from_secs(5));
        assert_eq!(rejoin_delay(0, 0.0), Duration::from_millis(2_500));
        assert_eq!(rejoin_delay(1, 1.0), Duration::from_secs(10));
        assert_eq!(rejoin_delay(3, 1.0), Duration::from_secs(40));
        // The ceiling never exceeds ten minutes, however many joins failed.
        assert_eq!(rejoin_delay(7, 1.0), Duration::from_secs(600));
        assert_eq!(rejoin_delay(u32::MAX, 1.0), Duration::from_secs(600));
        // Out-of-range jitter is clamped, so the wait stays in its band.
        assert_eq!(rejoin_delay(2, 5.0), Duration::from_secs(20));
        assert_eq!(rejoin_delay(2, -1.0), Duration::from_secs(10));
    }

    #[test]
    fn only_the_control_planes_try_again_answers_are_retried() {
        for code in [
            tonic::Code::Unavailable,
            tonic::Code::ResourceExhausted,
            tonic::Code::DeadlineExceeded,
            tonic::Code::Aborted,
            tonic::Code::Cancelled,
            tonic::Code::Unknown,
        ] {
            assert!(
                is_passing_join_fault(&tonic::Status::new(code, "try again")),
                "{code:?}"
            );
        }
        for code in [
            tonic::Code::InvalidArgument,
            tonic::Code::Unauthenticated,
            tonic::Code::PermissionDenied,
            tonic::Code::FailedPrecondition,
            tonic::Code::Internal,
        ] {
            assert!(
                !is_passing_join_fault(&tonic::Status::new(code, "final")),
                "{code:?}"
            );
        }
    }
}

/// set once the VM backend has started. An offer or a capability says VM-capable only with
/// the option on AND this set, so a provider whose backend has not come up says so.
pub static VM_BACKEND_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
mod database_hold_tests {
    use super::database_records_held;
    use agent_core::local_state::LocalState;

    /// ADR-058: a database whose lease has ended, with only its kept volume left, still counts as held,
    /// so its maintenance (and with it the erase clock) keeps running with the switch off.
    #[test]
    fn dp_a_kept_volume_after_the_lease_end_still_counts_as_held() {
        let dir = tempfile::tempdir().expect("dir");
        let state = LocalState::open(dir.path().join("state")).expect("state");
        assert!(
            !database_records_held(&state),
            "nothing held on a fresh Agent"
        );
        let id = "pgdb-00000000-0000-0000-0000-000000000001";
        state
            .end_database_retention(id, Some([7; 32]), true, 1_000_000)
            .expect("the retention is recorded");
        assert!(database_records_held(&state));
    }
}

#[cfg(test)]
mod missing_payment_tests {
    use super::{missing_payment_refusal, payment_status, AgentConfig};

    fn terms(ram: u64) -> agent_core::PaymentSettings {
        agent_core::PaymentSettings {
            min_price_cpu_core_second: 0,
            min_price_ram_mb_second: ram,
            min_price_storage_gb_second: 0,
            min_price_network_mb: 0,
            min_funded_secs: 3_600,
            metering_schema_version: 1,
        }
    }

    #[test]
    fn a_development_chain_may_run_without_a_price() {
        assert_eq!(missing_payment_refusal(None, Some(true)), None);
        assert_eq!(missing_payment_refusal(Some(&terms(0)), Some(true)), None);
    }

    #[test]
    fn a_real_network_refuses_to_start_without_a_price() {
        for payment in [None, Some(&terms(0))] {
            let message = missing_payment_refusal(payment, Some(false)).expect("refused");
            assert!(
                message.contains("this is not a development chain"),
                "{message}"
            );
            assert!(message.contains("min_price_cpu_core_second"), "{message}");
        }
        assert_eq!(missing_payment_refusal(Some(&terms(1)), Some(false)), None);
    }

    #[test]
    fn without_a_chain_spec_it_is_refused_too() {
        let message = missing_payment_refusal(None, None).expect("refused");
        assert!(message.contains("chain.chain_spec_path"), "{message}");
        assert_eq!(missing_payment_refusal(Some(&terms(1)), None), None);
    }

    #[test]
    fn doctor_does_not_say_ok_without_a_price() {
        let mut config = AgentConfig::default();
        config.chain.chain_mode = agent_core::ChainMode::Pull;
        for payment in [None, Some(terms(0))] {
            config.chain.payment = payment;
            let line = payment_status(Some(&config));
            assert!(line.starts_with("NOT CHECKED"), "{line}");
        }
        config.chain.payment = Some(terms(1));
        assert_eq!(payment_status(Some(&config)), "OK (chain_mode pull)");
    }
}

#[cfg(test)]
mod signing_config_read_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A join records its id in a config.yaml another account can write: refused, and nothing is written.
    #[test]
    fn recording_the_id_refuses_a_config_another_account_can_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        persist_config_at(&path, &AgentConfig::default()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        let before = fs::read_to_string(&path).unwrap();
        assert!(record_provider_id(&path, "provider-1").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    /// The same record on an owner-only config.yaml goes through.
    #[test]
    fn recording_the_id_writes_an_owner_only_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        persist_config_at(&path, &AgentConfig::default()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        record_provider_id(&path, "provider-1").unwrap();
        let config = parse_config(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(config.agent.id.as_deref(), Some("provider-1"));
    }
}
