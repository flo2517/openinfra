use serde::{Deserialize, Serialize};
use sled::transaction::{ConflictableTransactionError, TransactionError};
use sled::Transactional;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};
use thiserror::Error;

const HEARTBEAT_SEQUENCE_KEY: &[u8] = b"heartbeat_sequence";
// ADR-027 §3: the durably persisted, strictly increasing per-provider
// counter RenewCertificateRequest.nonce signs -- the renewal-specific
// sibling of HEARTBEAT_SEQUENCE_KEY, deliberately a separate counter (a
// renewal roughly once a day must not be starved by, or interfere with,
// the heartbeat sequence ticking every ~15s).
const RENEWAL_NONCE_KEY: &[u8] = b"renewal_nonce";
// ADR-027 §2/§3/§5: the Agent's current mTLS leaf identity -- its own
// freshly generated private key (never transmitted anywhere, per §5) and
// the Control-Plane-issued certificate for it. A single key, not a tree:
// there is exactly one leaf identity in use for new connections at a
// time; the ADR's overlap window is about already-open connections
// continuing on whatever certificate they authenticated with, not about
// this Agent process needing to remember more than one.
const LEAF_CERTIFICATE_KEY: &[u8] = b"leaf_certificate";

fn leaf_key(portal: Option<[u8; 32]>) -> Vec<u8> {
    let mut key = LEAF_CERTIFICATE_KEY.to_vec();
    if let Some(account) = portal {
        key.push(b':');
        key.extend_from_slice(&account);
    }
    key
}
// Owner directive 2026-12-09 (ADR-044 Amendment 1, PR #306): the durable
// "a bond satisfying MinProviderStake was observed at least once" marker.
// Its PRESENCE is the fact (the value is a placeholder) -- see
// LocalState::bond_satisfied_observed for the semantics and why the marker
// must survive restarts (sled, durable, like every other key here).
// Issue #331: the marker is keyed by the chain's GENESIS hash (prefix ++
// 32-byte genesis). `make dev-clean` wipes the chain but preserves
// `.openinfra-state/` (#330), so an unkeyed marker would carry from one chain
// onto the next and suppress auto-bond there. A marker recorded on genesis A
// is invisible on genesis B. The pre-#331 unkeyed key is never read: it does
// not say which chain it was observed on.
const BOND_SATISFIED_KEY_PREFIX: &[u8] = b"bond_satisfied_observed/genesis/";
// Pre-#331 unkeyed key. Read only by legacy_bond_satisfied_marker_present (#355).
const LEGACY_BOND_SATISFIED_KEY: &[u8] = b"bond_satisfied_observed";
const LEASE_INDEX_KEY_PREFIX: &[u8] = b"lease_index/genesis/";
const WORKLOAD_TREE: &str = "workloads-v1";
const EVENT_HEAD_TREE: &str = "event_heads";
const PENDING_ATTESTATION_TREE: &str = "pending_attestations";
/// A tenant volume the Agent has created and not yet given to its image's user (see `volume_owner`).
const VOLUME_OWNER_PENDING_TREE: &str = "volume_owner_pending";
/// ADR-039 Amendment 7: running workloads the Agent stopped at the end of their
/// term, whose signed STOPPED entry is not queued yet. Workload id -> lease id.
const TERM_END_TREE: &str = "term-ends-v2";
const TERM_OVER_TREE: &str = "terms-seen-over-v1";
const EVENT_OUTBOX_TREE: &str = "event_outbox";
const EVENT_REFUSED_TREE: &str = "event_refused";
const METERING_TREE: &str = "metering-cursors-v1";
const FUNCTION_TREE: &str = "functions-v1";
/// Final refusals of delivered functions, by lease. Kept until the lease ends (FN12).
const REFUSED_FUNCTION_TREE: &str = "refused-functions-v1";
/// ADR-051 §4: per-lease rotation binding (TSI public key and secret names),
/// written at deploy so a restarted Agent can still verify SecretUpdates.
const ROTATION_TREE: &str = "secret-rotation-bindings-v1";
// ADR-029 Amendment 1: the usage totals each lease has reached, which every
// statement carries.
const METERING_TOTALS_TREE: &str = "metering-totals-v1";
// ADR-029 Amendment 1: how often the Agent tried to close an escrow itself,
// per chain genesis and lease.
const CLOSING_TREE: &str = "closing-statements-v1";
/// Workloads that must never run again: their lease is being closed.
const RETIRED_TREE: &str = "retired-workloads-v1";
/// CP11: when each workload that is Running began its Running phase (Unix seconds), kept beside its record.
const RUNNING_SINCE_TREE: &str = "running-since-v1";
/// Workloads the Control Plane gave up on: no deployment may start them, not
/// even one that was waiting. Key = workload id, with or without a record.
const GIVEN_UP_TREE: &str = "given-up-workloads-v1";
const GIVEN_UP_LEASE_TREE: &str = "given-up-lease-workloads-v1";
const VOLUME_CONSUMER_TREE: &str = "volume_consumers";
const VOLUME_LIFETIME_TREE: &str = "volume-lifetime-v1";
const LEASE_CONSUMER_TREE: &str = "lease_consumers";
/// the key of the VM settings record in the database.
const VM_SETTINGS_KEY: &[u8] = b"vm_settings";

/// the VM settings a VM's uid, address and folder come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSettingsRecord {
    pub id_range: Option<String>,
    pub subnet: Option<String>,
    pub sockets_dir: String,
}
// ADR-029 Amendment 1: the Agent's own record of the release_payout calls it
// sent, so a restart neither re-sends one that may still land nor resets the
// fee budget. Keys are scoped to the chain's genesis.
const PAYOUT_TREE: &str = "payout-release-v1";
/// Leases whose records from before the genesis was recorded were proven to
/// belong to a chain. Keys are the chain's genesis, then the lease id.
const ADOPTED_TREE: &str = "adopted-leases-v1";
/// Workloads of another chain that were stopped with their data kept, and until
/// when (Unix seconds). Keys are workload ids.
const KEPT_TREE: &str = "kept-workloads-v1";
/// Workloads the operator agreed to stop, since their lease is another chain's.
/// Key = workload id; value = the genesis the Agent was on.
const CONFIRMED_TREE: &str = "stop-confirmed-v1";
/// What each verified workload's lease committed to, kept after the workload
/// has stopped. Key = workload id, `/`, lease id.
const COMMITMENT_TREE: &str = "lease-commitments-v1";
/// Records set aside only because the chain had no lease of their number.
/// Key = workload id; value = the chain the record named before.
const LEASE_MISSING_TREE: &str = "lease-missing-v1";
const RETENTION_TREE: &str = "database-volume-retention-v1";
/// a database whose container was ever created. Kept apart from the retention entries.
const CREATED_TREE: &str = "database-container-created-v1";
/// The mesh role of a container, from the signed spec at its deploy (ADR-058 Amendment 6, point 6). Key = workload id;
/// value = one byte (see `MeshRoleRecord`). A record without a value predates the role.
const MESH_ROLE_TREE: &str = "mesh-role-v1";
/// A managed database whose first start completed on this Agent. Key = workload id. Read from disk each pass,
/// so a restarted Agent keeps the flag and its server stays ready only if this record is there.
const DATABASE_STARTED_TREE: &str = "database-started-v1";
/// The Agent's own record of a database's setup. Key = workload id; value = one
/// phase byte (1 started, 2 complete), the genesis hash (32), the lease number (8, big-endian).
const DATABASE_SETUP_TREE: &str = "database-setup-v1";
/// Databases that ended with no tenant known and no retention entry: their volumes are kept, and each start says so.
const UNOWNED_TREE: &str = "database-volume-unowned-v1";
/// databases the write gate stopped (ADR-076). Key = workload id; the reason is kept apart
/// from a tenant's own stop, which is never in this tree.
const GATE_STOP_TREE: &str = "database-gate-stop-v1";
/// Workloads the Agent stopped because the host had lost its network isolation (ADR-079 Amendment 3). Key =
/// workload id. They are started again whatever status their container exited with.
const ISOLATION_STOP_TREE: &str = "isolation-stop-v1";
/// ADR-075 Amendment 2: which database holds a (tenant, group id) on this Agent. Key = tenant (32) ++
/// group id (32); value = the database's workload id.
const GROUP_CLAIM_TREE: &str = "database-group-claims-v1";

#[derive(Debug, Error)]
pub enum LocalStateError {
    #[error("the mesh role stored for workload {0} cannot be read")]
    CorruptMeshRole(String),
    #[error("a rotation binding is stored under a key that is not a lease id")]
    CorruptRotationKey,
    #[error("a different rotation binding is already stored for lease {0}")]
    RotationBindingConflict(String),
    #[error("the state directory {path} cannot be made private to its owner (0700): {error}")]
    PrivateDirectory { path: String, error: String },
    #[error("local state storage failed: {0}")]
    Storage(#[from] sled::Error),
    #[error("stored heartbeat sequence is corrupt")]
    CorruptSequence,
    #[error("a stored {0} account is not 32 bytes long: the record is damaged")]
    CorruptAccount(&'static str),
    #[error("heartbeat sequence overflow")]
    SequenceOverflow,
    #[error("stored event-log head for {0} is corrupt")]
    CorruptEventHead(String),
    #[error("event-log head for {0} would move out of order")]
    EventHeadOutOfOrder(String),
    #[error("metering sequence overflow for workload {0}")]
    MeteringSequenceOverflow(String),
    #[error("stored metering cursor for workload {0} is corrupt")]
    CorruptMeteringCursor(String),
    #[error("stored metering totals for lease {0} are corrupt")]
    CorruptMeteringTotals(String),
    #[error("workload state serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("workload {0} was not found")]
    WorkloadNotFound(String),
    #[error("workload {0} is closed and cannot run again")]
    WorkloadRetired(String),
    #[error("workload {0} was given up on and cannot run again")]
    WorkloadGivenUp(String),
    #[error("workload {0} already exists with another specification")]
    WorkloadConflict(String),
    #[error("maximum active workload count ({0}) reached")]
    WorkloadCapacity(usize),
    #[error("workload state lock is poisoned")]
    LockPoisoned,
    #[error("the chain is not known yet: a lease number means nothing without it")]
    ChainUnknown,
    #[error("the Agent's records are already bound to another chain")]
    ChainChanged,
    #[error(
        "this Agent still has workloads of another chain and takes no new work until its \
         operator runs `agent-cli confirm-chain`"
    )]
    ChainUnconfirmed,
    #[error("this Agent takes no new order until its account is funded: {0}")]
    NotEnoughForFees(crate::fees::FeeStatus),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum WorkloadPhase {
    Provisioning,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
    Lost,
    /// A database whose lease ended: its container is gone and its secrets are wiped, but its
    /// volume is kept until the retention deadline (ADR-075 Amendment 1). It holds only its disk,
    /// not a workload slot; the disk is bounded by the per-tenant cap on retained volumes.
    Retained,
    /// a database the write gate paused because its write fence refused writes. It is not a
    /// final stop: it is live for the stop path, the lease's end, the capacity and the closing. Only
    /// the gate starts it again, and only while its lease has not ended and the fence allows writes.
    Fenced,
}

impl WorkloadPhase {
    /// Nothing of it runs or can run again.
    pub fn is_over(self) -> bool {
        matches!(self, Self::Stopped | Self::Retained)
    }

    pub fn consumes_capacity(self) -> bool {
        // A retained database volume holds only its disk, never a workload slot, so an ended
        // database takes no paid capacity while its volume waits for the wipe.
        !matches!(
            self,
            Self::Stopped | Self::Failed | Self::Lost | Self::Retained
        )
    }
}

/// ADR-075 Amendment 1: how long a database's volume is kept after its lease ends (7 days). With the
/// test-only `test-short-retention` feature, 60 seconds: a build for the host test suite only.
pub const DATABASE_VOLUME_RETENTION_SECS: i64 = if cfg!(feature = "test-short-retention") {
    60
} else {
    7 * 24 * 3600
};

/// Whether this build shortens the retention (the test-only feature). The Agent says so at start.
pub const SHORT_RETENTION_BUILD: bool = cfg!(feature = "test-short-retention");

// A release build must never carry the short retention: the feature is for the host test suite's build,
// which runs with debug assertions on. Refuse to compile otherwise.
#[cfg(all(feature = "test-short-retention", not(debug_assertions)))]
compile_error!("test-short-retention is a test-only feature: it cannot be part of a release build");

/// ADR-075 Amendment 1: a database's volume kept after its lease ends. `retained_until` is `None`
/// while the placement is pending; the lease-end stop sets it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VolumeRetention {
    pub tenant: [u8; 32],
    pub volume_name: String,
    pub retained_until: Option<i64>,
    /// The volume's size limit in bytes: what the retained volume takes from the provider's disk.
    #[serde(default)]
    pub volume_bytes: i64,
    /// how long the volume is kept once the chain's clock first reads it as ended: the retention
    /// period for a database that ran, zero for one that never started.
    #[serde(default)]
    pub chain_period_secs: i64,
    /// the finalized chain time at which the volume may go, set at the first sweep after the end.
    #[serde(default)]
    pub chain_until: Option<i64>,
}

/// Every retention entry by workload id, an undecodable one as its own error (c).
pub type RetentionEntries = Vec<(String, Result<VolumeRetention, LocalStateError>)>;

/// ADR-033 §3: which execution model owns a `WorkloadRecord`. Docker
/// (`max_workloads`) and VM (`max_vm_workloads`) capacity are counted
/// independently -- see `reserve_workload`'s `runtime` parameter -- since
/// a VM's per-instance overhead is not comparable to a container's (ADR
/// §6). `#[serde(default)]` on `WorkloadRecord::runtime` deserializes
/// every record persisted before this field existed as `Container`,
/// which is exactly correct: no VM workload could have existed before
/// this PR.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum WorkloadRuntime {
    #[default]
    Container,
    Vm,
}

/// ADR-034 §1/§3/§7: one Cinder volume this workload's container has
/// mounted. `volume_name` is the underlying Docker named volume's own
/// name (deterministically derived from the Cinder `volume_id`, not the
/// Cinder `volume_id` string re-used verbatim -- see
/// `agent_executor::docker_volume_name`'s doc comment), so `recover()`
/// can check it directly against `bollard`'s volume API without any
/// other lookup. Mirrors `agent.proto`'s `VolumeAttachment` wire message
/// field-for-field, kept as its own local type (not a re-export of the
/// generated proto type) the same way every other `WorkloadRecord` field
/// is its own plain value, never a borrowed proto type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolumeMount {
    pub volume_name: String,
    pub mount_path: String,
    pub read_only: bool,
}

/// ADR-035 §3: which way a `SecurityGroupRule` applies -- "ingress" is
/// traffic arriving *at* the workload, "egress" is traffic *leaving* it,
/// matching `neutron.SecurityGroupRule`'s own vocabulary on the
/// Control-Plane side (`internal/openstackapi/neutron.DirectionIngress`/
/// `DirectionEgress`) and migration 000022's identical CHECK constraint.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SecurityGroupDirection {
    Ingress,
    Egress,
}

/// The rule vocabulary ADR-035 §3 settles on for this slice --
/// `remote_group_id` (a rule referencing another security group's live
/// membership) is explicitly out of scope; every rule matches a static
/// `remote_ip_prefix` CIDR instead.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SecurityGroupProtocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

/// One security-group rule to enforce against this workload's veth,
/// mirroring `agent.proto`'s `SecurityGroupRule` message and
/// `internal/openstackapi/neutron.SecurityGroupRule` field-for-field --
/// kept as this crate's own plain type (not a re-export of the generated
/// proto type), the same "never a borrowed proto type" precedent
/// `VolumeMount` above already establishes. `port_range_min`/`max` are
/// `None` together for protocol `Icmp`/`Any`, `Some` together (a valid,
/// ordered 0-65535 range) for `Tcp`/`Udp` -- the same shape migration
/// 000022's CHECK constraint enforces on the Control-Plane side; this
/// crate re-validates it independently (`security_group.rs`'s own
/// parsing) rather than trusting the wire value, since this is
/// security-relevant input crossing a process boundary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityGroupRule {
    pub direction: SecurityGroupDirection,
    pub protocol: SecurityGroupProtocol,
    pub port_range_min: Option<u16>,
    pub port_range_max: Option<u16>,
    pub remote_ip_prefix: String,
}

/// The mesh role the Agent recorded for a container from its signed spec (ADR-058 Amendment 6, point 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshRoleRecord {
    /// An ordinary workload of a tenant.
    Workload,
    /// A managed database's server container, which may be attached only once it is ready.
    DatabaseServer,
    /// A database's helper container (init, backup, probe): never attached.
    DatabaseHelper,
}

impl MeshRoleRecord {
    fn byte(self) -> u8 {
        match self {
            Self::Workload => 1,
            Self::DatabaseServer => 2,
            Self::DatabaseHelper => 3,
        }
    }

    fn from_byte(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [1] => Some(Self::Workload),
            [2] => Some(Self::DatabaseServer),
            [3] => Some(Self::DatabaseHelper),
            _ => None,
        }
    }
}

/// The new end of a lease, and whether it moved for the first time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MovedLeaseEnd {
    pub end: i64,
    pub first: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadRecord {
    pub workload_id: String,
    /// The verified consumer account of the workload's lease, set by the
    /// tenant-aware deploy. The snapshot order caller checks it (ADR-057
    /// Amendment 4, addition rule 6). Optional so a record written before this
    /// field still loads.
    #[serde(default)]
    pub tenant: Option<[u8; 32]>,
    /// The workload's container is on `tenant`'s own network (ADR-079).
    /// Otherwise it is on the shared one, where it reaches no other workload.
    #[serde(default)]
    pub tenant_network: bool,
    /// The tenant key the Agent verified against the finalized lease when the spec
    /// was delivered (ADR-057 Amendment 4, addition rule 5). `None` for a record
    /// delivered earlier: the snapshot order caller refuses its orders.
    #[serde(default)]
    pub tenant_key: Option<Vec<u8>>,
    /// The Cinder volume UUID the record mounts, set when the workload has exactly one
    /// volume attachment (ADR-057 Amendment 4, the order's volume). `None` for a record
    /// with no volume or several, and for a record written before this field: the
    /// snapshot order caller refuses every order for such a record.
    #[serde(default)]
    pub volume_uuid: Option<String>,
    pub lease_id: String,
    pub image: String,
    pub spec_hash: [u8; 32],
    pub container_id: Option<String>,
    /// ADR-033 §3/§6: the VM-side "container_id-equivalent handle" the
    /// ADR calls for -- a Cloud Hypervisor API-socket path, populated
    /// only for `runtime == Vm` records. Kept as its own field rather
    /// than repurposing `container_id`, so a record's runtime is never
    /// ambiguous from which handle field happens to be set.
    /// `#[serde(default)]` for the same backward-compat reason as every
    /// other field added after this struct's original shape.
    #[serde(default)]
    pub vm_handle: Option<String>,
    #[serde(default)]
    pub runtime: WorkloadRuntime,
    pub phase: WorkloadPhase,
    /// ADR-025 §3: the workload's reserved egress rate, Mbps, persisted
    /// (not just held transiently in the DeployRequest) so a process
    /// restart's `recover()` and a retried `deploy()` call both know
    /// whether a `tc` rule needs (re)applying without needing the
    /// original request again. 0 means "no bandwidth requirement
    /// declared", matching `ContainerSpec::egress_mbps`'s own convention.
    /// `#[serde(default)]` so records persisted before this field existed
    /// deserialize to 0 (no rate limit expected), not a hard error.
    #[serde(default)]
    pub egress_mbps: i32,
    /// Whether `rate_limit()` has actually succeeded for this workload's
    /// current container. Deliberately separate from `phase`: a rate
    /// limit failure must never be conflated with the *container itself*
    /// failing (see `WorkloadPhase::consumes_capacity` -- marking a
    /// still-running container `Failed` would silently free a capacity
    /// slot for a container that is, in fact, still consuming real
    /// resources unthrottled). `deploy()`'s retry path and `recover()`
    /// both check this to decide whether a `tc` rule still needs
    /// (re)applying. `#[serde(default)]` for the same backward-compat
    /// reason as `egress_mbps`.
    #[serde(default)]
    pub rate_limited: bool,
    /// ADR-028 §3: when this workload's lease authorization ends, unix
    /// seconds, sourced from `DeployRequest.lease_end`. `agent-executor`'s
    /// `deployment()` requires every new `DeployRequest` to carry it (see
    /// that function's validation), so this is only ever `None` for a
    /// record persisted before this field existed --
    /// `#[serde(default)]` for the same backward-compat reason as
    /// `egress_mbps`/`rate_limited`. A `None` record is never auto-stopped
    /// by `enforce_lease_expiry` (it has no known term to enforce) but
    /// remains fully visible via `recover()`/heartbeats -- deliberately
    /// not backfilled with a guessed value, matching this ADR's "never
    /// fabricate" principle for locally-synthesized authority.
    #[serde(default)]
    pub lease_end: Option<i64>,
    /// ADR-028 Amendment 1: the first `lease_end`, kept once the end has been
    /// moved later. `None` while it never moved.
    #[serde(default)]
    pub first_lease_end: Option<i64>,
    /// ADR-054 §4: the Agent-local GPU refs assigned to this workload. They
    /// stay held until the record is `Stopped` or `Failed`.
    #[serde(default)]
    pub gpu_devices: Vec<String>,
    /// ADR-034 §3/§7: the Cinder volumes this workload's container was
    /// deployed with, mirroring `DeployRequest.volumes`. Used by
    /// `recover()` to detect drift after an Agent restart (does each
    /// named Docker volume this record claims still exist?) the same way
    /// `container_id` already is for the container itself.
    /// `#[serde(default)]` for the same backward-compat reason as every
    /// other field added after this struct's original shape -- a record
    /// persisted before this field existed had, definitionally, no
    /// volumes attached.
    #[serde(default)]
    pub volume_mounts: Vec<VolumeMount>,
    /// ADR-035 §1/§3: this workload's Neutron security-group rule set, if
    /// it is bound to a Neutron port at all -- mirrors
    /// `DeployRequest.security_context`'s own presence-is-the-signal
    /// convention (see that field's doc comment in agent.proto):
    ///   - `None`: no bound Neutron port (every workload built before
    ///     this field existed, and every workload today that doesn't
    ///     opt into the Neutron networking surface) -- no nftables
    ///     enforcement, identical to pre-ADR-035 behavior.
    ///   - `Some(rules)`, `rules` possibly empty: a bound port exists;
    ///     empty means ADR-035 §3's fail-closed default (deny all).
    ///
    /// `#[serde(default)]` so records persisted before this field existed
    /// deserialize to `None` (no enforcement expected), not a hard error
    /// -- the same backward-compat reason as every other field added
    /// after this struct's original shape.
    #[serde(default)]
    pub security_group_rules: Option<Vec<SecurityGroupRule>>,
    /// Whether `apply_security_groups` has actually succeeded for this
    /// workload's current container -- `rate_limited`'s exact sibling for
    /// the same reason: a security-group application failure must never
    /// be conflated with the container itself failing (marking a
    /// still-running, still-unfirewalled container `Failed` would
    /// silently free a capacity slot for something still consuming real
    /// resources), and `deploy()`'s retry path / `recover()` both need to
    /// know whether reapplication is still owed without needing the
    /// original request again. `#[serde(default)]` for the same
    /// backward-compat reason as `rate_limited`.
    #[serde(default)]
    pub security_groups_applied: bool,
    /// What the verified deploy that started this workload left. While it is
    /// set, the Agent may restart the kept container on its own (ADR-079); a
    /// stop clears it.
    #[serde(default)]
    pub verified_deploy: Option<VerifiedDeploy>,
    /// The chain `lease_id` counts on. `None` for a record written before this
    /// field, or by an Agent with no chain: it counts as this chain's until
    /// the finalized lease of that number says otherwise.
    #[serde(default)]
    pub chain: Option<RecordChain>,
}

/// Lease numbers start again on every new chain, so a record names its chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordChain {
    /// The chain's genesis hash.
    Genesis([u8; 32]),
    /// Not the chain with this genesis, on which it was compared with the lease
    /// of its number. On any other chain it is compared again.
    NotOn([u8; 32]),
}

/// The chain the lease numbers of this process are read on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainScope {
    /// `chain_mode = off`: no chain to tell records apart by.
    Off,
    /// A chain is configured and its genesis is not known yet.
    Awaiting,
    Bound([u8; 32]),
}

/// Workloads of another chain that still have something on this host, while the
/// operator has not confirmed the chain the Agent is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainChange {
    /// The chain the Agent is on.
    pub genesis: [u8; 32],
    /// By (workload id, lease id).
    pub workloads: Vec<(String, String)>,
}

/// What [`LocalState::bind_chain`] found that this chain cannot vouch for.
/// Nothing of it is deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForeignRecords {
    /// Workloads of another chain, by (workload id, lease id).
    pub workloads: Vec<(String, String)>,
    /// Workloads whose record names no chain, by (workload id, lease id).
    pub unproven_workloads: Vec<(String, String)>,
    /// Functions, function refusals and rotation bindings set aside.
    pub other_entries: usize,
}

/// What a restart of a kept container is checked against: the lease's spec
/// commitment, and the limits the workload asked for, which the lease's escrow
/// must still pay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VerifiedDeploy {
    pub commitment: [u8; 32],
    pub cpu_millicores: u32,
    pub ram_mb: u64,
    pub storage_gb: u64,
    pub network_mb_per_second: u64,
}

impl WorkloadRecord {
    /// Whether the record holds one of the provider's slots: the workload runs
    /// or may run, or it failed and its container is kept with its data
    /// (ADR-079 §4).
    pub fn holds_slot(&self) -> bool {
        self.phase.consumes_capacity()
            || (self.phase == WorkloadPhase::Failed && self.container_id.is_some())
            // a Lost VM still has a handle until its lease ends; its VMM may run and its
            // disk is still on the host, so it keeps its slot and its disk reservation.
            || (self.phase == WorkloadPhase::Lost && self.vm_handle.is_some())
    }
}

/// ADR-027 §2/§3/§5: the Agent's current mTLS leaf identity, persisted by
/// `LocalState::store_leaf_certificate` alongside the workload map and the
/// heartbeat/renewal counters. `private_key_pem` never leaves this Agent
/// process -- only `certificate_pem` (already just the CA-signed public
/// half) and, at renewal time, a *new* raw public key ever cross the wire
/// (ADR-027 §5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeafCertificate {
    /// PKCS8 PEM, matching what `rcgen::KeyPair::serialize_pem()` and
    /// `tonic::transport::Identity::from_pem`'s key argument both expect.
    pub private_key_pem: String,
    /// The Control-Plane-issued certificate (PEM) for private_key_pem's
    /// public half.
    pub certificate_pem: String,
    /// Decimal serial number, as the Control Plane's own
    /// `x509.Certificate.SerialNumber.String()` renders it -- the exact
    /// string a future `RenewCertificateRequest.current_certificate_serial`
    /// must echo back for the Control Plane's own re-derivation of the
    /// connection's peer certificate serial to match (see
    /// control-plane/internal/providerjoin/certificates.go's
    /// RenewCertificate).
    pub serial: String,
    /// Unix seconds this certificate's `NotAfter` falls on -- the renewal
    /// timer computes "50% elapsed" as exactly "12 hours before this,"
    /// matching ADR-027 §3's fixed 24h TTL without needing to separately
    /// track issuance time.
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reservation {
    New,
    Existing,
}

/// The usage a lease has reached since it began (ADR-029 Amendment 1). Each
/// statement signs these totals, and each counter only goes up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsageTotals {
    pub cpu_core_seconds: u64,
    pub ram_mb_seconds: u64,
    pub storage_gb_seconds: u64,
    pub network_egress_mb: u64,
    pub network_ingress_mb: u64,
    pub gpu_seconds: u64,
}

impl UsageTotals {
    fn saturating_add(self, other: Self) -> Self {
        Self {
            cpu_core_seconds: self.cpu_core_seconds.saturating_add(other.cpu_core_seconds),
            ram_mb_seconds: self.ram_mb_seconds.saturating_add(other.ram_mb_seconds),
            storage_gb_seconds: self
                .storage_gb_seconds
                .saturating_add(other.storage_gb_seconds),
            network_egress_mb: self
                .network_egress_mb
                .saturating_add(other.network_egress_mb),
            network_ingress_mb: self
                .network_ingress_mb
                .saturating_add(other.network_ingress_mb),
            gpu_seconds: self.gpu_seconds.saturating_add(other.gpu_seconds),
        }
    }

    /// Raises each counter to the settled one. The chain keeps one network
    /// figure for both directions, so a shortfall there goes to egress.
    fn at_least(self, floor: &MeteringFloor) -> Self {
        Self {
            cpu_core_seconds: self.cpu_core_seconds.max(floor.cpu_core_seconds),
            ram_mb_seconds: self.ram_mb_seconds.max(floor.ram_mb_seconds),
            storage_gb_seconds: self.storage_gb_seconds.max(floor.storage_gb_seconds),
            network_egress_mb: self
                .network_egress_mb
                .max(floor.network_mb.saturating_sub(self.network_ingress_mb)),
            network_ingress_mb: self.network_ingress_mb,
            gpu_seconds: self.gpu_seconds.max(floor.gpu_seconds),
        }
    }

    fn encode(&self) -> [u8; 48] {
        let mut bytes = [0u8; 48];
        let (slots, _) = bytes.as_chunks_mut::<8>();
        for (slot, value) in slots.iter_mut().zip([
            self.cpu_core_seconds,
            self.ram_mb_seconds,
            self.storage_gb_seconds,
            self.network_egress_mb,
            self.network_ingress_mb,
            self.gpu_seconds,
        ]) {
            *slot = value.to_be_bytes();
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; 48] = bytes.try_into().ok()?;
        let mut values = [0u64; 6];
        let (slots, _) = bytes.as_chunks::<8>();
        for (value, slot) in values.iter_mut().zip(slots) {
            *value = u64::from_be_bytes(*slot);
        }
        let [cpu_core_seconds, ram_mb_seconds, storage_gb_seconds, network_egress_mb, network_ingress_mb, gpu_seconds] =
            values;
        Some(Self {
            cpu_core_seconds,
            ram_mb_seconds,
            storage_gb_seconds,
            network_egress_mb,
            network_ingress_mb,
            gpu_seconds,
        })
    }
}

/// The Agent's own tries to close the escrow of one lease.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClosingAttempt {
    /// The block the current wait started at.
    pub since_block: u64,
    pub attempts: u32,
}

/// What the chain has settled for a lease.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MeteringFloor {
    pub last_sequence: u64,
    /// Unix seconds.
    pub last_period_end: u64,
    pub cpu_core_seconds: u64,
    pub ram_mb_seconds: u64,
    pub storage_gb_seconds: u64,
    pub network_mb: u64,
    pub gpu_seconds: u64,
}

/// One workload's next signed usage-evidence window, returned by
/// `next_metering_period`. `sequence` is the value the caller must place
/// on the `MeteringSummary` it signs and sends; `period_start`/
/// `period_end` are Unix seconds bounding the usage window that sequence
/// covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeteringPeriod {
    pub sequence: u64,
    pub period_start: u64,
    pub period_end: u64,
}

impl MeteringPeriod {
    /// Whether this is the closing statement of its workload (ADR-029
    /// Amendment 1): the workload is stopped and the period has caught up
    /// with `now`. A stopped workload with a long backlog stays periodic
    /// until its last period.
    pub fn is_final(&self, phase: WorkloadPhase, now: u64) -> bool {
        phase == WorkloadPhase::Stopped && self.period_end >= now
    }
}

fn encode_metering_cursor(next_sequence: u64, period_start: u64) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&next_sequence.to_be_bytes());
    bytes[8..].copy_from_slice(&period_start.to_be_bytes());
    bytes
}

fn decode_metering_cursor(workload_id: &str, bytes: &[u8]) -> Result<(u64, u64), LocalStateError> {
    if bytes.len() != 16 {
        return Err(LocalStateError::CorruptMeteringCursor(
            workload_id.to_string(),
        ));
    }
    let next_sequence = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    let period_start = u64::from_be_bytes(bytes[8..].try_into().unwrap());
    Ok((next_sequence, period_start))
}

/// ADR-051 §4: what a restarted Agent needs to verify and apply SecretUpdates
/// for one lease. Public material only: the TSI public key and secret names.
/// No secret value is ever stored here.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RotationBinding {
    pub tsi_public_key: Vec<u8>,
    pub secret_names: Vec<String>,
    /// The commitment of the lease it was made for.
    #[serde(default)]
    pub commitment: Option<[u8; 32]>,
}

/// The last `release_payout` this Agent sent for one lease's held charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutAttempt {
    /// The hold's date (block) the call was sent for.
    pub release_at: u32,
    /// Calls sent for that date so far.
    pub attempts: u32,
    /// Finalized block the latest call was built on.
    pub submitted_at_block: u64,
}

/// Calls sent inside the current budget window.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct PayoutBudget {
    window_start: u64,
    sent: u32,
}

fn payout_key(genesis_hash: &[u8; 32], lease_id: Option<u64>) -> Vec<u8> {
    let mut key = genesis_hash.to_vec();
    if let Some(lease_id) = lease_id {
        key.extend_from_slice(&lease_id.to_be_bytes());
    }
    key
}

/// One group claim: (tenant, group id, database workload id).
pub type GroupClaim = ([u8; 32], [u8; 32], String);

/// Key of a group claim: tenant then group id.
fn group_claim_key(tenant: &[u8; 32], group: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(64);
    key.extend_from_slice(tenant);
    key.extend_from_slice(group);
    key
}

/// ADR-034 §1/§7: the Docker named volume backing a Cinder block volume
/// is named deterministically from the Cinder `volume_id` (always a
/// UUID -- validated in `DockerExecutor::deployment` before this is ever
/// called), so repeated calls -- a retried `deploy()`, or a fresh
/// `ensure_volume` on every deploy that references it -- always resolve
/// to the exact same Docker volume name for the same Cinder volume,
/// without a separate mapping table anywhere in this crate. Prefixed to
/// make it obviously OpenInfra-managed among unrelated Docker volumes on
/// the same host, the same convention `ContainerSpec::name`'s
/// `openinfra-{workload_id}` already uses.
pub fn docker_volume_name(volume_id: &str) -> String {
    format!("{VOLUME_NAME_PREFIX}{volume_id}")
}

/// What every name made by [`docker_volume_name`] starts with.
pub const VOLUME_NAME_PREFIX: &str = "openinfra-volume-";

/// ADR-034 Amendment 1: what the Agent keeps about a named volume's leases, to erase the volume once
/// the last of them is long over.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VolumeLifetime {
    /// Every lease that mounted the volume since this is recorded.
    #[serde(default)]
    pub leases: Vec<VolumeLease>,
    /// Set while every lease that mounted it is over.
    #[serde(default)]
    pub idle: Option<VolumeDeadline>,
    /// Set, durably, before the first byte of an erasure goes, to the finalized chain time of the
    /// decision. From then on the volume is never mounted again, and the erasure is taken up again
    /// until it is done.
    #[serde(default)]
    pub erasing: Option<i64>,
    /// The same time, once the volume is erased.
    #[serde(default)]
    pub erased: Option<i64>,
    /// The size limit the volume was created with; none for one made before this was recorded.
    #[serde(default)]
    pub bytes: Option<i64>,
}

/// A lease that mounted a volume. A lease number says nothing without its chain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VolumeLease {
    /// The genesis of the chain the lease is on, when the Agent knew it.
    pub chain: Option<[u8; 32]>,
    pub lease_id: String,
}

/// When an idle volume may be erased: both clocks must have passed, the finalized chain's and the host's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VolumeDeadline {
    pub chain_until: i64,
    pub wall_until: i64,
}

/// A stored account. A value of another length is damaged, so it is an error, never a key: the all-zero
/// key is a real key in both signature schemes, so it cannot stand for "nobody".
fn account(
    stored: Option<sled::IVec>,
    what: &'static str,
) -> Result<Option<[u8; 32]>, LocalStateError> {
    match stored {
        None => Ok(None),
        Some(bytes) => <[u8; 32]>::try_from(&bytes[..])
            .map(Some)
            .map_err(|_| LocalStateError::CorruptAccount(what)),
    }
}

pub struct LocalState {
    database: sled::Db,
    workloads: sled::Tree,
    metering: sled::Tree,
    functions: sled::Tree,
    refused_functions: sled::Tree,
    rotations: sled::Tree,
    event_heads: sled::Tree,
    event_outbox: sled::Tree,
    event_refused: sled::Tree,
    pending_attestations: sled::Tree,
    term_ends: sled::Tree,
    /// The leases whose end the finalized chain has shown, by workload.
    terms_seen_over: sled::Tree,
    /// Off unless something writes the entries the marks ask for.
    marks_term_ends: AtomicBool,
    metering_totals: sled::Tree,
    closing: sled::Tree,
    retired: sled::Tree,
    running_since: sled::Tree,
    given_up: sled::Tree,
    given_up_leases: sled::Tree,
    /// Volume name to the consumer account of the lease it was created under.
    volume_consumers: sled::Tree,
    volume_lifetimes: sled::Tree,
    /// Lease id to the consumer account a verification read from the chain.
    lease_consumers: sled::Tree,
    payouts: sled::Tree,
    adopted: sled::Tree,
    kept: sled::Tree,
    confirmed: sled::Tree,
    commitments: sled::Tree,
    lease_missing: sled::Tree,
    chain: RwLock<ChainScope>,
    retention: sled::Tree,
    created: sled::Tree,
    mesh_roles: sled::Tree,
    database_started: sled::Tree,
    database_setup: sled::Tree,
    unowned: sled::Tree,
    gate_stops: sled::Tree,
    isolation_stops: sled::Tree,
    group_claims: sled::Tree,
    volume_owner_pending: sled::Tree,
    workload_lock: Mutex<()>,
    /// The workload each lease was last verified for, in this process.
    expected: Mutex<std::collections::HashMap<String, String>>,
    fees: crate::fees::FeeReserve,
}

fn commitment_key(record: &WorkloadRecord) -> String {
    format!("{}/{}", record.workload_id, record.lease_id)
}

impl LocalState {
    /// Waits a short time for the directory's lock: see [`open_database`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LocalStateError> {
        // The store holds the Agent's TLS private key (ADR-027 §5).
        crate::keyfile::ensure_private_directory(path.as_ref()).map_err(|error| {
            LocalStateError::PrivateDirectory {
                path: path.as_ref().display().to_string(),
                error: error.to_string(),
            }
        })?;
        let database = open_database(path.as_ref())?;
        let workloads = database.open_tree(WORKLOAD_TREE)?;
        let metering = database.open_tree(METERING_TREE)?;
        let functions = database.open_tree(FUNCTION_TREE)?;
        let refused_functions = database.open_tree(REFUSED_FUNCTION_TREE)?;
        let rotations = database.open_tree(ROTATION_TREE)?;
        let event_heads = database.open_tree(EVENT_HEAD_TREE)?;
        let event_outbox = database.open_tree(EVENT_OUTBOX_TREE)?;
        let event_refused = database.open_tree(EVENT_REFUSED_TREE)?;
        let pending_attestations = database.open_tree(PENDING_ATTESTATION_TREE)?;
        let term_ends = database.open_tree(TERM_END_TREE)?;
        let terms_seen_over = database.open_tree(TERM_OVER_TREE)?;
        let metering_totals = database.open_tree(METERING_TOTALS_TREE)?;
        let closing = database.open_tree(CLOSING_TREE)?;
        let retired = database.open_tree(RETIRED_TREE)?;
        let running_since = database.open_tree(RUNNING_SINCE_TREE)?;
        let given_up = database.open_tree(GIVEN_UP_TREE)?;
        let given_up_leases = database.open_tree(GIVEN_UP_LEASE_TREE)?;
        let volume_consumers = database.open_tree(VOLUME_CONSUMER_TREE)?;
        let volume_lifetimes = database.open_tree(VOLUME_LIFETIME_TREE)?;
        let lease_consumers = database.open_tree(LEASE_CONSUMER_TREE)?;
        let payouts = database.open_tree(PAYOUT_TREE)?;
        let adopted = database.open_tree(ADOPTED_TREE)?;
        let kept = database.open_tree(KEPT_TREE)?;
        let confirmed = database.open_tree(CONFIRMED_TREE)?;
        let commitments = database.open_tree(COMMITMENT_TREE)?;
        let lease_missing = database.open_tree(LEASE_MISSING_TREE)?;
        let retention = database.open_tree(RETENTION_TREE)?;
        let created = database.open_tree(CREATED_TREE)?;
        let mesh_roles = database.open_tree(MESH_ROLE_TREE)?;
        let database_started = database.open_tree(DATABASE_STARTED_TREE)?;
        let database_setup = database.open_tree(DATABASE_SETUP_TREE)?;
        let unowned = database.open_tree(UNOWNED_TREE)?;
        let gate_stops = database.open_tree(GATE_STOP_TREE)?;
        let isolation_stops = database.open_tree(ISOLATION_STOP_TREE)?;
        let group_claims = database.open_tree(GROUP_CLAIM_TREE)?;
        let volume_owner_pending = database.open_tree(VOLUME_OWNER_PENDING_TREE)?;
        Ok(Self {
            database,
            workloads,
            metering,
            functions,
            refused_functions,
            rotations,
            event_heads,
            event_outbox,
            event_refused,
            pending_attestations,
            term_ends,
            terms_seen_over,
            marks_term_ends: AtomicBool::new(false),
            metering_totals,
            closing,
            retired,
            running_since,
            given_up,
            given_up_leases,
            volume_consumers,
            volume_lifetimes,
            lease_consumers,
            payouts,
            adopted,
            kept,
            confirmed,
            commitments,
            lease_missing,
            chain: RwLock::new(ChainScope::Off),
            retention,
            created,
            mesh_roles,
            database_started,
            database_setup,
            unowned,
            gate_stops,
            isolation_stops,
            group_claims,
            volume_owner_pending,
            workload_lock: Mutex::new(()),
            expected: Mutex::default(),
            fees: crate::fees::FeeReserve::default(),
        })
    }

    /// Tells the store that a chain is configured. Until [`Self::bind_chain`],
    /// every read by lease number is refused: the records may be another chain's.
    pub fn expect_chain(&self) {
        let mut scope = self.chain.write().unwrap_or_else(|e| e.into_inner());
        if *scope == ChainScope::Off {
            *scope = ChainScope::Awaiting;
        }
    }

    fn scope(&self) -> ChainScope {
        *self.chain.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a configured chain is still not known.
    pub fn awaits_chain(&self) -> bool {
        self.scope() == ChainScope::Awaiting
    }

    /// Binds this process to the chain with this genesis, and reports the
    /// records that are not provably its own. A process serves one chain.
    pub fn bind_chain(&self, genesis: [u8; 32]) -> Result<ForeignRecords, LocalStateError> {
        {
            let mut scope = self.chain.write().unwrap_or_else(|e| e.into_inner());
            match *scope {
                ChainScope::Bound(bound) if bound != genesis => {
                    return Err(LocalStateError::ChainChanged)
                }
                _ => *scope = ChainScope::Bound(genesis),
            }
        }
        let mut found = ForeignRecords::default();
        for record in self.workloads()? {
            if let Some(deploy) = &record.verified_deploy {
                self.commitments
                    .insert(commitment_key(&record), &deploy.commitment)?;
            }
            let entry = (record.workload_id.clone(), record.lease_id.clone());
            if self.is_from_another_chain(&record) {
                found.workloads.push(entry);
                continue;
            }
            self.forget_other_chain(&record.workload_id)?;
            if !self.is_named(&record) {
                found.unproven_workloads.push(entry);
            }
        }
        self.database.flush()?;
        for tree in [&self.functions, &self.refused_functions, &self.rotations] {
            for key in tree.iter().keys() {
                let key = key?;
                // The old copy of an adopted entry is not another chain's.
                let adopted = self.adopted.contains_key([&genesis[..], &key].concat())?;
                if !key.starts_with(&genesis) && !adopted {
                    found.other_entries += 1;
                }
            }
        }
        Ok(found)
    }

    /// Whether the record's lease is another chain's than the one this process
    /// serves: nobody pays for it here.
    pub fn is_from_another_chain(&self, record: &WorkloadRecord) -> bool {
        match (self.scope(), record.chain) {
            (ChainScope::Bound(genesis), Some(RecordChain::Genesis(own))) => own != genesis,
            (ChainScope::Bound(genesis), Some(RecordChain::NotOn(checked))) => checked == genesis,
            _ => false,
        }
    }

    /// Whether the record is known to be of the chain this process serves. With
    /// no chain there is nothing to know.
    pub fn is_named(&self, record: &WorkloadRecord) -> bool {
        match self.scope() {
            ChainScope::Off => true,
            ChainScope::Awaiting => false,
            ChainScope::Bound(genesis) => record.chain == Some(RecordChain::Genesis(genesis)),
        }
    }

    /// Its own lease's end counts again. A confirmation covers one change:
    /// coming back and leaving again by mistake must ask again.
    fn forget_other_chain(&self, workload_id: &str) -> Result<(), LocalStateError> {
        self.kept.remove(workload_id.as_bytes())?;
        self.confirmed.remove(workload_id.as_bytes())?;
        Ok(())
    }

    /// The genesis of the chain this process serves, once known.
    pub fn genesis(&self) -> Option<[u8; 32]> {
        match self.scope() {
            ChainScope::Bound(genesis) => Some(genesis),
            _ => None,
        }
    }

    /// What the workload's lease committed to when it was deployed. Every lease
    /// has its own, since it covers a random salt: two chains started from one
    /// chain spec have the same genesis and lease numbers, and differ here.
    pub fn lease_commitment(
        &self,
        record: &WorkloadRecord,
    ) -> Result<Option<[u8; 32]>, LocalStateError> {
        if let Some(deploy) = &record.verified_deploy {
            return Ok(Some(deploy.commitment));
        }
        self.kept_commitment(&record.workload_id, &record.lease_id)
    }

    /// See [`Self::expect_workload`].
    pub fn kept_commitment(
        &self,
        workload_id: &str,
        lease_id: &str,
    ) -> Result<Option<[u8; 32]>, LocalStateError> {
        Ok(self
            .commitments
            .get(format!("{workload_id}/{lease_id}"))?
            .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_ref()).ok()))
    }

    /// Whether this workload of another chain may be stopped: the operator
    /// confirmed the change of chain it was found in.
    pub fn stop_is_confirmed(&self, record: &WorkloadRecord) -> Result<bool, LocalStateError> {
        let Some(genesis) = self.genesis() else {
            return Ok(false);
        };
        let confirmed = self.confirmed.get(record.workload_id.as_bytes())?;
        Ok(self.is_from_another_chain(record)
            && confirmed.is_some_and(|chain| chain.as_ref() == genesis))
    }

    /// The operator's confirmation of the change of chain found so far. Refused
    /// for any chain but the one served.
    pub fn confirm_chain(&self, genesis: [u8; 32]) -> Result<(), LocalStateError> {
        match self.genesis() {
            Some(bound) if bound == genesis => {}
            Some(_) => return Err(LocalStateError::ChainChanged),
            None => return Err(LocalStateError::ChainUnknown),
        }
        for (workload_id, _) in self.chain_change()?.into_iter().flat_map(|c| c.workloads) {
            self.confirmed.insert(workload_id.as_bytes(), &genesis)?;
        }
        self.confirmed.flush()?;
        Ok(())
    }

    /// The change of chain the operator has still to confirm, if any.
    pub fn chain_change(&self) -> Result<Option<ChainChange>, LocalStateError> {
        let Some(genesis) = self.genesis() else {
            return Ok(None);
        };
        let mut workloads = Vec::new();
        for record in self.workloads()? {
            if !record.phase.is_over()
                && self.is_from_another_chain(&record)
                && !self.stop_is_confirmed(&record)?
            {
                workloads.push((record.workload_id, record.lease_id));
            }
        }
        Ok((!workloads.is_empty()).then_some(ChainChange { genesis, workloads }))
    }

    /// No lease is started before the operator has confirmed a change of chain.
    pub fn check_new_work(&self) -> Result<(), LocalStateError> {
        match self.chain_change()? {
            Some(_) => Err(LocalStateError::ChainUnconfirmed),
            None => Ok(()),
        }
    }

    /// A new order: none before a change of chain is confirmed, and none the
    /// account can't pay to the end beside those it holds
    /// ([`crate::fees`]). A lease that has a workload here is not new.
    pub fn check_new_order(&self, lease_id: &str) -> Result<(), LocalStateError> {
        self.check_new_work()?;
        if lease_id.parse::<u64>().is_err() || !self.workloads_for_lease(lease_id)?.is_empty() {
            return Ok(());
        }
        match self.fee_status()? {
            Some(status) if !status.takes_orders => Err(LocalStateError::NotEnoughForFees(status)),
            _ => Ok(()),
        }
    }

    /// The account against the open orders. `None` until the chain was read.
    pub fn fee_status(&self) -> Result<Option<crate::fees::FeeStatus>, LocalStateError> {
        match self.chain_leases() {
            Ok(leases) => Ok(self.fees.status(leases)),
            Err(LocalStateError::ChainUnknown) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Records what the chain says: the free units, and what each lease still
    /// needs. `true` when orders stop or start being taken.
    pub fn record_fees(
        &self,
        free: u64,
        owed: std::collections::BTreeMap<u64, u64>,
    ) -> Result<(crate::fees::FeeStatus, bool), LocalStateError> {
        Ok(self.fees.record(free, owed, self.chain_leases()?))
    }

    fn chain_leases(&self) -> Result<std::collections::BTreeSet<u64>, LocalStateError> {
        Ok(self
            .chain_workloads()?
            .iter()
            .filter_map(|record| record.lease_id.parse().ok())
            .collect())
    }

    /// Until when the data of a stopped workload of another chain is kept.
    pub fn kept_until(&self, workload_id: &str) -> Result<Option<i64>, LocalStateError> {
        Ok(self
            .kept
            .get(workload_id.as_bytes())?
            .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_ref()).ok())
            .map(i64::from_be_bytes))
    }

    pub fn keep_until(&self, workload_id: &str, until: i64) -> Result<(), LocalStateError> {
        self.kept
            .insert(workload_id.as_bytes(), &until.to_be_bytes())?;
        self.kept.flush()?;
        Ok(())
    }

    /// The workloads whose lease number may be read on this chain. A record
    /// that names no chain is among them, as it always was.
    pub fn chain_workloads(&self) -> Result<Vec<WorkloadRecord>, LocalStateError> {
        if self.awaits_chain() {
            return Err(LocalStateError::ChainUnknown);
        }
        let mut records = self.workloads()?;
        records.retain(|record| !self.is_from_another_chain(record));
        Ok(records)
    }

    /// Keeps what a verified lease commits to, before its workload is deployed.
    /// A record that exists already is left as it is: it may be of another lease.
    /// A lease is for one workload: a second one is refused, also while the first
    /// has no record yet.
    pub fn expect_workload(
        &self,
        workload_id: &str,
        lease_id: &str,
        commitment: [u8; 32],
    ) -> Result<(), LocalStateError> {
        {
            let mut expected = self
                .expected
                .lock()
                .map_err(|_| LocalStateError::LockPoisoned)?;
            let first = expected
                .entry(lease_id.to_string())
                .or_insert_with(|| workload_id.to_string());
            if first != workload_id {
                return Err(LocalStateError::WorkloadConflict(workload_id.to_string()));
            }
        }
        match self.workload(workload_id) {
            Ok(record) if record.lease_id == lease_id => return Ok(()),
            Ok(_) | Err(LocalStateError::WorkloadNotFound(_)) => {}
            Err(error) => return Err(error),
        }
        self.commitments
            .insert(format!("{workload_id}/{lease_id}"), &commitment)?;
        self.commitments.flush()?;
        Ok(())
    }

    /// Sets a record aside because the chain has no lease of its number.
    /// [`Self::take_back`] undoes it.
    pub fn set_aside_missing(
        &self,
        workload_id: &str,
        genesis: [u8; 32],
    ) -> Result<(), LocalStateError> {
        let named = self.workload(workload_id)?.chain;
        if named == Some(RecordChain::NotOn(genesis)) {
            return Ok(());
        }
        self.settle_workload_chain(workload_id, RecordChain::NotOn(genesis))?;
        self.lease_missing
            .insert(workload_id.as_bytes(), serde_json::to_vec(&named)?)?;
        self.lease_missing.flush()?;
        Ok(())
    }

    /// Undoes [`Self::set_aside_missing`]. Returns whether there was anything to
    /// undo: not for a workload that is over or that the operator agreed to stop.
    pub fn take_back(&self, workload_id: &str) -> Result<bool, LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let mut record = self.workload(workload_id)?;
        if record.phase.is_over() || self.stop_is_confirmed(&record)? {
            return Ok(false);
        }
        let Some(named) = self.lease_missing.get(workload_id.as_bytes())? else {
            return Ok(false);
        };
        record.chain = serde_json::from_slice(&named)?;
        self.note_running(&record)?;
        self.workloads
            .insert(workload_id.as_bytes(), serde_json::to_vec(&record)?)?;
        self.lease_missing.remove(workload_id.as_bytes())?;
        self.database.flush()?;
        Ok(true)
    }

    /// Names the chain of a record, once compared with the lease of its number.
    /// The name of another chain is not changed. `Genesis` takes the rotation
    /// binding of its lease along, since that was written by the same deploy.
    pub fn settle_workload_chain(
        &self,
        workload_id: &str,
        chain: RecordChain,
    ) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        self.lease_missing.remove(workload_id.as_bytes())?;
        let mut record = self.workload(workload_id)?;
        let (RecordChain::Genesis(compared) | RecordChain::NotOn(compared)) = chain;
        if record.chain == Some(chain)
            || matches!(record.chain, Some(RecordChain::Genesis(own)) if own != compared)
        {
            return Ok(());
        }
        let was_unnamed = !matches!(record.chain, Some(RecordChain::Genesis(_)));
        record.chain = Some(chain);
        if chain == RecordChain::Genesis(compared) {
            self.forget_other_chain(workload_id)?;
        }
        if let (RecordChain::Genesis(genesis), true) = (chain, was_unnamed) {
            let old = record.lease_id.as_bytes();
            let new = [genesis.as_slice(), old].concat();
            if let Some(binding) = self.rotations.get(old)? {
                if !self.rotations.contains_key(&new)? {
                    let mut binding: RotationBinding = serde_json::from_slice(&binding)?;
                    binding.commitment = self.lease_commitment(&record)?;
                    self.rotations
                        .insert(new.as_slice(), serde_json::to_vec(&binding)?)?;
                }
            }
            self.adopted.insert(new, &[])?;
        }
        // Last: until it is written the whole step is done again.
        self.note_running(&record)?;
        self.workloads
            .insert(workload_id.as_bytes(), serde_json::to_vec(&record)?)?;
        self.database.flush()?;
        Ok(())
    }

    /// Whether this lease's older records were proven to be this chain's.
    pub fn lease_was_adopted(&self, lease_id: u64) -> Result<bool, LocalStateError> {
        let key = self.lease_key(lease_id.to_string().as_bytes())?;
        Ok(self.adopted.contains_key(key)?)
    }

    /// The key of a record kept by lease number, on the chain this process serves.
    fn lease_key(&self, lease: &[u8]) -> Result<Vec<u8>, LocalStateError> {
        match self.scope() {
            ChainScope::Off => Ok(lease.to_vec()),
            ChainScope::Awaiting => Err(LocalStateError::ChainUnknown),
            ChainScope::Bound(genesis) => Ok([genesis.as_slice(), lease].concat()),
        }
    }

    /// This chain's entries of a tree keyed by [`Self::lease_key`], under their
    /// lease part. The part is at most 20 bytes, so a key with a genesis is
    /// never mistaken for one without.
    fn lease_entries(
        &self,
        tree: &sled::Tree,
    ) -> Result<Vec<(Vec<u8>, sled::IVec)>, LocalStateError> {
        let prefix = self.lease_key(&[])?;
        let mut entries = Vec::new();
        for entry in tree.scan_prefix(&prefix) {
            let (key, value) = entry?;
            if prefix.is_empty() && key.len() > 32 {
                continue;
            }
            entries.push((key[prefix.len()..].to_vec(), value));
        }
        Ok(entries)
    }

    /// The record as it is stored: with the chain of this process when it has none.
    fn on_this_chain(&self, candidate: &WorkloadRecord) -> WorkloadRecord {
        let mut record = candidate.clone();
        if let (None, ChainScope::Bound(genesis)) = (record.chain, self.scope()) {
            record.chain = Some(RecordChain::Genesis(genesis));
        }
        record
    }

    /// ADR-039 Amendment 1 (issue #339): the head of this Agent's own event
    /// chain for one subject, as (sequence, event_id). `None` means no entry
    /// has been accepted yet. A stored value of the wrong shape is an error,
    /// never a silent restart at sequence 1.
    pub fn event_head(
        &self,
        subject_type: &str,
        subject_id: &[u8],
    ) -> Result<Option<(u64, [u8; 32])>, LocalStateError> {
        let key = event_head_key(subject_type, subject_id);
        let Some(value) = self.event_heads.get(&key)? else {
            return Ok(None);
        };
        if value.len() != 8 + 32 {
            return Err(LocalStateError::CorruptEventHead(describe_key(&key)));
        }
        let mut sequence = [0u8; 8];
        sequence.copy_from_slice(&value[..8]);
        let mut event_id = [0u8; 32];
        event_id.copy_from_slice(&value[8..]);
        Ok(Some((u64::from_be_bytes(sequence), event_id)))
    }

    /// Stores the one signed entry of a subject that the Control Plane has
    /// not acknowledged yet, with the bytes that were signed. The Agent signs
    /// no further entry for the subject until this is cleared, and every
    /// resend sends these same bytes. Durable when it returns.
    pub fn put_event_outbox(
        &self,
        subject_type: &str,
        subject_id: &[u8],
        record: &[u8],
    ) -> Result<(), LocalStateError> {
        self.event_outbox
            .insert(event_head_key(subject_type, subject_id), record)?;
        self.database.flush()?;
        Ok(())
    }

    /// The unacknowledged signed entry of a subject, if there is one.
    pub fn event_outbox(
        &self,
        subject_type: &str,
        subject_id: &[u8],
    ) -> Result<Option<Vec<u8>>, LocalStateError> {
        Ok(self
            .event_outbox
            .get(event_head_key(subject_type, subject_id))?
            .map(|value| value.to_vec()))
    }

    /// Clears the unacknowledged entry of a subject. Durable when it returns.
    pub fn clear_event_outbox(
        &self,
        subject_type: &str,
        subject_id: &[u8],
    ) -> Result<(), LocalStateError> {
        self.event_outbox
            .remove(event_head_key(subject_type, subject_id))?;
        self.database.flush()?;
        Ok(())
    }

    /// Records that a subject is stopped for good. Durable when it returns.
    pub fn mark_event_refused(
        &self,
        subject_type: &str,
        subject_id: &[u8],
        reason: &str,
    ) -> Result<(), LocalStateError> {
        self.event_refused
            .insert(event_head_key(subject_type, subject_id), reason.as_bytes())?;
        self.database.flush()?;
        Ok(())
    }

    /// Clears a recorded stop, so the subject is signed for again. Nothing
    /// else changes: the stored unaccepted entry is sent again first, never a
    /// new entry at a used sequence. Durable when it returns.
    pub fn clear_event_refused(
        &self,
        subject_type: &str,
        subject_id: &[u8],
    ) -> Result<(), LocalStateError> {
        self.event_refused
            .remove(event_head_key(subject_type, subject_id))?;
        self.database.flush()?;
        Ok(())
    }

    /// Every recorded stop: (subject key, reason).
    pub fn list_event_refused(&self) -> Result<Vec<(String, String)>, LocalStateError> {
        let mut out = Vec::new();
        for item in self.event_refused.iter() {
            let (key, value) = item?;
            out.push((
                describe_key(&key),
                String::from_utf8_lossy(&value).into_owned(),
            ));
        }
        Ok(out)
    }

    /// The recorded stop of a subject, if any.
    pub fn event_refused(
        &self,
        subject_type: &str,
        subject_id: &[u8],
    ) -> Result<Option<String>, LocalStateError> {
        Ok(self
            .event_refused
            .get(event_head_key(subject_type, subject_id))?
            .map(|value| String::from_utf8_lossy(&value).into_owned()))
    }

    /// Sets the head to an entry the Control Plane holds and that the Agent
    /// has verified as its own signature. Used only when local state is
    /// missing or behind after a restore; the caller has checked the proof.
    pub fn adopt_event_head(
        &self,
        subject_type: &str,
        subject_id: &[u8],
        sequence: u64,
        event_id: [u8; 32],
    ) -> Result<(), LocalStateError> {
        let mut value = Vec::with_capacity(8 + 32);
        value.extend_from_slice(&sequence.to_be_bytes());
        value.extend_from_slice(&event_id);
        self.event_heads
            .insert(event_head_key(subject_type, subject_id), value)?;
        self.database.flush()?;
        Ok(())
    }

    /// Persists one attestation request before it is queued, so a crash
    /// between the RPC and the send cannot lose it. Returns an id that orders
    /// the requests. Durable when it returns.
    pub fn push_pending_attestation(&self, record: &[u8]) -> Result<u64, LocalStateError> {
        let id = self.database.generate_id()?;
        self.pending_attestations.insert(id.to_be_bytes(), record)?;
        self.database.flush()?;
        Ok(id)
    }

    /// Removes a pending attestation once the Control Plane has accepted it.
    pub fn remove_pending_attestation(&self, id: u64) -> Result<(), LocalStateError> {
        self.pending_attestations.remove(id.to_be_bytes())?;
        self.database.flush()?;
        Ok(())
    }

    /// From here on, a workload stopped at the end of its term is marked.
    pub fn enable_term_end_marks(&self) {
        self.marks_term_ends.store(true, Ordering::Relaxed);
    }

    /// The finalized chain shows that the term of a workload's lease is over.
    pub fn note_term_over(&self, workload_id: &str, lease_id: u64) -> Result<(), LocalStateError> {
        if !self.marks_term_ends.load(Ordering::Relaxed) {
            return Ok(());
        }
        let lease_id = lease_id.to_be_bytes();
        let noted = self
            .terms_seen_over
            .insert(workload_id.as_bytes(), &lease_id)?;
        if noted.as_deref() != Some(&lease_id[..]) {
            self.database.flush()?;
        }
        Ok(())
    }

    /// Test seam: every later write to this tree fails, as on a bad disk.
    /// Production code never calls this.
    #[doc(hidden)]
    pub fn drop_tree_for_tests(&self, name: &str) {
        assert!(self.database.drop_tree(name).expect("drop the tree"));
    }

    /// ADR-039 Amendment 7: this running workload is about to be stopped because
    /// its term is over. Nothing is marked when no entry would be written, nor
    /// before the finalized chain has shown the end of its lease: the Agent's
    /// clock may be ahead, and the entry would then name an end that the
    /// workload did not reach (ADR-028 Amendment 2).
    pub fn mark_term_end(&self, record: &WorkloadRecord) -> Result<(), LocalStateError> {
        let Ok(lease_id) = record.lease_id.parse::<u64>() else {
            return Ok(());
        };
        let lease_id = lease_id.to_be_bytes();
        let key = record.workload_id.as_bytes();
        if !self.marks_term_ends.load(Ordering::Relaxed) {
            return Ok(());
        }
        if self.terms_seen_over.get(key)?.as_deref() != Some(&lease_id[..]) {
            tracing::warn!(
                workload_id = %record.workload_id,
                lease_id = %record.lease_id,
                "the workload is stopped before the finalized chain showed the end of its lease: \
                 this stop gets no signed entry. Check that the chain can be read and that this \
                 machine's clock is right"
            );
            return Ok(());
        }
        self.term_ends.insert(key, &lease_id)?;
        self.database.flush()?;
        Ok(())
    }

    /// The marked workloads, with their leases.
    pub fn term_ends(&self) -> Result<Vec<(String, u64)>, LocalStateError> {
        let mut out = Vec::new();
        for item in self.term_ends.iter() {
            let (key, value) = item?;
            let lease_id: [u8; 8] = value
                .as_ref()
                .try_into()
                .map_err(|_| LocalStateError::CorruptEventHead("term end mark".to_string()))?;
            out.push((
                String::from_utf8_lossy(&key).into_owned(),
                u64::from_be_bytes(lease_id),
            ));
        }
        Ok(out)
    }

    /// Drops a mark whose lease did not end by its term.
    pub fn clear_term_end(&self, workload_id: &str) -> Result<(), LocalStateError> {
        self.term_ends.remove(workload_id.as_bytes())?;
        self.terms_seen_over.remove(workload_id.as_bytes())?;
        self.database.flush()?;
        Ok(())
    }

    /// Turns a mark into a pending attestation in one transaction, so a crash
    /// leaves one or the other, never both. `None` when there is no mark.
    pub fn queue_term_end(
        &self,
        workload_id: &str,
        record: &[u8],
    ) -> Result<Option<u64>, LocalStateError> {
        let id = self.database.generate_id()?;
        let queued = (&self.term_ends, &self.pending_attestations)
            .transaction(|(marks, pending)| {
                if marks.remove(workload_id.as_bytes())?.is_none() {
                    return Ok(false);
                }
                pending.insert(&id.to_be_bytes(), record)?;
                Ok::<_, ConflictableTransactionError<std::convert::Infallible>>(true)
            })
            .map_err(|error| match error {
                TransactionError::Storage(error) => LocalStateError::Storage(error),
                TransactionError::Abort(never) => match never {},
            })?;
        self.terms_seen_over.remove(workload_id.as_bytes())?;
        self.database.flush()?;
        Ok(queued.then_some(id))
    }

    /// Every pending attestation, oldest first.
    pub fn pending_attestations(&self) -> Result<Vec<(u64, Vec<u8>)>, LocalStateError> {
        let mut out = Vec::new();
        for item in self.pending_attestations.iter() {
            let (key, value) = item?;
            let mut id = [0u8; 8];
            if key.len() != 8 {
                return Err(LocalStateError::CorruptEventHead(
                    "pending attestation key".to_string(),
                ));
            }
            id.copy_from_slice(&key);
            out.push((u64::from_be_bytes(id), value.to_vec()));
        }
        Ok(out)
    }

    /// Records the accepted head for one subject and flushes it to disk
    /// before returning (sled's flush is an fsync). The head may only move
    /// forward by exactly one sequence, so a replayed or skipped advance is
    /// refused.
    pub fn advance_event_head(
        &self,
        subject_type: &str,
        subject_id: &[u8],
        sequence: u64,
        event_id: [u8; 32],
    ) -> Result<(), LocalStateError> {
        let key = event_head_key(subject_type, subject_id);
        let expected_previous = match self.event_head(subject_type, subject_id)? {
            Some((previous, _)) => previous.checked_add(1),
            None => Some(1),
        };
        if expected_previous != Some(sequence) {
            return Err(LocalStateError::EventHeadOutOfOrder(describe_key(&key)));
        }
        let mut value = Vec::with_capacity(8 + 32);
        value.extend_from_slice(&sequence.to_be_bytes());
        value.extend_from_slice(&event_id);
        self.event_heads.insert(key, value)?;
        self.database.flush()?;
        Ok(())
    }

    /// Reserves the next monotonic sequence and bounded usage window for
    /// `workload_id`, persisting the advance durably (sled, like
    /// `next_heartbeat_sequence`) before returning it -- a process
    /// restart reopens the same cursor rather than silently restarting
    /// from sequence 1 (issue #20's "restart must not be silently
    /// treated as a valid continuation" acceptance criterion: this store
    /// makes a restart a non-event for sequence continuity; the Control
    /// Plane's own monotonicity check, internal/metering, is the
    /// authoritative backstop regardless of what this store contains).
    ///
    /// The very first call for a never-before-seen `workload_id` starts
    /// the period at `now` (sequence 1) -- this store has no
    /// container-start timestamp to anchor an earlier boundary, so
    /// nothing before the first call is billed. Every later call starts
    /// where the previous one's window ended.
    ///
    /// `period_end` is bounded to `period_start + max_period_seconds`
    /// (never further than `now`), and never regresses before
    /// `period_start` even if `now` is behind it (a regressed wall
    /// clock yields a valid, zero-length window rather than an error --
    /// the sequence still advances so a later, correctly-timed call is
    /// never blocked).
    pub fn next_metering_period(
        &self,
        workload_id: &str,
        now: u64,
        max_period_seconds: u64,
    ) -> Result<MeteringPeriod, LocalStateError> {
        loop {
            let current = self.metering.get(workload_id.as_bytes())?;
            let (next_sequence, period_start) = match current.as_deref() {
                Some(bytes) => {
                    let (sequence, period_start) = decode_metering_cursor(workload_id, bytes)?;
                    let next_sequence = sequence.checked_add(1).ok_or_else(|| {
                        LocalStateError::MeteringSequenceOverflow(workload_id.to_string())
                    })?;
                    (next_sequence, period_start)
                }
                None => (1, now),
            };
            let bound = period_start.saturating_add(max_period_seconds);
            let period_end = now.min(bound).max(period_start);
            let next_bytes = encode_metering_cursor(next_sequence, period_end);
            match self.metering.compare_and_swap(
                workload_id.as_bytes(),
                current.as_deref(),
                Some(next_bytes.as_slice()),
            )? {
                Ok(()) => {
                    self.metering.flush()?;
                    return Ok(MeteringPeriod {
                        sequence: next_sequence,
                        period_start,
                        period_end,
                    });
                }
                Err(_) => continue,
            }
        }
    }

    /// Adds one period's usage to the lease's running totals and returns
    /// them. They are kept per lease and workload, so that lease numbers
    /// starting again on a new chain do not pick up old totals. Persists first: a statement is never signed with totals that a
    /// restart could lose.
    pub fn add_metering_usage(
        &self,
        workload_id: &str,
        lease_id: &str,
        usage: UsageTotals,
    ) -> Result<UsageTotals, LocalStateError> {
        self.update_metering_totals(workload_id, lease_id, |totals| totals.saturating_add(usage))
    }

    /// The running totals measured for this lease and workload so far.
    pub fn metering_totals(
        &self,
        workload_id: &str,
        lease_id: &str,
    ) -> Result<UsageTotals, LocalStateError> {
        match self
            .metering_totals
            .get(format!("{lease_id}/{workload_id}").as_bytes())?
        {
            Some(bytes) => UsageTotals::decode(&bytes)
                .ok_or_else(|| LocalStateError::CorruptMeteringTotals(lease_id.to_string())),
            None => Ok(UsageTotals::default()),
        }
    }

    /// Starts the lease's totals, and the workload's cursor, no lower than
    /// what the chain has already settled. Changes nothing on an Agent that
    /// kept its state, since the chain only settles what it signed.
    pub fn raise_metering_floor(
        &self,
        workload_id: &str,
        lease_id: &str,
        floor: MeteringFloor,
    ) -> Result<(), LocalStateError> {
        if floor.last_sequence == 0 {
            return Ok(());
        }
        self.update_metering_totals(workload_id, lease_id, |totals| totals.at_least(&floor))?;
        loop {
            let current = self.metering.get(workload_id.as_bytes())?;
            let (sequence, period_start) = match current.as_deref() {
                Some(bytes) => decode_metering_cursor(workload_id, bytes)?,
                None => (0, 0),
            };
            let next = encode_metering_cursor(
                sequence.max(floor.last_sequence),
                period_start.max(floor.last_period_end),
            );
            if current.as_deref() == Some(next.as_slice()) {
                return Ok(());
            }
            if self
                .metering
                .compare_and_swap(
                    workload_id.as_bytes(),
                    current.as_deref(),
                    Some(next.as_slice()),
                )?
                .is_ok()
            {
                self.metering.flush()?;
                return Ok(());
            }
        }
    }

    fn update_metering_totals(
        &self,
        workload_id: &str,
        lease_id: &str,
        update: impl Fn(UsageTotals) -> UsageTotals,
    ) -> Result<UsageTotals, LocalStateError> {
        let key = format!("{lease_id}/{workload_id}");
        loop {
            let current = self.metering_totals.get(key.as_bytes())?;
            let totals = match current.as_deref() {
                Some(bytes) => UsageTotals::decode(bytes)
                    .ok_or_else(|| LocalStateError::CorruptMeteringTotals(lease_id.to_string()))?,
                None => UsageTotals::default(),
            };
            let next = update(totals);
            if self
                .metering_totals
                .compare_and_swap(
                    key.as_bytes(),
                    current.as_deref(),
                    Some(next.encode().as_slice()),
                )?
                .is_ok()
            {
                self.metering_totals.flush()?;
                return Ok(next);
            }
        }
    }

    /// Makes the workload final: it is refused from now on by
    /// [`Self::reserve_workload`], whatever its phase. Persisted before the
    /// caller removes anything or sends the lease's closing call.
    /// Takes back the record a deployment created for itself, when that deployment gave up its image
    /// pull before any container or VM existed (PQ9), so the record holds no slot. Only a record still
    /// Provisioning, with no container or VM, is removed (PQ17). Returns whether a record was removed.
    pub fn withdraw_unstarted(&self, workload_id: &str) -> Result<bool, LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let Some(encoded) = self.workloads.get(workload_id.as_bytes())? else {
            return Ok(false);
        };
        let record: WorkloadRecord = serde_json::from_slice(&encoded)?;
        // PQ17: only a record still being provisioned is taken back. A Stop that wrote Stopping or
        // Stopped is a recorded decision and stays.
        if record.phase != WorkloadPhase::Provisioning
            || record.container_id.is_some()
            || record.vm_handle.is_some()
        {
            return Ok(false);
        }
        self.workloads.remove(workload_id.as_bytes())?;
        self.workloads.flush()?;
        Ok(true)
    }

    /// the VM settings the VMs were started under (the uid range, the subnet and the sockets
    /// folder). A VM's uid, address and folder come from them, so a change while a VM is not
    /// stopped is refused at start.
    pub fn vm_settings(&self) -> Result<Option<VmSettingsRecord>, LocalStateError> {
        match self.database.get(VM_SETTINGS_KEY)? {
            Some(encoded) => Ok(Some(serde_json::from_slice(&encoded)?)),
            None => Ok(None),
        }
    }

    /// records the VM settings this Agent starts its VMs under.
    pub fn store_vm_settings(&self, record: &VmSettingsRecord) -> Result<(), LocalStateError> {
        self.database
            .insert(VM_SETTINGS_KEY, serde_json::to_vec(record)?)?;
        self.database.flush()?;
        Ok(())
    }

    pub fn retire_workload(&self, workload_id: &str) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        self.retired.insert(workload_id.as_bytes(), &[1u8])?;
        self.retired.flush()?;
        Ok(())
    }

    pub fn is_retired(&self, workload_id: &str) -> Result<bool, LocalStateError> {
        Ok(self.retired.contains_key(workload_id.as_bytes())?)
    }

    /// Refuses every later [`Self::reserve_workload`] of this workload, also
    /// when it has no record yet. Both take the same lock, so once this returns
    /// a workload without a record never gets one.
    pub fn give_up_workload(&self, workload_id: &str) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        self.given_up.insert(workload_id.as_bytes(), &[1u8])?;
        self.given_up.flush()?;
        Ok(())
    }

    /// As [`Self::give_up_workload`], for this lease only: the same workload id
    /// under another lease is not refused (ADR-064 Amendment 2).
    pub fn give_up_lease_workload(
        &self,
        lease_id: &str,
        workload_id: &str,
    ) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let key = self.lease_key(format!("{lease_id}/{workload_id}").as_bytes())?;
        self.given_up_leases.insert(key, &[1u8])?;
        self.given_up_leases.flush()?;
        Ok(())
    }

    fn is_given_up_for_lease(
        &self,
        lease_id: &str,
        workload_id: &str,
    ) -> Result<bool, LocalStateError> {
        if self.given_up_leases.is_empty() {
            return Ok(false);
        }
        let key = self.lease_key(format!("{lease_id}/{workload_id}").as_bytes())?;
        Ok(self.given_up_leases.contains_key(key)?)
    }

    pub fn is_given_up(&self, workload_id: &str) -> Result<bool, LocalStateError> {
        Ok(self.given_up.contains_key(workload_id.as_bytes())?)
    }

    /// The consumer account a volume was created for.
    pub fn volume_consumer(&self, volume_name: &str) -> Result<Option<[u8; 32]>, LocalStateError> {
        account(self.volume_consumers.get(volume_name.as_bytes())?, "volume")
    }

    /// Records `consumer` as the volume's account, unless it has one. Returns
    /// whether the volume is now `consumer`'s.
    pub fn claim_volume(
        &self,
        volume_name: &str,
        consumer: [u8; 32],
    ) -> Result<bool, LocalStateError> {
        let claimed = self.volume_consumers.compare_and_swap(
            volume_name.as_bytes(),
            None::<&[u8]>,
            Some(&consumer[..]),
        )?;
        self.volume_consumers.flush()?;
        Ok(match claimed {
            Ok(()) => true,
            Err(held) => held.current.as_deref() == Some(&consumer[..]),
        })
    }

    /// The volumes recorded as `consumer`'s.
    pub fn volumes_of(&self, consumer: [u8; 32]) -> Result<Vec<String>, LocalStateError> {
        let mut names = Vec::new();
        for entry in self.volume_consumers.iter() {
            let (name, account) = entry?;
            if account.as_ref() == consumer {
                names.push(String::from_utf8_lossy(&name).into_owned());
            }
        }
        Ok(names)
    }

    /// For a deleted volume.
    pub fn forget_volume(&self, volume_name: &str) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        self.volume_lifetimes.remove(volume_name.as_bytes())?;
        self.volume_lifetimes.flush()?;
        self.volume_consumers.remove(volume_name.as_bytes())?;
        self.volume_consumers.flush()?;
        Ok(())
    }

    /// Every volume that has an account, with it.
    pub fn claimed_volumes(&self) -> Result<Vec<(String, [u8; 32])>, LocalStateError> {
        let mut volumes = Vec::new();
        for entry in self.volume_consumers.iter() {
            let (name, account) = entry?;
            if let Ok(account) = <[u8; 32]>::try_from(&account[..]) {
                volumes.push((String::from_utf8_lossy(&name).into_owned(), account));
            }
        }
        Ok(volumes)
    }

    /// What is kept about the volume's leases; empty for one nothing was recorded about.
    pub fn volume_lifetime(&self, volume_name: &str) -> Result<VolumeLifetime, LocalStateError> {
        match self.volume_lifetimes.get(volume_name.as_bytes())? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(VolumeLifetime::default()),
        }
    }

    fn store_volume_lifetime(
        &self,
        volume_name: &str,
        lifetime: &VolumeLifetime,
    ) -> Result<(), LocalStateError> {
        self.volume_lifetimes
            .insert(volume_name.as_bytes(), serde_json::to_vec(lifetime)?)?;
        self.volume_lifetimes.flush()?;
        Ok(())
    }

    /// A deployment under `lease_id` is about to mount the volume: it is in use again, and its
    /// deadline is dropped.
    pub fn note_volume_lease(
        &self,
        volume_name: &str,
        lease_id: &str,
    ) -> Result<(), LocalStateError> {
        let lease = VolumeLease {
            chain: self.genesis(),
            lease_id: lease_id.to_string(),
        };
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let mut lifetime = self.volume_lifetime(volume_name)?;
        if !lifetime.leases.contains(&lease) {
            lifetime.leases.push(lease);
        }
        lifetime.idle = None;
        self.store_volume_lifetime(volume_name, &lifetime)
    }

    /// Records the size limit a volume is created with. Only the first size is kept: a volume that
    /// exists keeps the size it was made with.
    pub fn note_volume_size(&self, volume_name: &str, bytes: i64) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let mut lifetime = self.volume_lifetime(volume_name)?;
        if lifetime.bytes.is_none() {
            lifetime.bytes = Some(bytes);
            self.store_volume_lifetime(volume_name, &lifetime)?;
        }
        Ok(())
    }

    /// The disk the named volumes hold after their leases are over and until each is erased (ADR-034
    /// Amendment 1: seven days). A volume whose size was never recorded counts as `unknown_bytes`.
    pub fn kept_named_volume_bytes(&self, unknown_bytes: i64) -> Result<i64, LocalStateError> {
        let mut total: i64 = 0;
        for entry in self.volume_lifetimes.iter() {
            let (_, value) = entry?;
            let lifetime: VolumeLifetime = serde_json::from_slice(&value)?;
            if lifetime.idle.is_some() && lifetime.erased.is_none() {
                let bytes = lifetime.bytes.unwrap_or(unknown_bytes).max(0);
                total = total.saturating_add(bytes);
            }
        }
        Ok(total)
    }

    /// Stores `next` only when nothing changed since `seen` was read. Returns whether it did.
    pub fn replace_volume_lifetime(
        &self,
        volume_name: &str,
        seen: &VolumeLifetime,
        next: &VolumeLifetime,
    ) -> Result<bool, LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        if self.volume_lifetime(volume_name)? != *seen {
            return Ok(false);
        }
        if seen != next {
            self.store_volume_lifetime(volume_name, next)?;
        }
        Ok(true)
    }

    /// The consumer account of a lease, as a verification read it from the chain.
    pub fn note_lease_consumer(
        &self,
        lease_id: &str,
        consumer: [u8; 32],
    ) -> Result<(), LocalStateError> {
        self.lease_consumers
            .insert(self.lease_key(lease_id.as_bytes())?, &consumer[..])?;
        self.lease_consumers.flush()?;
        Ok(())
    }

    /// The consumer account of a record of this chain, when it is known.
    fn record_account(&self, record: &WorkloadRecord) -> Result<Option<[u8; 32]>, LocalStateError> {
        if !self.is_named(record) {
            return Ok(None);
        }
        match record.tenant {
            Some(consumer) => Ok(Some(consumer)),
            None => self.lease_consumer(&record.lease_id),
        }
    }

    /// The account a workload is held for, when it is known. A damaged one is not known: the workload's
    /// event entries then wait in their own place, and hold no other workload's.
    pub fn workload_account(&self, workload_id: &str) -> Result<Option<[u8; 32]>, LocalStateError> {
        match self.workload(workload_id) {
            Ok(record) => match self.record_account(&record) {
                Err(LocalStateError::CorruptAccount(what)) => {
                    tracing::warn!(workload = %workload_id, what, "a workload record has a damaged account");
                    Ok(None)
                }
                account => account,
            },
            Err(LocalStateError::WorkloadNotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The workloads of this chain held under leases of `account`. A record
    /// with no known consumer belongs to no account.
    pub fn workload_ids_of(
        &self,
        account: [u8; 32],
    ) -> Result<std::collections::HashSet<String>, LocalStateError> {
        let mut ids = std::collections::HashSet::new();
        for record in self.workloads()? {
            match self.record_account(&record) {
                Ok(Some(held)) if held == account => {
                    ids.insert(record.workload_id);
                }
                Ok(_) => {}
                // One damaged record must not hide every other customer's workloads: skip it and say so.
                Err(LocalStateError::CorruptAccount(what)) => {
                    tracing::warn!(
                        workload = %record.workload_id,
                        what,
                        "skipping a workload record with a damaged account"
                    );
                }
                Err(error) => return Err(error),
            }
        }
        Ok(ids)
    }

    pub fn lease_consumer(&self, lease_id: &str) -> Result<Option<[u8; 32]>, LocalStateError> {
        account(
            self.lease_consumers
                .get(self.lease_key(lease_id.as_bytes())?)?,
            "lease",
        )
    }

    /// Forgets a wait that has not sent anything yet: the workload runs again.
    pub fn clear_pending_close(
        &self,
        genesis: &[u8; 32],
        lease_id: u64,
    ) -> Result<(), LocalStateError> {
        if self
            .closing_attempt(genesis, lease_id)?
            .is_some_and(|attempt| attempt.attempts == 0)
        {
            self.closing.remove(payout_key(genesis, Some(lease_id)))?;
            self.closing.flush()?;
        }
        Ok(())
    }

    pub fn closing_attempt(
        &self,
        genesis_hash: &[u8; 32],
        lease_id: u64,
    ) -> Result<Option<ClosingAttempt>, LocalStateError> {
        self.closing
            .get(payout_key(genesis_hash, Some(lease_id)))?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(LocalStateError::from))
            .transpose()
    }

    pub fn put_closing_attempt(
        &self,
        genesis_hash: &[u8; 32],
        lease_id: u64,
        attempt: &ClosingAttempt,
    ) -> Result<(), LocalStateError> {
        self.closing.insert(
            payout_key(genesis_hash, Some(lease_id)),
            serde_json::to_vec(attempt)?,
        )?;
        self.closing.flush()?;
        Ok(())
    }

    pub fn payout_attempt(
        &self,
        genesis_hash: &[u8; 32],
        lease_id: u64,
    ) -> Result<Option<PayoutAttempt>, LocalStateError> {
        self.payouts
            .get(payout_key(genesis_hash, Some(lease_id)))?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(LocalStateError::from))
            .transpose()
    }

    /// Counts one fee-paying call of the payout loop, a release or a closing,
    /// durably and BEFORE it is sent. Returns `false`, and counts nothing,
    /// once `limit` calls were counted in the current window of
    /// `window_blocks`. The payout loop is the only writer.
    pub fn spend_fee_budget(
        &self,
        genesis_hash: &[u8; 32],
        block: u64,
        window_blocks: u64,
        limit: u32,
    ) -> Result<bool, LocalStateError> {
        let budget_key = payout_key(genesis_hash, None);
        let mut budget = match self.payouts.get(&budget_key)? {
            Some(bytes) => serde_json::from_slice::<PayoutBudget>(&bytes)?,
            None => PayoutBudget {
                window_start: block,
                sent: 0,
            },
        };
        if block.saturating_sub(budget.window_start) >= window_blocks {
            budget = PayoutBudget {
                window_start: block,
                sent: 0,
            };
        }
        if budget.sent >= limit {
            return Ok(false);
        }
        budget.sent += 1;
        self.payouts
            .insert(budget_key, serde_json::to_vec(&budget)?)?;
        self.payouts.flush()?;
        Ok(true)
    }

    /// Records a `release_payout` call durably, BEFORE it is sent: a crash
    /// in between costs one attempt, never a second fee. Returns `false`, and
    /// records nothing, once `limit` calls were recorded in the current
    /// window of `window_blocks`. The payout loop is the only writer.
    pub fn record_payout_submission(
        &self,
        genesis_hash: &[u8; 32],
        lease_id: u64,
        release_at: u32,
        block: u64,
        window_blocks: u64,
        limit: u32,
    ) -> Result<bool, LocalStateError> {
        if !self.spend_fee_budget(genesis_hash, block, window_blocks, limit)? {
            return Ok(false);
        }
        let previous = self.payout_attempt(genesis_hash, lease_id)?;
        let attempts = match previous {
            Some(previous) if previous.release_at == release_at => {
                previous.attempts.saturating_add(1)
            }
            _ => 1,
        };
        let attempt = PayoutAttempt {
            release_at,
            attempts,
            submitted_at_block: block,
        };
        self.payouts.insert(
            payout_key(genesis_hash, Some(lease_id)),
            serde_json::to_vec(&attempt)?,
        )?;
        self.payouts.flush()?;
        Ok(true)
    }

    pub fn next_heartbeat_sequence(&self) -> Result<u64, LocalStateError> {
        loop {
            let current = self.database.get(HEARTBEAT_SEQUENCE_KEY)?;
            let sequence = match current.as_deref() {
                Some(bytes) => u64::from_be_bytes(
                    bytes
                        .try_into()
                        .map_err(|_| LocalStateError::CorruptSequence)?,
                ),
                None => 0,
            };
            let next = sequence
                .checked_add(1)
                .ok_or(LocalStateError::SequenceOverflow)?;
            let next_bytes = next.to_be_bytes();
            match self.database.compare_and_swap(
                HEARTBEAT_SEQUENCE_KEY,
                current.as_deref(),
                Some(next_bytes.as_slice()),
            )? {
                Ok(()) => {
                    self.database.flush()?;
                    return Ok(next);
                }
                Err(_) => continue,
            }
        }
    }

    /// ADR-027 §3's renewal nonce watermark, the exact same
    /// compare-and-swap pattern next_heartbeat_sequence already uses for
    /// the heartbeat sequence -- a separate counter (see
    /// RENEWAL_NONCE_KEY's doc comment), but identical durability and
    /// monotonicity guarantees.
    pub fn next_renewal_nonce(&self) -> Result<u64, LocalStateError> {
        loop {
            let current = self.database.get(RENEWAL_NONCE_KEY)?;
            let nonce = match current.as_deref() {
                Some(bytes) => u64::from_be_bytes(
                    bytes
                        .try_into()
                        .map_err(|_| LocalStateError::CorruptSequence)?,
                ),
                None => 0,
            };
            let next = nonce
                .checked_add(1)
                .ok_or(LocalStateError::SequenceOverflow)?;
            let next_bytes = next.to_be_bytes();
            match self.database.compare_and_swap(
                RENEWAL_NONCE_KEY,
                current.as_deref(),
                Some(next_bytes.as_slice()),
            )? {
                Ok(()) => {
                    self.database.flush()?;
                    return Ok(next);
                }
                Err(_) => continue,
            }
        }
    }

    /// Persists the Agent's current mTLS leaf identity (ADR-027 §2/§3),
    /// replacing whatever was stored before -- a successful renewal
    /// atomically supersedes the previous leaf certificate/key as the one
    /// used for new connections going forward, per store_leaf_certificate's
    /// single-key design (see LEAF_CERTIFICATE_KEY's doc comment).
    pub fn store_leaf_certificate(
        &self,
        certificate: &LeafCertificate,
    ) -> Result<(), LocalStateError> {
        self.store_leaf_certificate_of(None, certificate)
    }

    /// [`Self::store_leaf_certificate`] for the Portal of an account (ADR-064
    /// Amendment 2): each Portal issues its own.
    pub fn store_leaf_certificate_of(
        &self,
        portal: Option<[u8; 32]>,
        certificate: &LeafCertificate,
    ) -> Result<(), LocalStateError> {
        self.database.insert(
            leaf_key(portal),
            serde_json::to_vec(certificate)?.as_slice(),
        )?;
        self.database.flush()?;
        Ok(())
    }

    /// Returns the Agent's current mTLS leaf identity, or `None` if this
    /// Agent has never completed ADR-027 §2 enrollment (a legacy Agent on
    /// the pre-ADR-027 static-cert path, or one that hasn't run `join`
    /// with mTLS enrollment enabled yet).
    pub fn leaf_certificate(&self) -> Result<Option<LeafCertificate>, LocalStateError> {
        self.leaf_certificate_of(None)
    }

    pub fn leaf_certificate_of(
        &self,
        portal: Option<[u8; 32]>,
    ) -> Result<Option<LeafCertificate>, LocalStateError> {
        match self.database.get(leaf_key(portal))? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Reserves a capacity slot for `candidate`, counted independently
    /// per `WorkloadRuntime` (ADR-033 §6: a Docker `max_workloads` slot
    /// and a VM `max_vm_workloads` slot are never fungible with each
    /// other) -- `max_active` is `candidate.runtime`'s own ceiling
    /// (`ExecutorSettings::max_workloads` for `Container`,
    /// `max_vm_workloads` for `Vm`), and only records already stored with
    /// the *same* runtime count against it.
    /// CP11: keeps when a workload began its Running phase, and clears it when the record is not Running.
    /// Called before each write of a record, so a restart keeps the time too.
    fn note_running(&self, record: &WorkloadRecord) -> Result<(), LocalStateError> {
        if record.phase == WorkloadPhase::Running {
            if self
                .running_since
                .get(record.workload_id.as_bytes())?
                .is_none()
            {
                self.running_since
                    .insert(record.workload_id.as_bytes(), &unix_now().to_be_bytes())?;
            }
        } else {
            self.running_since.remove(record.workload_id.as_bytes())?;
        }
        Ok(())
    }

    /// CP11: the Unix time (seconds) at which a workload began its current Running phase, if it is Running.
    pub fn running_since(&self, workload_id: &str) -> Result<Option<u64>, LocalStateError> {
        Ok(self
            .running_since
            .get(workload_id.as_bytes())?
            .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_ref()).ok())
            .map(u64::from_be_bytes))
    }

    /// CP11: sets the Running time of a workload that is Running, as it was (a restart of the Agent keeps it).
    pub fn set_running_since(&self, workload_id: &str, unix: u64) -> Result<(), LocalStateError> {
        self.running_since
            .insert(workload_id.as_bytes(), &unix.to_be_bytes())?;
        Ok(())
    }

    pub fn reserve_workload(
        &self,
        candidate: &WorkloadRecord,
        max_active: usize,
    ) -> Result<Reservation, LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        if self.is_retired(&candidate.workload_id)? {
            return Err(LocalStateError::WorkloadRetired(
                candidate.workload_id.clone(),
            ));
        }
        if self.is_given_up(&candidate.workload_id)?
            || self.is_given_up_for_lease(&candidate.lease_id, &candidate.workload_id)?
        {
            return Err(LocalStateError::WorkloadGivenUp(
                candidate.workload_id.clone(),
            ));
        }
        if let Some(encoded) = self.workloads.get(candidate.workload_id.as_bytes())? {
            let existing: WorkloadRecord = serde_json::from_slice(&encoded)?;
            if existing.spec_hash != candidate.spec_hash || self.is_from_another_chain(&existing) {
                return Err(LocalStateError::WorkloadConflict(
                    candidate.workload_id.clone(),
                ));
            }
            // A Failed or Lost record holds no slot: retrying it needs a
            // free one again.
            if matches!(existing.phase, WorkloadPhase::Failed | WorkloadPhase::Lost) {
                if !existing.holds_slot() {
                    self.check_capacity(candidate.runtime, max_active)?;
                }
                // Nothing was ever created for it, so the retry starts
                // from the new request and takes the slot now.
                if existing.container_id.is_none() && existing.vm_handle.is_none() {
                    self.note_running(candidate)?;
                    self.workloads.insert(
                        candidate.workload_id.as_bytes(),
                        serde_json::to_vec(&self.on_this_chain(candidate))?,
                    )?;
                    self.workloads.flush()?;
                }
            }
            return Ok(Reservation::Existing);
        }
        self.check_new_order(&candidate.lease_id)?;
        self.check_capacity(candidate.runtime, max_active)?;
        self.note_running(candidate)?;
        self.workloads.insert(
            candidate.workload_id.as_bytes(),
            serde_json::to_vec(&self.on_this_chain(candidate))?,
        )?;
        self.workloads.flush()?;
        Ok(Reservation::New)
    }

    fn check_capacity(
        &self,
        runtime: WorkloadRuntime,
        max_active: usize,
    ) -> Result<(), LocalStateError> {
        let active = self
            .workloads
            .iter()
            .values()
            .map(|value| -> Result<_, LocalStateError> {
                Ok(serde_json::from_slice::<WorkloadRecord>(&value?)?)
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|record| record.runtime == runtime && record.holds_slot())
            // Stopped with its data kept: it uses no CPU and no memory.
            .filter(|record| {
                record.phase != WorkloadPhase::Failed || !self.is_from_another_chain(record)
            })
            .count();
        if active >= max_active {
            return Err(LocalStateError::WorkloadCapacity(max_active));
        }
        Ok(())
    }

    /// Record a lease's rotation binding at deploy (ADR-051 §4). Write-once:
    /// an existing binding that differs is refused, never replaced, so a
    /// later deploy cannot swap in another tenant's TSI key.
    /// Records a pending database placement's volume (ADR-075 Amendment 1), before anything is
    /// created. A later lease-end stop sets its deadline with `retain_volume_until`.
    /// records that a container was created for this database. A database whose container is later
    /// gone still ran, so its volume keeps the retention period.
    pub fn note_container_created(&self, workload_id: &str) -> Result<(), LocalStateError> {
        self.created.insert(workload_id.as_bytes(), &[1u8][..])?;
        self.created.flush()?;
        Ok(())
    }

    /// Records the mesh role of a workload's container. Written at the deploy, from the signed spec.
    pub fn set_mesh_role(
        &self,
        workload_id: &str,
        role: MeshRoleRecord,
    ) -> Result<(), LocalStateError> {
        self.mesh_roles
            .insert(workload_id.as_bytes(), &[role.byte()][..])?;
        self.mesh_roles.flush()?;
        Ok(())
    }

    /// Records that a managed database's first start completed.
    /// Writes the setup record "started" before a setup run: genesis and lease, flushed. A record that is
    /// already complete is never moved back.
    pub fn note_setup_started(
        &self,
        workload_id: &str,
        genesis: &[u8; 32],
        lease: u64,
    ) -> Result<(), LocalStateError> {
        if self.setup_record(workload_id)?.is_some_and(|r| r.complete) {
            return Err(LocalStateError::CorruptMeshRole(workload_id.to_string()));
        }
        self.database_setup.insert(
            workload_id.as_bytes(),
            setup_bytes(1, genesis, lease).as_slice(),
        )?;
        self.database_setup.flush()?;
        Ok(())
    }

    /// Moves the setup record to "complete", after the marker is on disk. Refused unless it was started
    /// for the same genesis and lease.
    pub fn note_setup_complete(
        &self,
        workload_id: &str,
        genesis: &[u8; 32],
        lease: u64,
    ) -> Result<(), LocalStateError> {
        match self.setup_record(workload_id)? {
            Some(r) if &r.genesis == genesis && r.lease == lease => {
                self.database_setup.insert(
                    workload_id.as_bytes(),
                    setup_bytes(2, genesis, lease).as_slice(),
                )?;
                self.database_setup.flush()?;
                Ok(())
            }
            _ => Err(LocalStateError::CorruptMeshRole(workload_id.to_string())),
        }
    }

    /// The setup record of a database, or `None` when none was written.
    pub fn setup_record(
        &self,
        workload_id: &str,
    ) -> Result<Option<SetupRecordState>, LocalStateError> {
        let Some(bytes) = self.database_setup.get(workload_id.as_bytes())? else {
            return Ok(None);
        };
        let b = bytes.as_ref();
        if b.len() != 41 || !(b[0] == 1 || b[0] == 2) {
            return Err(LocalStateError::CorruptMeshRole(workload_id.to_string()));
        }
        let mut genesis = [0u8; 32];
        genesis.copy_from_slice(&b[1..33]);
        let mut lease = [0u8; 8];
        lease.copy_from_slice(&b[33..41]);
        Ok(Some(SetupRecordState {
            complete: b[0] == 2,
            genesis,
            lease: u64::from_be_bytes(lease),
        }))
    }

    /// Removes a setup record (only after its data directory is gone).
    pub fn forget_setup_record(&self, workload_id: &str) -> Result<(), LocalStateError> {
        self.database_setup.remove(workload_id.as_bytes())?;
        self.database_setup.flush()?;
        Ok(())
    }

    pub fn note_database_started(&self, workload_id: &str) -> Result<(), LocalStateError> {
        self.database_started
            .insert(workload_id.as_bytes(), &[1u8][..])?;
        self.database_started.flush()?;
        Ok(())
    }

    /// Whether a managed database's first start completed on this Agent, as the disk holds it now.
    pub fn database_started(&self, workload_id: &str) -> Result<bool, LocalStateError> {
        match self.database_started.get(workload_id.as_bytes())? {
            None => Ok(false),
            Some(bytes) if bytes.as_ref() == [1u8] => Ok(true),
            Some(_) => Err(LocalStateError::CorruptMeshRole(workload_id.to_string())),
        }
    }

    /// The stored mesh role. `Ok(None)` for a record written before roles existed; `Err` when the stored
    /// value cannot be read, which the mesh must treat as unknown (never attached).
    pub fn mesh_role(&self, workload_id: &str) -> Result<Option<MeshRoleRecord>, LocalStateError> {
        match self.mesh_roles.get(workload_id.as_bytes())? {
            None => Ok(None),
            Some(bytes) => MeshRoleRecord::from_byte(&bytes)
                .map(Some)
                .ok_or_else(|| LocalStateError::CorruptMeshRole(workload_id.to_string())),
        }
    }

    /// whether a container was ever created for this database on this Agent.
    pub fn container_was_created(&self, workload_id: &str) -> Result<bool, LocalStateError> {
        Ok(self.created.get(workload_id.as_bytes())?.is_some())
    }

    pub fn begin_volume_retention(
        &self,
        workload_id: &str,
        entry: &VolumeRetention,
    ) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        self.retention
            .insert(workload_id.as_bytes(), serde_json::to_vec(entry)?)?;
        self.retention.flush()?;
        Ok(())
    }

    /// Records a database volume whose end had no tenant and no retention entry: the volume is kept, and
    /// each start reports it.
    pub fn note_unowned_database_volume(&self, workload_id: &str) -> Result<(), LocalStateError> {
        self.unowned.insert(
            workload_id.as_bytes(),
            database_volume_name(workload_id).as_bytes(),
        )?;
        self.unowned.flush()?;
        Ok(())
    }

    /// Drops the note of an unowned database volume, once an operator has ended the volume.
    pub fn forget_unowned_database_volume(&self, workload_id: &str) -> Result<(), LocalStateError> {
        self.unowned.remove(workload_id.as_bytes())?;
        self.unowned.flush()?;
        Ok(())
    }

    /// The database volumes that are kept with no retention entry, as (record id, volume name).
    pub fn unowned_database_volumes(&self) -> Result<Vec<(String, String)>, LocalStateError> {
        let mut out = Vec::new();
        for item in self.unowned.iter() {
            let (key, value) = item?;
            out.push((
                String::from_utf8_lossy(&key).into_owned(),
                String::from_utf8_lossy(&value).into_owned(),
            ));
        }
        Ok(out)
    }

    /// a database that starts again forgets its old end: its deadline and its chain reading go, so the
    /// next end writes a new one instead of keeping the earlier, shorter one.
    pub fn clear_volume_end(&self, workload_id: &str) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let Some(bytes) = self.retention.get(workload_id.as_bytes())? else {
            return Ok(());
        };
        let mut entry: VolumeRetention = serde_json::from_slice(&bytes)?;
        entry.retained_until = None;
        entry.chain_until = None;
        entry.chain_period_secs = 0;
        self.retention
            .insert(workload_id.as_bytes(), serde_json::to_vec(&entry)?)?;
        self.retention.flush()?;
        Ok(())
    }

    /// forgets that a container was created, once its volume is gone, so a later entry does not
    /// claim a volume that no longer exists.
    pub fn forget_container_created(&self, workload_id: &str) -> Result<(), LocalStateError> {
        self.created.remove(workload_id.as_bytes())?;
        self.created.flush()?;
        // the mesh role and the first-start mark go with the container's record.
        self.mesh_roles.remove(workload_id.as_bytes())?;
        self.mesh_roles.flush()?;
        self.clear_database_started(workload_id)
    }

    /// removes a database's first-start mark. A create and a forget both clear it.
    pub fn clear_database_started(&self, workload_id: &str) -> Result<(), LocalStateError> {
        self.database_started.remove(workload_id.as_bytes())?;
        self.database_started.flush()?;
        Ok(())
    }

    /// The one function that ends a managed database's volume retention: every end, whatever its reason,
    /// goes through here. It always writes the retention: a missing entry is made from the tenant, and an
    /// entry keeps the first deadline and the longest chain period it was given, so a later end cannot shorten
    /// a retention. `ran` is false only for a database proven never to have started. Returns false when no
    /// entry exists and no tenant is given: the volume then has no entry, so the sweep keeps it.
    pub fn end_database_retention(
        &self,
        workload_id: &str,
        tenant: Option<[u8; 32]>,
        ran: bool,
        until_if_unset: i64,
    ) -> Result<bool, LocalStateError> {
        if !is_database_record_id(workload_id) {
            return Ok(false);
        }
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let existing: Option<VolumeRetention> = match self.retention.get(workload_id.as_bytes())? {
            Some(bytes) => Some(serde_json::from_slice(&bytes)?),
            None => None,
        };
        let mut entry = match (existing, tenant) {
            (Some(entry), _) => entry,
            (None, Some(tenant)) => VolumeRetention {
                tenant,
                volume_name: database_volume_name(workload_id),
                retained_until: None,
                volume_bytes: 0,
                chain_period_secs: 0,
                chain_until: None,
            },
            (None, None) => return Ok(false),
        };
        if entry.retained_until.is_none() {
            entry.retained_until = Some(until_if_unset);
        }
        // the chain clock keeps the longest period, counted from its anchor. An anchor already set is
        // moved by the new period, so the chain and the host protect the data until the same date.
        let anchor = entry
            .chain_until
            .map(|until| until - entry.chain_period_secs);
        // The period comes from the chain's own reading, not from the host's clock: an anchored date is then
        // the later of the chain's reading plus the period and the host's deadline (see anchor_volume_chain).
        let period = if ran || entry.chain_period_secs > 0 {
            DATABASE_VOLUME_RETENTION_SECS
        } else {
            0
        };
        if period > entry.chain_period_secs {
            entry.chain_period_secs = period;
            if let Some(anchor) = anchor {
                let by_period = anchor.saturating_add(period);
                let by_host = entry.retained_until.unwrap_or(i64::MIN);
                entry.chain_until = Some(by_period.max(by_host));
            }
        }
        self.retention
            .insert(workload_id.as_bytes(), serde_json::to_vec(&entry)?)?;
        self.retention.flush()?;
        // An entry now exists, so the volume is no longer unowned.
        self.unowned.remove(workload_id.as_bytes())?;
        self.unowned.flush()?;
        Ok(true)
    }

    /// anchors the volume's end in the finalized chain's time: the first reading after the end plus its
    /// period. An anchor already set stays. Returns the entry, if there is one.
    pub fn anchor_volume_chain(
        &self,
        workload_id: &str,
        chain_now: i64,
    ) -> Result<Option<VolumeRetention>, LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let Some(bytes) = self.retention.get(workload_id.as_bytes())? else {
            return Ok(None);
        };
        let mut entry: VolumeRetention = serde_json::from_slice(&bytes)?;
        if entry.chain_until.is_none() {
            // The chain's date is never earlier than the host's deadline, so the host's clock cannot make the
            // volume go before the chain has agreed to it.
            let by_period = chain_now.saturating_add(entry.chain_period_secs);
            let by_host = entry.retained_until.unwrap_or(i64::MIN);
            entry.chain_until = Some(by_period.max(by_host));
            self.retention
                .insert(workload_id.as_bytes(), serde_json::to_vec(&entry)?)?;
            self.retention.flush()?;
        }
        Ok(Some(entry))
    }

    /// ADR-075 Amendment 2: the database that holds (tenant, group id) on this Agent, if any.
    pub fn database_group_holder(
        &self,
        tenant: &[u8; 32],
        group: &[u8; 32],
    ) -> Result<Option<String>, LocalStateError> {
        let key = group_claim_key(tenant, group);
        Ok(self
            .group_claims
            .get(key)?
            .map(|value| String::from_utf8_lossy(&value).into_owned()))
    }

    /// ADR-075 Amendment 2: claims (tenant, group id) for `workload_id`. False when another database
    /// holds it; a second database with the same tenant and group id is refused.
    pub fn claim_database_group(
        &self,
        tenant: &[u8; 32],
        group: &[u8; 32],
        workload_id: &str,
    ) -> Result<bool, LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let key = group_claim_key(tenant, group);
        if let Some(held) = self.group_claims.get(&key)? {
            return Ok(held.as_ref() == workload_id.as_bytes());
        }
        self.group_claims.insert(key, workload_id.as_bytes())?;
        self.group_claims.flush()?;
        Ok(true)
    }

    /// Records that `volume` was created and has not yet been given to its image's user. Written before
    /// the volume's owner is set, so a crash in between leaves the mark for the next deploy.
    pub fn mark_volume_owner_pending(&self, volume: &str) -> Result<(), LocalStateError> {
        self.volume_owner_pending
            .insert(volume.as_bytes(), &[1u8][..])?;
        self.volume_owner_pending.flush()?;
        Ok(())
    }

    /// Whether `volume` is still waiting for its owner to be set.
    pub fn volume_owner_is_pending(&self, volume: &str) -> Result<bool, LocalStateError> {
        Ok(self.volume_owner_pending.contains_key(volume.as_bytes())?)
    }

    /// Clears the mark once the volume's owner is set, or once a container has received the volume.
    pub fn clear_volume_owner_pending(&self, volume: &str) -> Result<(), LocalStateError> {
        self.volume_owner_pending.remove(volume.as_bytes())?;
        self.volume_owner_pending.flush()?;
        Ok(())
    }

    /// ADR-075 Amendment 2: every (tenant, group id, database) this Agent holds, for the epoch timer.
    pub fn database_group_claims(&self) -> Result<Vec<GroupClaim>, LocalStateError> {
        let mut out = Vec::new();
        for item in self.group_claims.iter() {
            let (key, value) = item?;
            if key.len() != 64 {
                continue;
            }
            let mut tenant = [0u8; 32];
            let mut group = [0u8; 32];
            tenant.copy_from_slice(&key[..32]);
            group.copy_from_slice(&key[32..]);
            out.push((tenant, group, String::from_utf8_lossy(&value).into_owned()));
        }
        Ok(out)
    }

    /// Releases the group claim of `workload_id`, whatever group it held (a withdrawn or failed create).
    pub fn release_database_groups_of(&self, workload_id: &str) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        for item in self.group_claims.iter() {
            let (key, value) = item?;
            if value.as_ref() == workload_id.as_bytes() {
                self.group_claims.remove(key)?;
            }
        }
        self.group_claims.flush()?;
        Ok(())
    }

    /// Records that the Agent stopped this workload for lost isolation. Survives an Agent restart.
    pub fn mark_isolation_stop(&self, workload_id: &str) -> Result<(), LocalStateError> {
        self.isolation_stops
            .insert(workload_id.as_bytes(), &[1u8][..])?;
        self.isolation_stops.flush()?;
        Ok(())
    }

    /// Forgets that stop: the workload runs again, or its own stop was asked for.
    pub fn clear_isolation_stop(&self, workload_id: &str) -> Result<(), LocalStateError> {
        if self
            .isolation_stops
            .remove(workload_id.as_bytes())?
            .is_some()
        {
            self.isolation_stops.flush()?;
        }
        Ok(())
    }

    /// Whether the Agent stopped this workload for lost isolation, and it has not run since.
    pub fn is_isolation_stop(&self, workload_id: &str) -> Result<bool, LocalStateError> {
        Ok(self.isolation_stops.contains_key(workload_id.as_bytes())?)
    }

    /// records that the write gate stopped this database. Survives an Agent restart.
    pub fn mark_gate_stop(&self, workload_id: &str) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        self.gate_stops.insert(workload_id.as_bytes(), &[1u8][..])?;
        self.gate_stops.flush()?;
        Ok(())
    }

    /// clears the gate's stop record, once the database runs again.
    pub fn clear_gate_stop(&self, workload_id: &str) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        self.gate_stops.remove(workload_id.as_bytes())?;
        self.gate_stops.flush()?;
        Ok(())
    }

    /// the databases whose stop the write gate made. A tenant's own stop is never listed.
    pub fn gate_stopped_ids(&self) -> Result<Vec<String>, LocalStateError> {
        let mut out = Vec::new();
        for item in self.gate_stops.iter() {
            let (key, _) = item?;
            out.push(String::from_utf8_lossy(&key).into_owned());
        }
        Ok(out)
    }

    /// The retained-volume entries, with their workload ids.
    ///: every retention entry, an undecodable one as its own error, so that one bad entry does not stop
    /// the rest from being read.
    pub fn volume_retention_entries(&self) -> Result<RetentionEntries, LocalStateError> {
        let mut out = Vec::new();
        for item in self.retention.iter() {
            let (key, value) = item?;
            let workload_id = String::from_utf8_lossy(&key).into_owned();
            out.push((
                workload_id,
                serde_json::from_slice(&value).map_err(LocalStateError::from),
            ));
        }
        Ok(out)
    }

    pub fn volume_retentions(&self) -> Result<Vec<(String, VolumeRetention)>, LocalStateError> {
        let mut out = Vec::new();
        for item in self.retention.iter() {
            let (key, value) = item?;
            let workload_id = String::from_utf8_lossy(&key).into_owned();
            out.push((workload_id, serde_json::from_slice(&value)?));
        }
        Ok(out)
    }

    /// The bytes of disk the retained volumes hold: their size limits, summed for every entry that
    /// has reached its retention deadline setting (retained, not pending).
    pub fn retained_volume_bytes(&self) -> Result<i64, LocalStateError> {
        let mut total: i64 = 0;
        for (_, entry) in self.volume_retentions()? {
            if entry.retained_until.is_some() {
                total = total.saturating_add(entry.volume_bytes.max(0));
            }
        }
        Ok(total)
    }

    /// The bytes every database volume on this Agent holds or has been promised: pending placements
    /// and retained volumes alike. A new placement is admitted only if it fits beside them.
    pub fn database_volume_bytes_held(&self) -> Result<i64, LocalStateError> {
        let mut total: i64 = 0;
        for (_, entry) in self.volume_retentions()? {
            total = total.saturating_add(entry.volume_bytes.max(0));
        }
        Ok(total)
    }

    /// Drops an entry once its volume is wiped, or once its placement failed before any volume
    /// was created.
    pub fn end_volume_retention(&self, workload_id: &str) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        self.retention.remove(workload_id.as_bytes())?;
        self.retention.flush()?;
        Ok(())
    }

    pub fn store_rotation_binding(
        &self,
        lease_id: &str,
        binding: &RotationBinding,
    ) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let encoded = serde_json::to_vec(binding)?;
        let key = self.lease_key(lease_id.as_bytes())?;
        if let Some(existing) = self.rotations.get(&key)? {
            if existing.as_ref() == encoded.as_slice() {
                return Ok(());
            }
            let existing: RotationBinding = serde_json::from_slice(&existing)?;
            // The chain started over from the same spec: this is another lease.
            let other_lease = matches!(
                (existing.commitment, binding.commitment),
                (Some(old), Some(new)) if old != new
            );
            // Written before the commitment was: the rest decides.
            let same = existing.commitment.is_none()
                && existing.tsi_public_key == binding.tsi_public_key
                && existing.secret_names == binding.secret_names;
            if same || other_lease {
                self.adopted.remove(&key)?;
                self.rotations.insert(key, encoded)?;
                self.rotations.flush()?;
                return Ok(());
            }
            return Err(LocalStateError::RotationBindingConflict(
                lease_id.to_string(),
            ));
        }
        self.rotations.insert(key, encoded)?;
        self.rotations.flush()?;
        Ok(())
    }

    /// Every stored rotation binding, with its lease id. A key that is not a
    /// lease id is an error: the tree is written only by `store_rotation_binding`.
    pub fn rotation_bindings(&self) -> Result<Vec<(u64, RotationBinding)>, LocalStateError> {
        let mut bindings = Vec::new();
        for (key, value) in self.lease_entries(&self.rotations)? {
            let lease_id = std::str::from_utf8(&key)
                .ok()
                .and_then(|text| text.parse::<u64>().ok())
                .ok_or_else(|| LocalStateError::CorruptRotationKey)?;
            bindings.push((lease_id, serde_json::from_slice(&value)?));
        }
        Ok(bindings)
    }

    /// Drop a lease's rotation binding once the lease has ended (SU6). Removing
    /// an absent binding is a no-op.
    pub fn remove_rotation_binding(&self, lease_id: &str) -> Result<(), LocalStateError> {
        self.rotations
            .remove(self.lease_key(lease_id.as_bytes())?)?;
        Ok(())
    }

    /// The lease's rotation binding, or `None` for a lease deployed without
    /// one (such a lease cannot rotate).
    pub fn rotation_binding(
        &self,
        lease_id: &str,
    ) -> Result<Option<RotationBinding>, LocalStateError> {
        match self.rotations.get(self.lease_key(lease_id.as_bytes())?)? {
            Some(encoded) => Ok(Some(serde_json::from_slice(&encoded)?)),
            None => Ok(None),
        }
    }

    pub fn workload(&self, workload_id: &str) -> Result<WorkloadRecord, LocalStateError> {
        let encoded = self
            .workloads
            .get(workload_id.as_bytes())?
            .ok_or_else(|| LocalStateError::WorkloadNotFound(workload_id.to_string()))?;
        Ok(serde_json::from_slice(&encoded)?)
    }

    /// Marks a workload stopped if its record still says that it runs or stops. Nothing
    /// else of the record changes, and a phase that whoever stopped it wrote stays. A
    /// database keeps its volume for its retention, so its phase is `Retained`.
    pub fn note_stopped(&self, workload_id: &str) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let mut record = self.workload(workload_id)?;
        if !matches!(
            record.phase,
            WorkloadPhase::Running | WorkloadPhase::Stopping
        ) {
            return Ok(());
        }
        record.phase = if is_database_record_id(workload_id) {
            WorkloadPhase::Retained
        } else {
            WorkloadPhase::Stopped
        };
        self.note_running(&record)?;
        self.workloads
            .insert(workload_id.as_bytes(), serde_json::to_vec(&record)?)?;
        self.workloads.flush()?;
        Ok(())
    }

    pub fn store_workload(&self, record: &WorkloadRecord) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let Some(stored) = self.workloads.get(record.workload_id.as_bytes())? else {
            return Err(LocalStateError::WorkloadNotFound(
                record.workload_id.clone(),
            ));
        };
        // The caller's copy may be older than the moment the chain was named.
        let mut record = record.clone();
        let stored: WorkloadRecord = serde_json::from_slice(&stored)?;
        record.chain = stored.chain;
        // Or older than the last move of the lease's end.
        if stored.first_lease_end.is_some() && stored.lease_id == record.lease_id {
            record.first_lease_end = stored.first_lease_end;
            record.lease_end = record.lease_end.max(stored.lease_end);
        }
        self.note_running(&record)?;
        self.workloads
            .insert(record.workload_id.as_bytes(), serde_json::to_vec(&record)?)?;
        self.workloads.flush()?;
        Ok(())
    }

    /// ADR-028 Amendment 1: moves the end of a workload's lease later, to at most
    /// `longest` seconds after its first estimate. Never earlier. `None` when
    /// nothing changed.
    pub fn postpone_lease_end(
        &self,
        workload_id: &str,
        lease_id: &str,
        end: i64,
        longest: i64,
    ) -> Result<Option<MovedLeaseEnd>, LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let Some(encoded) = self.workloads.get(workload_id.as_bytes())? else {
            return Err(LocalStateError::WorkloadNotFound(workload_id.to_string()));
        };
        let mut record: WorkloadRecord = serde_json::from_slice(&encoded)?;
        let Some(current) = record.lease_end else {
            return Ok(None);
        };
        let first = record.first_lease_end.unwrap_or(current);
        let end = end.min(first.saturating_add(longest));
        if record.lease_id != lease_id || record.phase.is_over() || end <= current {
            return Ok(None);
        }
        let moved = MovedLeaseEnd {
            end,
            first: record.first_lease_end.is_none(),
        };
        record.first_lease_end = Some(first);
        record.lease_end = Some(end);
        self.workloads
            .insert(workload_id.as_bytes(), serde_json::to_vec(&record)?)?;
        self.workloads.flush()?;
        Ok(Some(moved))
    }

    /// Records what a verified deploy left on the workload it just started.
    /// Nothing is written unless it still runs that container, so a stop that
    /// came in between wins.
    pub fn set_verified_deploy(
        &self,
        workload_id: &str,
        container_id: &str,
        deploy: VerifiedDeploy,
    ) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let Some(encoded) = self.workloads.get(workload_id.as_bytes())? else {
            return Err(LocalStateError::WorkloadNotFound(workload_id.to_string()));
        };
        let mut record: WorkloadRecord = serde_json::from_slice(&encoded)?;
        if record.phase != WorkloadPhase::Running
            || record.container_id.as_deref() != Some(container_id)
        {
            return Ok(());
        }
        record.verified_deploy = Some(deploy);
        self.commitments
            .insert(commitment_key(&record), &deploy.commitment)?;
        self.note_running(&record)?;
        self.workloads
            .insert(workload_id.as_bytes(), serde_json::to_vec(&record)?)?;
        self.workloads.flush()?;
        Ok(())
    }

    /// ADR-075 Amendment 1, the tenant's stop: every managed database of `lease_id` that is still starting
    /// or running keeps its volume for the retention period and becomes Retained. Each step is recorded
    /// before the next: the retention first, then the phase. A Retained database is never started again by
    /// the start loop, and its data stays. Returns the databases it retained.
    pub fn retain_databases_of_lease(
        &self,
        lease_id: &str,
        until_unix: i64,
    ) -> Result<Vec<String>, LocalStateError> {
        let ids: Vec<String> = self
            .workloads()?
            .into_iter()
            .filter(|record| {
                is_database_record_id(&record.workload_id)
                    && record.lease_id == lease_id
                    && matches!(
                        // a paused database (Fenced) is retained too; its container is already stopped.
                        record.phase,
                        WorkloadPhase::Starting | WorkloadPhase::Running | WorkloadPhase::Fenced
                    )
            })
            .map(|record| record.workload_id)
            .collect();
        for id in &ids {
            // these databases ran or were about to run: the chain's clock keeps them the retention period.
            // the tenant is passed, so a database without an entry gets one; the lease's stop is not
            // held up by it. With no tenant either, the volume is kept and noted as unowned, as the other ends do.
            let mut record = self.workload(id)?;
            if !self.end_database_retention(id, record.tenant, true, until_unix)? {
                self.note_unowned_database_volume(id)?;
            }
            record.phase = WorkloadPhase::Retained;
            self.store_workload(&record)?;
        }
        Ok(ids)
    }

    /// ADR-058: names the managed database's container as the workload's own container, so the lease's
    /// consumers find the container that runs. The workload is Starting with that container from now on.
    pub fn attach_database_container(
        &self,
        workload_id: &str,
        container_id: &str,
    ) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        let Some(encoded) = self.workloads.get(workload_id.as_bytes())? else {
            return Err(LocalStateError::WorkloadNotFound(workload_id.to_string()));
        };
        let mut record: WorkloadRecord = serde_json::from_slice(&encoded)?;
        record.container_id = Some(container_id.to_string());
        record.phase = WorkloadPhase::Starting;
        self.workloads
            .insert(workload_id.as_bytes(), serde_json::to_vec(&record)?)?;
        self.workloads.flush()?;
        Ok(())
    }

    pub fn workloads(&self) -> Result<Vec<WorkloadRecord>, LocalStateError> {
        self.workloads
            .iter()
            .values()
            .map(|value| -> Result<_, LocalStateError> {
                Ok(serde_json::from_slice::<WorkloadRecord>(&value?)?)
            })
            .collect()
    }

    /// Issue #228 Phase A slice 2 (design §3.3 check 4): a READ-ONLY scan of
    /// the workload records bound to one `lease_id` (the decimal-string form
    /// `DeployRequest`/`WorkloadRecord` carry). No schema change, no new sled
    /// structure -- the same `workloads-v1` tree [`LocalState::workloads`]
    /// already scans; the filter lives here so check 4's "one lease <-> one
    /// workload" lookup has one implementation.
    pub fn workloads_for_lease(
        &self,
        lease_id: &str,
    ) -> Result<Vec<WorkloadRecord>, LocalStateError> {
        Ok(self
            .chain_workloads()?
            .into_iter()
            .filter(|record| record.lease_id == lease_id)
            .collect())
    }

    /// Owner directive 2026-12-09 (ADR-044 Amendment 1, PR #306): whether
    /// this Agent has EVER observed a provider bond satisfying
    /// `MinProviderStake` (at or above the minimum, in finalized state).
    ///
    /// The directive: « il ne doit pas redéposer la caution après la sortie
    /// de l'opérateur » -- the Agent must never re-place a bond the operator
    /// released. `unbond`/`withdraw_unbonded` are operator decisions
    /// (Amendment 1 rule 1), and the daemon's automatic bond loop must not
    /// override one. The marker distinguishes the two "no bond" states the
    /// finalized chain alone cannot: "never bonded / fresh chain" (auto-bond
    /// OK -- Amendment 1 rule 2) vs "a satisfied bond was released" (NO
    /// automatic re-bond -- the named degraded state reports it, and only an
    /// explicit `agent-cli bond` re-places).
    ///
    /// DURABLE on purpose: "must not re-place after the release" includes a
    /// daemon restart AFTER an unbond -- the marker lives in this sled store
    /// (the same durability class as the heartbeat sequence and the leaf
    /// certificate), so a restarted daemon still knows.
    ///
    /// Written by whoever observes or places a satisfied bond: the daemon's
    /// auto-bond loop ([`agent_chain::bond::bond_auto_tick`]) and the
    /// explicit one-shots (`agent-cli bond`, the join flow's bond step).
    /// The chain carries no trace of a withdrawn bond (the pallet removes
    /// the record), so this Agent's own durable memory is the only available
    /// record -- a release completing entirely outside every observation
    /// window of this Agent is indistinguishable from a fresh chain on-chain
    /// (named residual in the PR body).
    ///
    /// Keyed by the chain's genesis hash (issue #331): the marker only ever
    /// speaks for the chain it was observed on. A marker recorded on another
    /// genesis is ABSENT here -- a fresh chain is never suppressed by a
    /// previous chain's satisfied bond.
    pub fn bond_satisfied_observed(
        &self,
        genesis_hash: &[u8; 32],
    ) -> Result<bool, LocalStateError> {
        Ok(self
            .database
            .contains_key(bond_satisfied_key(genesis_hash))?)
    }

    /// Whether the PRE-#331 unkeyed marker (`bond_satisfied_observed`) is
    /// present. It is read only to refuse automatic re-bonding (issue #355):
    /// it does not say which chain it was observed on, so it is never
    /// treated as a genesis-keyed marker and never migrated silently. The
    /// explicit operator bond records the keyed marker, which resolves it.
    pub fn legacy_bond_satisfied_marker_present(&self) -> Result<bool, LocalStateError> {
        Ok(self.database.contains_key(LEGACY_BOND_SATISFIED_KEY)?)
    }

    /// Test seam: writes the pre-#331 unkeyed marker, the state a
    /// pre-upgrade Agent leaves behind. Production code never calls this.
    #[doc(hidden)]
    pub fn seed_legacy_bond_satisfied_marker_for_tests(&self) -> Result<(), LocalStateError> {
        self.database.insert(LEGACY_BOND_SATISFIED_KEY, &[1u8])?;
        self.database.flush()?;
        Ok(())
    }

    /// Records the durable bond-satisfied marker (see
    /// [`LocalState::bond_satisfied_observed`]). Idempotent: the marker is a
    /// presence fact, recorded once and never cleared by the Agent (clearing
    /// it would re-arm automatic re-bonding after a release -- exactly what
    /// the directive forbids; only an operator wiping the Agent's state
    /// directory resets it, a deliberate act).
    pub fn record_bond_satisfied_observed(
        &self,
        genesis_hash: &[u8; 32],
    ) -> Result<(), LocalStateError> {
        self.database
            .insert(bond_satisfied_key(genesis_hash), &[1u8])?;
        self.database.flush()?;
        Ok(())
    }
}

/// What the pull watcher has read of one chain's leases, so that it reads each
/// of them once (ADR-044 Amendment 12). Only a saving: without it, everything is
/// read again.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LeaseIndex {
    /// The lowest lease number placed by the chain that is not read yet.
    pub next_unread: u64,
    /// This Agent's leases below it that may still need something.
    pub open: std::collections::BTreeSet<u64>,
    /// Where the walk of the `Leases` map goes on, exclusive; `None` starts it over.
    pub map_cursor: Option<Vec<u8>>,
}

impl LocalState {
    /// What was read of this chain's leases, if anything was saved.
    pub fn lease_index(
        &self,
        genesis_hash: &[u8; 32],
    ) -> Result<Option<LeaseIndex>, LocalStateError> {
        let stored = self
            .database
            .get([LEASE_INDEX_KEY_PREFIX, genesis_hash].concat())?;
        Ok(stored
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose()?)
    }

    pub fn store_lease_index(
        &self,
        genesis_hash: &[u8; 32],
        index: &LeaseIndex,
    ) -> Result<(), LocalStateError> {
        self.database.insert(
            [LEASE_INDEX_KEY_PREFIX, genesis_hash].concat(),
            serde_json::to_vec(index)?,
        )?;
        self.database.flush()?;
        Ok(())
    }
}

/// The genesis-keyed marker key (issue #331): `prefix ++ genesis_hash`.
fn bond_satisfied_key(genesis_hash: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(BOND_SATISFIED_KEY_PREFIX.len() + 32);
    key.extend_from_slice(BOND_SATISFIED_KEY_PREFIX);
    key.extend_from_slice(genesis_hash);
    key
}

/// A function a verified spec registered (ADR-045 Amendment 5). Stored so a
/// restarted Agent re-registers it: the pull watcher does not re-deliver a
/// confirmed lease with no workload record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredFunction {
    pub lease_id: u64,
    pub image_digest: String,
    pub memory_mb: u32,
    pub max_duration_ms: u64,
    pub lease_end_unix: u64,
}

impl LocalState {
    pub fn store_function(&self, record: &StoredFunction) -> Result<(), LocalStateError> {
        self.check_new_work()?;
        self.functions.insert(
            self.lease_key(&record.lease_id.to_be_bytes())?,
            serde_json::to_vec(record)?,
        )?;
        self.functions.flush()?;
        Ok(())
    }

    /// Makes a function's refusal final on disk (FN12): a delivery of the same lease is refused
    /// again, and a restart does not retry it, until the lease ends.
    pub fn refuse_function(&self, lease_id: u64, reason: &str) -> Result<(), LocalStateError> {
        self.refused_functions
            .insert(self.lease_key(&lease_id.to_be_bytes())?, reason.as_bytes())?;
        self.refused_functions.flush()?;
        Ok(())
    }

    pub fn function_refusal(&self, lease_id: u64) -> Result<Option<String>, LocalStateError> {
        Ok(self
            .refused_functions
            .get(self.lease_key(&lease_id.to_be_bytes())?)?
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
    }

    /// The leases whose function refusal is kept on disk (FN15 walks them).
    pub fn refused_function_leases(&self) -> Result<Vec<u64>, LocalStateError> {
        let mut out = Vec::new();
        for (key, _) in self.lease_entries(&self.refused_functions)? {
            if let Ok(bytes) = <[u8; 8]>::try_from(key.as_slice()) {
                out.push(u64::from_be_bytes(bytes));
            }
        }
        Ok(out)
    }

    /// Forgets a function refusal once its lease has ended.
    pub fn clear_function_refusal(&self, lease_id: u64) -> Result<(), LocalStateError> {
        self.refused_functions
            .remove(self.lease_key(&lease_id.to_be_bytes())?)?;
        self.refused_functions.flush()?;
        Ok(())
    }

    pub fn remove_function(&self, lease_id: u64) -> Result<(), LocalStateError> {
        self.functions
            .remove(self.lease_key(&lease_id.to_be_bytes())?)?;
        self.functions.flush()?;
        Ok(())
    }

    pub fn functions(&self) -> Result<Vec<StoredFunction>, LocalStateError> {
        let mut out = Vec::new();
        for (_, value) in self.lease_entries(&self.functions)? {
            out.push(serde_json::from_slice(&value)?);
        }
        Ok(out)
    }
}

/// Longest [`open_database`] waits for the database-file lock (#283).
const LOCK_RELEASE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Pause between retries while the database-file lock is still held.
const LOCK_RETRY_PAUSE: std::time::Duration = std::time::Duration::from_millis(5);

/// Opens a sled database. Every store of the Agent is opened here.
///
/// sled frees its exclusive lock on the db file only after a queued write task
/// finishes, so a store that was just dropped can still look open for a moment
/// (#283). Only that refusal is retried, and only until [`LOCK_RELEASE_WAIT`].
///
/// The retry blocks the calling thread, so keep it off busy async paths.
pub(crate) fn open_database(path: &Path) -> Result<sled::Db, sled::Error> {
    let deadline = std::time::Instant::now() + LOCK_RELEASE_WAIT;
    loop {
        match sled::open(path) {
            Err(err) if is_lock_refusal(&err) && std::time::Instant::now() < deadline => {
                std::thread::sleep(LOCK_RETRY_PAUSE);
            }
            result => return result,
        }
    }
}

impl LocalState {
    /// The same as [`LocalState::open`], which waits too.
    pub fn open_bounded(path: impl AsRef<Path>) -> Result<Self, LocalStateError> {
        Self::open(path)
    }
}

/// sled's failed `try_lock_exclusive` reads `could not acquire lock on "<path>":
/// ... WouldBlock`. The inner `io::Error` has no discriminating kind, so the text
/// is the only precise signal. If sled rewords it, the retry never engages and the
/// open fails as before; it cannot fail silently.
fn is_lock_refusal(err: &sled::Error) -> bool {
    err.to_string().contains("could not acquire lock")
}

/// Whether `err` means another process holds the state directory's lock. The
/// running Agent holds it for its whole life, so a bond step that finds it held
/// knows the Agent is there to record the marker on its next tick.
pub fn is_lock_held_elsewhere(err: &LocalStateError) -> bool {
    matches!(err, LocalStateError::Storage(error) if is_lock_refusal(error))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test wrapper over the production [`LocalState::open_bounded`] (#283):
    /// reopens of a just-dropped directory wait out sled's lock release.
    fn open_local_state(path: &Path) -> LocalState {
        LocalState::open_bounded(path).expect("open local state")
    }

    /// Regression guard for [`open_local_state`]'s retry path (#283): the
    /// contention window it waits out is a scheduler sliver that plain
    /// test runs rarely hit, so induce it deterministically -- hold the
    /// db-file lock with a second sled handle on the same directory (the
    /// exact `could not acquire lock ... WouldBlock` error the CI flake
    /// produced), release it after a short hold, and require the bounded
    /// open to succeed. If the retry loop, the deadline, or the contention
    /// match ever breaks -- including sled rewording its error -- this
    /// test fails immediately instead of the reopen tests flaking.
    #[test]
    fn only_a_caught_up_period_of_a_stopped_workload_is_final() {
        let period = MeteringPeriod {
            sequence: 3,
            period_start: 100,
            period_end: 200,
        };
        assert!(period.is_final(WorkloadPhase::Stopped, 200));
        // A backlog remains: still a periodic statement.
        assert!(!period.is_final(WorkloadPhase::Stopped, 201));
        for phase in [
            WorkloadPhase::Running,
            WorkloadPhase::Stopping,
            WorkloadPhase::Failed,
            WorkloadPhase::Lost,
        ] {
            assert!(!period.is_final(phase, 200));
        }
    }

    #[test]
    fn open_local_state_waits_out_a_briefly_held_db_lock() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let holder = sled::open(directory.path()).expect("hold the db lock");
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(holder);
        });
        let state = open_local_state(directory.path());
        releaser.join().expect("releaser thread");
        // The waited-out open yields a fully usable store.
        assert_eq!(state.next_heartbeat_sequence().expect("sequence"), 1);
    }

    #[cfg(unix)]
    #[test]
    fn an_older_state_directory_becomes_private_and_keeps_its_content() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().expect("temporary directory");
        let path = base.path().join("state");
        {
            let state = open_local_state(&path);
            assert_eq!(state.next_heartbeat_sequence().expect("first sequence"), 1);
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let state = open_local_state(&path);
        assert_eq!(state.next_heartbeat_sequence().expect("second sequence"), 2);
        let mode = std::fs::metadata(&path).expect("metadata").permissions();
        assert_eq!(mode.mode() & 0o7777, 0o700);
    }

    #[test]
    fn sequence_survives_reopen() {
        let directory = tempfile::tempdir().expect("temporary directory");
        {
            let state = LocalState::open(directory.path()).expect("open state");
            assert_eq!(state.next_heartbeat_sequence().expect("first sequence"), 1);
        }
        let state = open_local_state(directory.path());
        assert_eq!(state.next_heartbeat_sequence().expect("second sequence"), 2);
    }

    #[test]
    fn a_damaged_stored_account_is_an_error_and_never_the_zero_key() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = open_local_state(directory.path());
        state
            .lease_consumers
            .insert(state.lease_key(b"7").expect("key"), &[1u8; 5][..])
            .expect("insert");
        state
            .volume_consumers
            .insert(b"vol-1", &[2u8; 31][..])
            .expect("insert");
        assert!(matches!(
            state.lease_consumer("7"),
            Err(LocalStateError::CorruptAccount("lease"))
        ));
        assert!(matches!(
            state.volume_consumer("vol-1"),
            Err(LocalStateError::CorruptAccount("volume"))
        ));
        state.note_lease_consumer("8", [3u8; 32]).expect("note");
        assert_eq!(state.lease_consumer("8").expect("read"), Some([3u8; 32]));
    }

    #[test]
    fn renewal_nonce_survives_reopen_and_is_independent_of_heartbeat_sequence() {
        let directory = tempfile::tempdir().expect("temporary directory");
        {
            let state = LocalState::open(directory.path()).expect("open state");
            assert_eq!(state.next_heartbeat_sequence().expect("heartbeat 1"), 1);
            assert_eq!(state.next_renewal_nonce().expect("renewal 1"), 1);
            assert_eq!(state.next_heartbeat_sequence().expect("heartbeat 2"), 2);
        }
        let state = open_local_state(directory.path());
        assert_eq!(
            state.next_renewal_nonce().expect("renewal survives reopen"),
            2
        );
        assert_eq!(
            state
                .next_heartbeat_sequence()
                .expect("heartbeat survives reopen"),
            3
        );
    }

    /// #283 / join-and-bond in one process: the bond-satisfied marker and the
    /// leaf certificate are written through ONE handle (as `agent-cli` does
    /// now), and both survive a bounded reopen. Before the fix the join
    /// dropped the marker's handle and reopened the directory while sled's
    /// lock was still releasing, which failed with "could not acquire lock".
    #[test]
    fn bond_marker_and_leaf_store_share_one_handle_in_one_process() {
        const GENESIS: [u8; 32] = [0xddu8; 32];
        let directory = tempfile::tempdir().expect("temporary directory");
        let certificate = LeafCertificate {
            private_key_pem: "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n"
                .to_string(),
            certificate_pem: "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"
                .to_string(),
            serial: "424242".to_string(),
            expires_at_unix: 1_700_200_000,
        };
        {
            let state = LocalState::open_bounded(directory.path()).expect("open once");
            state
                .record_bond_satisfied_observed(&GENESIS)
                .expect("bond marker through the one handle");
            state
                .store_leaf_certificate(&certificate)
                .expect("leaf store through the same handle");
        }
        let reopened = LocalState::open_bounded(directory.path()).expect("bounded reopen");
        assert!(reopened
            .bond_satisfied_observed(&GENESIS)
            .expect("read marker after reopen"));
        assert_eq!(
            reopened.leaf_certificate().expect("read leaf after reopen"),
            Some(certificate)
        );
    }

    #[test]
    fn leaf_certificate_is_absent_until_stored_then_survives_reopen() {
        let directory = tempfile::tempdir().expect("temporary directory");
        {
            let state = LocalState::open(directory.path()).expect("open state");
            assert_eq!(
                state.leaf_certificate().expect("read before store"),
                None,
                "a fresh Agent has no leaf certificate until enrollment"
            );
            let certificate = LeafCertificate {
                private_key_pem: "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n"
                    .to_string(),
                certificate_pem: "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"
                    .to_string(),
                serial: "123456789012345678901234567890".to_string(),
                expires_at_unix: 1_700_100_000,
            };
            state
                .store_leaf_certificate(&certificate)
                .expect("store leaf certificate");
            assert_eq!(
                state.leaf_certificate().expect("read after store"),
                Some(certificate)
            );
        }
        let state = open_local_state(directory.path());
        let reloaded = state
            .leaf_certificate()
            .expect("read after reopen")
            .expect("leaf certificate persisted across reopen");
        assert_eq!(reloaded.serial, "123456789012345678901234567890");
    }

    #[test]
    fn each_portal_keeps_its_own_leaf_certificate() {
        let directory = tempfile::tempdir().expect("directory");
        let state = LocalState::open(directory.path()).expect("state");
        let leaf = |serial: &str| LeafCertificate {
            private_key_pem: "key".to_string(),
            certificate_pem: "cert".to_string(),
            serial: serial.to_string(),
            expires_at_unix: 1,
        };
        state.store_leaf_certificate(&leaf("1")).expect("store");
        state
            .store_leaf_certificate_of(Some([2; 32]), &leaf("2"))
            .expect("store");
        let serial = |portal| {
            state
                .leaf_certificate_of(portal)
                .expect("read")
                .map(|leaf| leaf.serial)
        };
        assert_eq!(serial(None).as_deref(), Some("1"));
        assert_eq!(serial(Some([2; 32])).as_deref(), Some("2"));
        assert_eq!(serial(Some([3; 32])), None);
    }

    #[test]
    fn storing_a_renewed_leaf_certificate_replaces_the_previous_one() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let first = LeafCertificate {
            private_key_pem: "first-key".to_string(),
            certificate_pem: "first-cert".to_string(),
            serial: "1".to_string(),
            expires_at_unix: 1_700_000_000,
        };
        let second = LeafCertificate {
            private_key_pem: "second-key".to_string(),
            certificate_pem: "second-cert".to_string(),
            serial: "2".to_string(),
            expires_at_unix: 1_700_100_000,
        };
        state
            .store_leaf_certificate(&first)
            .expect("store first leaf certificate");
        state
            .store_leaf_certificate(&second)
            .expect("store renewed leaf certificate");
        assert_eq!(state.leaf_certificate().expect("read"), Some(second));
    }

    #[test]
    fn bond_satisfied_marker_is_scoped_to_its_genesis() {
        // Issue #331: a marker recorded on genesis A must not be visible on
        // genesis B (the dev-clean-preserved state directory case), while
        // each genesis keeps its own marker across a reopen.
        let directory = tempfile::tempdir().expect("temporary directory");
        let genesis_a = [0xa1u8; 32];
        let genesis_b = [0xb2u8; 32];
        {
            let state = LocalState::open(directory.path()).expect("open state");
            state
                .record_bond_satisfied_observed(&genesis_a)
                .expect("record on genesis A");
            assert!(state.bond_satisfied_observed(&genesis_a).expect("read A"));
            assert!(
                !state.bond_satisfied_observed(&genesis_b).expect("read B"),
                "a marker for genesis A is ABSENT on genesis B"
            );
        }
        let state = open_local_state(directory.path());
        assert!(
            state
                .bond_satisfied_observed(&genesis_a)
                .expect("A after reopen"),
            "the genesis-A marker survives a restart"
        );
        assert!(!state
            .bond_satisfied_observed(&genesis_b)
            .expect("B after reopen"));
    }

    #[test]
    fn bond_satisfied_marker_is_absent_then_recorded_and_survives_reopen() {
        // Owner directive 2026-12-09 (ADR-044 Amendment 1): the durable
        // "a satisfied bond was observed" marker -- absent on a fresh Agent,
        // recorded once, and DURABLE across a restart (the directive's "must
        // not re-place after the release" includes a daemon restart after an
        // unbond).
        const GENESIS: [u8; 32] = [0xccu8; 32];
        let directory = tempfile::tempdir().expect("temporary directory");
        {
            let state = LocalState::open(directory.path()).expect("open state");
            assert!(
                !state.bond_satisfied_observed(&GENESIS).expect("read"),
                "a fresh Agent has never observed a satisfied bond"
            );
            state
                .record_bond_satisfied_observed(&GENESIS)
                .expect("record marker");
            assert!(state
                .bond_satisfied_observed(&GENESIS)
                .expect("read after record"));
            // Idempotent: recording again changes nothing.
            state
                .record_bond_satisfied_observed(&GENESIS)
                .expect("record twice");
            assert!(state.bond_satisfied_observed(&GENESIS).expect("read"));
        }
        // The restart-shaped reopen: the marker must still be there.
        let state = open_local_state(directory.path());
        assert!(
            state
                .bond_satisfied_observed(&GENESIS)
                .expect("read after reopen"),
            "the marker survives a daemon restart (sled, durable)"
        );
    }

    #[test]
    fn workload_mapping_survives_reopen_and_enforces_conflicts() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let record = WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: "workload-1".to_string(),
            lease_id: "lease-1".to_string(),
            image: "example@sha256:digest".to_string(),
            spec_hash: [7; 32],
            container_id: Some("container-1".to_string()),
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        };
        {
            let state = LocalState::open(directory.path()).expect("open state");
            assert_eq!(
                state.reserve_workload(&record, 1).expect("reserve"),
                Reservation::New
            );
        }
        let state = open_local_state(directory.path());
        assert_eq!(state.workload("workload-1").expect("mapping"), record);
        assert_eq!(
            state.reserve_workload(&record, 1).expect("retry"),
            Reservation::Existing
        );
        let mut conflicting = record.clone();
        conflicting.spec_hash = [8; 32];
        assert!(matches!(
            state.reserve_workload(&conflicting, 1),
            Err(LocalStateError::WorkloadConflict(_))
        ));
    }

    #[test]
    fn a_lease_expects_one_workload_only() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        state.expect_workload("w1", "7", [1; 32]).expect("first");
        state.expect_workload("w1", "7", [1; 32]).expect("a retry");
        assert!(matches!(
            state.expect_workload("w2", "7", [1; 32]),
            Err(LocalStateError::WorkloadConflict(_))
        ));
        state
            .expect_workload("w2", "8", [1; 32])
            .expect("another lease");
    }

    #[test]
    fn workloads_for_lease_scans_read_only_by_lease_id() {
        // Issue #228 Phase A slice 2 (design §3.3 check 4): the read-only
        // lease-keyed scan over the same workloads-v1 tree -- no schema
        // change, no new structure.
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let record = |workload_id: &str, lease_id: &str| WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: workload_id.to_string(),
            lease_id: lease_id.to_string(),
            image: "example@sha256:digest".to_string(),
            spec_hash: [7; 32],
            container_id: Some(format!("container-{workload_id}")),
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        };
        state
            .reserve_workload(&record("w1", "42"), 8)
            .expect("reserve w1");
        state
            .reserve_workload(&record("w2", "43"), 8)
            .expect("reserve w2");
        state
            .reserve_workload(&record("w3", "42"), 8)
            .expect("reserve w3");

        let bound_to_42 = state.workloads_for_lease("42").expect("scan");
        let mut workload_ids: Vec<&str> = bound_to_42
            .iter()
            .map(|record| record.workload_id.as_str())
            .collect();
        workload_ids.sort();
        assert_eq!(workload_ids, vec!["w1", "w3"]);
        assert!(state.workloads_for_lease("99").expect("scan").is_empty());
        // The scan does not mutate: a second read sees the same records.
        assert_eq!(state.workloads_for_lease("42").expect("rescan").len(), 2);
    }

    #[test]
    fn retrying_a_failed_record_needs_a_free_slot() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let record = |id: &str, phase: WorkloadPhase| WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: id.to_string(),
            lease_id: "lease".to_string(),
            image: "example:tag".to_string(),
            spec_hash: [1; 32],
            container_id: None,
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        };
        let first = record("w1", WorkloadPhase::Provisioning);
        state.reserve_workload(&first, 1).expect("reserve");
        state
            .store_workload(&record("w1", WorkloadPhase::Failed))
            .expect("fail");
        state
            .reserve_workload(&record("w2", WorkloadPhase::Provisioning), 1)
            .expect("the failed record freed its slot");

        assert!(matches!(
            state.reserve_workload(&first, 1),
            Err(LocalStateError::WorkloadCapacity(1))
        ));
        assert_eq!(
            state.workload("w1").expect("w1").phase,
            WorkloadPhase::Failed
        );

        state
            .store_workload(&record("w2", WorkloadPhase::Stopped))
            .expect("stop");
        assert_eq!(
            state.reserve_workload(&first, 1).expect("retry"),
            Reservation::Existing
        );
        assert_eq!(
            state.workload("w1").expect("w1").phase,
            WorkloadPhase::Provisioning
        );
    }

    #[test]
    fn a_lost_vm_with_a_handle_keeps_its_capacity_slot() {
        // a Lost VM whose handle is still recorded may still run, so it holds the VM
        // ceiling. A Lost VM with no handle holds nothing.
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let vm = |id: &str, handle: Option<&str>| WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: id.to_string(),
            lease_id: "lease".to_string(),
            image: "https://example.com/image.qcow2".to_string(),
            spec_hash: [2; 32],
            container_id: None,
            vm_handle: handle.map(str::to_string),
            runtime: WorkloadRuntime::Vm,
            phase: WorkloadPhase::Lost,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        };
        assert_eq!(
            state
                .reserve_workload(&vm("lost-with-handle", Some("oinfra00000001")), 1)
                .expect("reserve"),
            Reservation::New
        );
        assert!(matches!(
            state.reserve_workload(&vm("new", None), 1),
            Err(LocalStateError::WorkloadCapacity(1))
        ));
        state
            .store_workload(&vm("lost-with-handle", None))
            .expect("store");
        assert_eq!(
            state
                .reserve_workload(&vm("new", None), 1)
                .expect("reserve"),
            Reservation::New
        );
    }

    #[test]
    fn reserve_workload_counts_container_and_vm_capacity_independently() {
        // ADR-033 §6: a VM's per-instance overhead is not comparable to
        // a container's, so max_workloads and max_vm_workloads must be
        // enforced as two independent ceilings, never sharing one active
        // count.
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let container_record = |id: &str| WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: id.to_string(),
            lease_id: "lease".to_string(),
            image: "example:tag".to_string(),
            spec_hash: [1; 32],
            container_id: Some("container-1".to_string()),
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        };
        let vm_record = |id: &str| WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: id.to_string(),
            lease_id: "lease".to_string(),
            image: "https://example.com/image.qcow2".to_string(),
            spec_hash: [2; 32],
            container_id: None,
            vm_handle: Some("/tmp/vm-1.sock".to_string()),
            runtime: WorkloadRuntime::Vm,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        };

        // A container workload at max_active=1 fills the Container
        // ceiling...
        assert_eq!(
            state
                .reserve_workload(&container_record("c1"), 1)
                .expect("reserve container"),
            Reservation::New
        );
        // ...but must not count against a *separate* Vm reservation at
        // the same max_active=1: a VM workload still gets its own slot.
        assert_eq!(
            state
                .reserve_workload(&vm_record("v1"), 1)
                .expect("reserve vm"),
            Reservation::New
        );
        // A second container now correctly hits the Container ceiling...
        assert!(matches!(
            state.reserve_workload(&container_record("c2"), 1),
            Err(LocalStateError::WorkloadCapacity(1))
        ));
        // ...and a second VM correctly hits the (independent) Vm
        // ceiling, not the container one.
        assert!(matches!(
            state.reserve_workload(&vm_record("v2"), 1),
            Err(LocalStateError::WorkloadCapacity(1))
        ));
    }

    #[test]
    fn metering_first_period_starts_at_now_with_sequence_one() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let period = state
            .next_metering_period("workload-1", 1_700_000_000, 3600)
            .expect("first metering period");
        assert_eq!(period.sequence, 1);
        assert_eq!(period.period_start, 1_700_000_000);
        assert_eq!(period.period_end, 1_700_000_000);
    }

    #[test]
    fn metering_sequence_survives_reopen_and_next_period_starts_where_last_ended() {
        let directory = tempfile::tempdir().expect("temporary directory");
        {
            let state = LocalState::open(directory.path()).expect("open state");
            let first = state
                .next_metering_period("workload-1", 1_700_000_000, 3600)
                .expect("first metering period");
            assert_eq!(first.sequence, 1);
            let second = state
                .next_metering_period("workload-1", 1_700_000_900, 3600)
                .expect("second metering period");
            assert_eq!(second.sequence, 2);
            assert_eq!(second.period_start, first.period_end);
            assert_eq!(second.period_end, 1_700_000_900);
        }
        // Simulates an Agent process restart: reopening the same sled
        // path must resume from sequence 3, not silently reset to 1 --
        // issue #20's restart acceptance criterion.
        let state = open_local_state(directory.path());
        let third = state
            .next_metering_period("workload-1", 1_700_001_800, 3600)
            .expect("third metering period after reopen");
        assert_eq!(third.sequence, 3);
        assert_eq!(third.period_start, 1_700_000_900);
    }

    #[test]
    fn metering_period_is_bounded_by_max_period_seconds() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let first = state
            .next_metering_period("workload-1", 1_700_000_000, 3600)
            .expect("first metering period");
        // `now` is far beyond period_start + max_period_seconds: the
        // window must be capped, not stretched to cover the whole gap in
        // one unbounded summary.
        let second = state
            .next_metering_period("workload-1", first.period_end + 100_000, 3600)
            .expect("second metering period");
        assert_eq!(second.period_start, first.period_end);
        assert_eq!(second.period_end, first.period_end + 3600);
    }

    fn cpu(cpu_core_seconds: u64) -> UsageTotals {
        UsageTotals {
            cpu_core_seconds,
            ..UsageTotals::default()
        }
    }

    #[test]
    fn metering_totals_survive_a_restart() {
        let directory = tempfile::tempdir().expect("tempdir");
        {
            let state = LocalState::open(directory.path()).expect("open");
            state.add_metering_usage("w", "7", cpu(30)).expect("first");
            state
                .add_metering_usage("x", "8", cpu(1))
                .expect("other lease");
        }
        let state = LocalState::open_bounded(directory.path()).expect("reopen");
        assert_eq!(
            state.add_metering_usage("w", "7", cpu(5)).expect("second"),
            cpu(35)
        );
        // The same lease number under another workload starts from zero.
        assert_eq!(
            state.add_metering_usage("y", "7", cpu(2)).expect("new"),
            cpu(2)
        );
    }

    #[test]
    fn a_lost_state_starts_again_from_what_the_chain_settled() {
        let directory = tempfile::tempdir().expect("tempdir");
        let state = LocalState::open(directory.path()).expect("open");
        let floor = MeteringFloor {
            last_sequence: 40,
            last_period_end: 1_700_000_000,
            cpu_core_seconds: 900,
            network_mb: 12,
            ..MeteringFloor::default()
        };
        state.raise_metering_floor("w", "7", floor).expect("raise");
        let period = state
            .next_metering_period("w", 1_700_000_060, 3600)
            .expect("period");
        assert_eq!(period.sequence, 41);
        assert_eq!(period.period_start, 1_700_000_000);
        let totals = state.add_metering_usage("w", "7", cpu(5)).expect("add");
        assert_eq!(totals.cpu_core_seconds, 905);
        assert_eq!(totals.network_egress_mb + totals.network_ingress_mb, 12);

        // The same floor again, and an older one, change nothing.
        state.raise_metering_floor("w", "7", floor).expect("again");
        assert_eq!(
            state.add_metering_usage("w", "7", cpu(0)).expect("read"),
            totals
        );
        let period = state
            .next_metering_period("w", 1_700_000_120, 3600)
            .expect("period");
        assert_eq!(period.sequence, 42);
        assert_eq!(period.period_start, 1_700_000_060);
    }

    #[test]
    fn metering_sequence_is_independent_per_workload() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let a1 = state
            .next_metering_period("workload-a", 1_700_000_000, 3600)
            .expect("workload-a period");
        let b1 = state
            .next_metering_period("workload-b", 1_700_000_000, 3600)
            .expect("workload-b period");
        assert_eq!(a1.sequence, 1);
        assert_eq!(b1.sequence, 1);
        let a2 = state
            .next_metering_period("workload-a", 1_700_000_100, 3600)
            .expect("workload-a second period");
        assert_eq!(a2.sequence, 2);
    }

    #[test]
    fn stored_functions_survive_a_reopen_and_removal_is_durable() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("state");
        let record = StoredFunction {
            lease_id: 9,
            image_digest: format!("x@sha256:{}", "a".repeat(64)),
            memory_mb: 128,
            max_duration_ms: 5_000,
            lease_end_unix: 1_700_000_000,
        };
        {
            let state = LocalState::open(&path).expect("open");
            state.store_function(&record).expect("store");
        }
        {
            let state = LocalState::open_bounded(&path).expect("reopen");
            assert_eq!(state.functions().expect("read"), vec![record.clone()]);
            state.remove_function(9).expect("remove");
        }
        let state = LocalState::open_bounded(&path).expect("reopen again");
        assert!(state.functions().expect("read").is_empty());
    }

    /// ADR-058 / ADR-075 Amendment 1: a tenant's stop retains the lease's managed databases (data kept,
    /// Retained, retention set) and leaves every other record alone. A Retained database is not running, so
    /// the start loop starts only Starting or Running records.
    #[test]
    fn a_tenant_stop_retains_the_databases_of_its_lease_only() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let record = |id: &str, lease: &str, phase: WorkloadPhase| WorkloadRecord {
            chain: None,
            tenant: None,
            volume_uuid: None,
            tenant_key: None,
            tenant_network: false,
            gpu_devices: Vec::new(),
            workload_id: id.to_string(),
            lease_id: lease.to_string(),
            image: "example:tag".to_string(),
            spec_hash: [1; 32],
            container_id: Some(format!("c-{id}")),
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
        };
        let db = "pgdb-6f1d2c3e-0000-4000-8000-000000000002";
        let other_db = "pgdb-6f1d2c3e-0000-4000-8000-000000000003";
        state
            .reserve_workload(&record(db, "7", WorkloadPhase::Starting), 10)
            .expect("reserve");
        state
            .store_workload(&record(db, "7", WorkloadPhase::Running))
            .expect("store");
        state
            .reserve_workload(&record(other_db, "8", WorkloadPhase::Running), 10)
            .expect("reserve");
        state
            .reserve_workload(&record("tenant", "7", WorkloadPhase::Running), 10)
            .expect("reserve");

        for id in [db, other_db] {
            state
                .begin_volume_retention(
                    id,
                    &VolumeRetention {
                        tenant: [9; 32],
                        volume_name: format!("vol-{id}"),
                        retained_until: None,
                        volume_bytes: 1,
                        chain_period_secs: 0,
                        chain_until: None,
                    },
                )
                .expect("retention");
        }
        // the database is paused by the gate (Fenced) when its tenant's stop comes; it is retained too.
        let mut paused = state.workload(db).expect("db");
        paused.phase = WorkloadPhase::Fenced;
        state.store_workload(&paused).expect("store");
        let retained = state.retain_databases_of_lease("7", 42).expect("retain");
        assert_eq!(retained, vec![db.to_string()]);
        assert_eq!(
            state.workload(db).expect("db").phase,
            WorkloadPhase::Retained
        );
        assert_eq!(
            state.workload(other_db).expect("other").phase,
            WorkloadPhase::Running
        );
        assert_eq!(
            state.workload("tenant").expect("tenant").phase,
            WorkloadPhase::Running
        );
        let until = |id: &str| {
            state
                .volume_retentions()
                .expect("retentions")
                .into_iter()
                .find(|(key, _)| key == id)
                .and_then(|(_, retention)| retention.retained_until)
        };
        assert_eq!(
            until(db),
            Some(42),
            "the database's volume is retained until the deadline"
        );
        assert_eq!(
            until(other_db),
            None,
            "another lease's database keeps its own retention"
        );
    }
}

#[cfg(test)]
mod rotation_binding_tests {
    use super::*;

    #[test]
    fn an_ended_lease_binding_is_removed_and_survives_no_restart() {
        // SU6: once the lease has ended its binding is dropped, and a second removal is a no-op.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state");
        {
            let state = LocalState::open(&path).expect("open");
            state
                .store_rotation_binding("lease-9", &binding(3))
                .unwrap();
            state.remove_rotation_binding("lease-9").unwrap();
            state.remove_rotation_binding("lease-9").unwrap();
            assert_eq!(state.rotation_binding("lease-9").unwrap(), None);
        }
        let reopened = LocalState::open_bounded(&path).expect("reopen");
        assert_eq!(reopened.rotation_binding("lease-9").unwrap(), None);
    }

    fn binding(key: u8) -> RotationBinding {
        RotationBinding {
            tsi_public_key: vec![key; 32],
            secret_names: vec!["db-password".to_string()],
            commitment: None,
        }
    }

    #[test]
    fn binding_survives_a_restart_and_is_write_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state");
        {
            let state = LocalState::open(&path).expect("open");
            assert_eq!(state.rotation_binding("lease-1").unwrap(), None);
            state
                .store_rotation_binding("lease-1", &binding(7))
                .unwrap();
            // The same binding again is a no-op.
            state
                .store_rotation_binding("lease-1", &binding(7))
                .unwrap();
            // A different key for the same lease is refused, never replaced.
            assert!(matches!(
                state.store_rotation_binding("lease-1", &binding(8)),
                Err(LocalStateError::RotationBindingConflict(_))
            ));
        }
        let reopened = LocalState::open_bounded(&path).expect("reopen local state");
        assert_eq!(
            reopened.rotation_binding("lease-1").unwrap(),
            Some(binding(7))
        );
    }

    #[test]
    fn every_binding_is_listed_with_its_lease_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = LocalState::open(dir.path().join("state")).expect("open");
        state.store_rotation_binding("12", &binding(1)).unwrap();
        state.store_rotation_binding("34", &binding(2)).unwrap();
        let mut listed = state.rotation_bindings().unwrap();
        listed.sort_by_key(|(lease, _)| *lease);
        assert_eq!(listed, vec![(12, binding(1)), (34, binding(2))]);
    }

    #[test]
    fn a_record_written_before_bindings_existed_still_loads() {
        // A WorkloadRecord written by an older Agent has no rotation fields.
        // The rotation tree is separate, so the workload still loads and its
        // lease simply has no binding.
        let dir = tempfile::tempdir().expect("tempdir");
        let state = LocalState::open(dir.path().join("state")).expect("open");
        assert_eq!(state.rotation_binding("never-deployed").unwrap(), None);
    }
}

fn event_head_key(subject_type: &str, subject_id: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(subject_type.len() + 1 + subject_id.len());
    key.extend_from_slice(subject_type.as_bytes());
    key.push(0);
    key.extend_from_slice(subject_id);
    key
}

fn describe_key(key: &[u8]) -> String {
    String::from_utf8_lossy(key).replace('\0', ":")
}

#[cfg(test)]
mod event_head_tests {
    use super::*;

    #[test]
    fn pending_attestations_survive_a_restart_in_order_until_removed() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = {
            let state = LocalState::open(dir.path()).unwrap();
            let first = state.push_pending_attestation(b"one").unwrap();
            let second = state.push_pending_attestation(b"two").unwrap();
            state.remove_pending_attestation(first).unwrap();
            (first, second)
        };
        let state = LocalState::open_bounded(dir.path()).unwrap();
        let pending = state.pending_attestations().unwrap();
        assert_eq!(pending, vec![(second, b"two".to_vec())]);
        assert!(first < second);
        state.remove_pending_attestation(second).unwrap();
        assert!(state.pending_attestations().unwrap().is_empty());
    }

    #[test]
    fn heads_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        {
            let state = LocalState::open(dir.path()).unwrap();
            state
                .advance_event_head("PROVIDER_ATTESTED", b"p:w1", 1, [1u8; 32])
                .unwrap();
            state
                .advance_event_head("PROVIDER_ATTESTED", b"p:w1", 2, [2u8; 32])
                .unwrap();
        }
        let state = LocalState::open_bounded(dir.path()).unwrap();
        assert_eq!(
            state.event_head("PROVIDER_ATTESTED", b"p:w1").unwrap(),
            Some((2, [2u8; 32]))
        );
        assert_eq!(
            state.event_head("PROVIDER_ATTESTED", b"p:w2").unwrap(),
            None
        );
    }

    #[test]
    fn a_head_moves_only_one_sequence_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let state = LocalState::open(dir.path()).unwrap();
        assert!(state
            .advance_event_head("PROVIDER_ATTESTED", b"p:w1", 2, [1u8; 32])
            .is_err());
        state
            .advance_event_head("PROVIDER_ATTESTED", b"p:w1", 1, [1u8; 32])
            .unwrap();
        assert!(state
            .advance_event_head("PROVIDER_ATTESTED", b"p:w1", 1, [9u8; 32])
            .is_err());
        assert_eq!(
            state.event_head("PROVIDER_ATTESTED", b"p:w1").unwrap(),
            Some((1, [1u8; 32]))
        );
    }

    #[test]
    fn a_corrupt_stored_head_is_an_error_not_a_fresh_chain() {
        let dir = tempfile::tempdir().unwrap();
        let state = LocalState::open(dir.path()).unwrap();
        let key = event_head_key("PROVIDER_ATTESTED", b"p:w1");
        state.event_heads.insert(key, vec![0u8; 5]).unwrap();
        assert!(matches!(
            state.event_head("PROVIDER_ATTESTED", b"p:w1"),
            Err(LocalStateError::CorruptEventHead(_))
        ));
        assert!(state
            .advance_event_head("PROVIDER_ATTESTED", b"p:w1", 1, [1u8; 32])
            .is_err());
    }

    #[test]
    fn a_stop_is_listed_until_it_is_cleared_and_clearing_changes_no_head() {
        let dir = tempfile::tempdir().unwrap();
        let state = LocalState::open(dir.path()).unwrap();
        state
            .advance_event_head("PROVIDER_ATTESTED", b"p:w1", 1, [1u8; 32])
            .unwrap();
        state
            .mark_event_refused("PROVIDER_ATTESTED", b"p:w1", "sequence taken")
            .unwrap();
        let stops = state.list_event_refused().unwrap();
        assert_eq!(stops.len(), 1);
        assert_eq!(stops[0].1, "sequence taken");

        state
            .clear_event_refused("PROVIDER_ATTESTED", b"p:w1")
            .unwrap();
        assert!(state.list_event_refused().unwrap().is_empty());
        assert_eq!(
            state.event_head("PROVIDER_ATTESTED", b"p:w1").unwrap(),
            Some((1, [1u8; 32])),
            "clearing a stop never moves or rewinds the head"
        );
    }

    const OLD_CHAIN: [u8; 32] = [0xaa; 32];
    const NEW_CHAIN: [u8; 32] = [0xbb; 32];

    #[test]
    fn a_term_end_mark_becomes_one_pending_entry_also_after_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state");
        {
            let state = LocalState::open(&path).expect("open");
            state.mark_term_end(&leased("w1", "7")).unwrap();
            assert!(
                state.term_ends().unwrap().is_empty(),
                "no one writes entries"
            );
            state.enable_term_end_marks();
            state
                .mark_term_end(&leased("w1", "not-a-chain-lease"))
                .unwrap();
            for not_this_term in [("w1", 6), ("w2", 7)] {
                state
                    .note_term_over(not_this_term.0, not_this_term.1)
                    .unwrap();
                state.mark_term_end(&leased("w1", "7")).unwrap();
            }
            assert!(
                state.term_ends().unwrap().is_empty(),
                "the end was not seen before the stop"
            );
            state.note_term_over("w1", 7).unwrap();
        }
        {
            // Restarted between seeing the end and the stop.
            let state = LocalState::open_bounded(&path).expect("reopen");
            state.enable_term_end_marks();
            state.mark_term_end(&leased("w1", "7")).unwrap();
        }
        let state = LocalState::open_bounded(&path).expect("reopen");
        assert_eq!(state.term_ends().unwrap(), [("w1".to_string(), 7)]);
        let id = state
            .queue_term_end("w1", b"entry")
            .unwrap()
            .expect("queued");
        assert_eq!(
            state.pending_attestations().unwrap(),
            [(id, b"entry".to_vec())]
        );
        assert!(state.term_ends().unwrap().is_empty());
        assert_eq!(state.queue_term_end("w1", b"entry").unwrap(), None);
        assert_eq!(state.pending_attestations().unwrap().len(), 1);
    }

    /// ADR-028 Amendment 1.
    #[test]
    fn a_leases_end_moves_later_within_its_bound_also_after_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state");
        let mut old = leased("w1", "7");
        old.lease_end = Some(1_000);
        let end = |state: &LocalState| state.workload("w1").unwrap().lease_end;
        let moved = |state: &LocalState, lease: &str, to: i64| {
            state
                .postpone_lease_end("w1", lease, to, 500)
                .unwrap()
                .map(|moved| (moved.end, moved.first))
        };
        {
            let state = LocalState::open(&path).expect("open");
            state.reserve_workload(&old, 1).unwrap();
            assert_eq!(moved(&state, "7", 999), None, "never earlier");
            assert_eq!(moved(&state, "8", 1_200), None, "another lease");
            assert_eq!(moved(&state, "7", 1_200), Some((1_200, true)));
            // A copy read before the move is written back.
            state.store_workload(&old).unwrap();
            assert_eq!(end(&state), Some(1_200));
        }
        let state = LocalState::open_bounded(&path).expect("reopen");
        assert_eq!(moved(&state, "7", 1_800), Some((1_500, false)));
        assert_eq!(moved(&state, "7", 9_000), None, "the bound counts once");
        old.phase = WorkloadPhase::Stopped;
        state.store_workload(&old).unwrap();
        assert_eq!(end(&state), Some(1_500));
    }

    #[test]
    fn a_damaged_account_names_nobody_and_hides_no_other_workload() {
        let directory = tempfile::tempdir().unwrap();
        let state = LocalState::open(directory.path()).unwrap();
        for (workload, lease) in [("damaged", "7"), ("whole", "8")] {
            state.reserve_workload(&leased(workload, lease), 8).unwrap();
        }
        let key = state.lease_key(b"7").unwrap();
        state.lease_consumers.insert(key, &[1u8; 5][..]).unwrap();
        state.note_lease_consumer("8", [3; 32]).unwrap();

        assert_eq!(state.workload_account("damaged").unwrap(), None);
        assert_eq!(state.workload_account("whole").unwrap(), Some([3; 32]));
        assert_eq!(
            state.workload_ids_of([3; 32]).unwrap(),
            ["whole".to_string()].into()
        );
        assert!(state.workload_ids_of([0; 32]).unwrap().is_empty());
    }

    fn leased(workload_id: &str, lease_id: &str) -> WorkloadRecord {
        WorkloadRecord {
            tenant: None,
            tenant_network: false,
            volume_uuid: None,
            tenant_key: None,
            gpu_devices: Vec::new(),
            workload_id: workload_id.to_string(),
            lease_id: lease_id.to_string(),
            image: "example@sha256:digest".to_string(),
            spec_hash: [7; 32],
            container_id: Some(format!("container-{workload_id}")),
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
            chain: None,
        }
    }

    /// Only a record that still says that it runs changes, and only its phase.
    #[test]
    fn noting_a_stop_changes_the_phase_alone_and_keeps_one_already_written() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open");
        for (id, before, after) in [
            ("w1", WorkloadPhase::Running, WorkloadPhase::Stopped),
            ("w2", WorkloadPhase::Stopping, WorkloadPhase::Stopped),
            ("w3", WorkloadPhase::Failed, WorkloadPhase::Failed),
            ("pgdb-1", WorkloadPhase::Running, WorkloadPhase::Retained),
            ("pgdb-2", WorkloadPhase::Retained, WorkloadPhase::Retained),
        ] {
            assert_eq!(id.starts_with("pgdb-"), is_database_record_id(id));
            let mut record = leased(id, "7");
            state.reserve_workload(&record, 8).expect("reserve");
            record.phase = before;
            state.store_workload(&record).expect("store");
            state.note_stopped(id).expect("note");
            record.phase = after;
            assert_eq!(state.workload(id).expect("record"), record, "{id}");
        }
        assert!(matches!(
            state.note_stopped("unknown"),
            Err(LocalStateError::WorkloadNotFound(_))
        ));
    }

    fn function(lease_id: u64) -> StoredFunction {
        StoredFunction {
            lease_id,
            image_digest: "sha256:digest".to_string(),
            memory_mb: 64,
            max_duration_ms: 1000,
            lease_end_unix: 1_700_000_000,
        }
    }

    fn binding(key: u8) -> RotationBinding {
        RotationBinding {
            tsi_public_key: vec![key; 32],
            secret_names: vec!["db-password".to_string()],
            commitment: None,
        }
    }

    #[test]
    fn a_new_chain_reuses_the_lease_numbers_of_the_old_one() {
        let directory = tempfile::tempdir().expect("temporary directory");
        {
            let state = LocalState::open(directory.path()).expect("open state");
            state.bind_chain(OLD_CHAIN).expect("bind");
            state
                .reserve_workload(&leased("old", "42"), 8)
                .expect("reserve");
            state.store_function(&function(42)).expect("function");
            state.refuse_function(43, "too large").expect("refusal");
            state
                .store_rotation_binding("42", &binding(1))
                .expect("binding");
        }
        let state = LocalState::open_bounded(directory.path()).expect("reopen state");
        let found = state.bind_chain(NEW_CHAIN).expect("bind");
        assert_eq!(found.workloads, vec![("old".to_string(), "42".to_string())]);
        assert!(found.unproven_workloads.is_empty());
        assert_eq!(found.other_entries, 3);

        // Lease 42 of the new chain is free, in every record.
        assert!(state.workloads_for_lease("42").expect("scan").is_empty());
        assert!(state.functions().expect("functions").is_empty());
        assert_eq!(state.function_refusal(43).expect("refusal"), None);
        assert!(state.refused_function_leases().expect("leases").is_empty());
        assert_eq!(state.rotation_binding("42").expect("binding"), None);
        assert!(matches!(
            state.reserve_workload(&leased("new", "42"), 8),
            Err(LocalStateError::ChainUnconfirmed)
        ));
        state.confirm_chain(NEW_CHAIN).expect("confirm");
        state
            .reserve_workload(&leased("new", "42"), 8)
            .expect("reserve");
        state
            .store_rotation_binding("42", &binding(2))
            .expect("another tenant's binding");
        state.remove_function(42).expect("nothing to remove");

        // Nothing was deleted, and the old workload is still listed to be stopped.
        let old = state.workload("old").expect("kept");
        assert!(state.is_from_another_chain(&old));
        assert_eq!(state.workloads().expect("all").len(), 2);
        drop(state);
        let state = LocalState::open_bounded(directory.path()).expect("reopen state");
        state.bind_chain(OLD_CHAIN).expect("bind");
        assert_eq!(state.functions().expect("functions"), vec![function(42)]);
        assert_eq!(
            state.rotation_binding("42").expect("binding"),
            Some(binding(1))
        );
        let visible = state.workloads_for_lease("42").expect("scan");
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].workload_id, "old");
    }

    #[test]
    fn lease_numbers_are_not_read_before_the_chain_is_known() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        state
            .reserve_workload(&leased("w1", "42"), 8)
            .expect("reserve");
        state.expect_chain();
        assert!(matches!(
            state.workloads_for_lease("42"),
            Err(LocalStateError::ChainUnknown)
        ));
        assert!(matches!(
            state.functions(),
            Err(LocalStateError::ChainUnknown)
        ));
        assert!(matches!(
            state.rotation_bindings(),
            Err(LocalStateError::ChainUnknown)
        ));
        state.bind_chain(OLD_CHAIN).expect("bind");
        state.expect_chain();
        assert_eq!(state.workloads_for_lease("42").expect("scan").len(), 1);
        assert!(matches!(
            state.bind_chain(NEW_CHAIN),
            Err(LocalStateError::ChainChanged)
        ));
    }

    #[test]
    fn a_rotation_binding_gives_way_to_another_lease_of_the_same_number() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        state.bind_chain(OLD_CHAIN).expect("bind");
        let of = |key, lease| RotationBinding {
            commitment: Some([lease; 32]),
            ..binding(key)
        };
        state.store_rotation_binding("42", &of(1, 1)).expect("new");
        assert!(matches!(
            state.store_rotation_binding("42", &of(2, 1)),
            Err(LocalStateError::RotationBindingConflict(_))
        ));
        state
            .store_rotation_binding("42", &of(2, 2))
            .expect("the chain started over from the same spec");
        assert_eq!(
            state.rotation_binding("42").expect("binding"),
            Some(of(2, 2))
        );
    }

    #[test]
    fn an_adopted_record_brings_its_rotation_binding_and_nothing_else() {
        let directory = tempfile::tempdir().expect("temporary directory");
        {
            // Written before records named their chain.
            let state = LocalState::open(directory.path()).expect("open state");
            for (workload, lease) in [("w1", "42"), ("w2", "43")] {
                let mut json =
                    serde_json::to_value(leased(workload, lease)).expect("encode record");
                json.as_object_mut().expect("object").remove("chain");
                state
                    .workloads
                    .insert(workload, serde_json::to_vec(&json).expect("json"))
                    .expect("insert");
                state
                    .store_rotation_binding(lease, &binding(1))
                    .expect("binding");
            }
        }
        let state = LocalState::open_bounded(directory.path()).expect("reopen state");
        state.expect_chain();
        state
            .settle_workload_chain("w1", RecordChain::Genesis(OLD_CHAIN))
            .expect("settle");
        let found = state.bind_chain(OLD_CHAIN).expect("bind");
        assert_eq!(
            found.unproven_workloads,
            vec![("w2".to_string(), "43".to_string())]
        );
        assert_eq!(found.other_entries, 1, "only the binding of lease 43");
        assert!(state.lease_was_adopted(42).expect("adopted"));
        assert!(!state.lease_was_adopted(43).expect("adopted"));
        assert_eq!(
            state.rotation_bindings().expect("bindings"),
            vec![(42, binding(1))]
        );
        // The unproven record still holds its lease number.
        assert_eq!(state.workloads_for_lease("43").expect("scan").len(), 1);

        // The name of another chain stays, also when a caller writes an older copy back.
        state
            .settle_workload_chain("w1", RecordChain::NotOn(NEW_CHAIN))
            .expect("ignored");
        state.store_workload(&leased("w1", "42")).expect("store");
        assert_eq!(
            state.workload("w1").expect("record").chain,
            Some(RecordChain::Genesis(OLD_CHAIN))
        );
    }
}

/// The prefix of a database's record id: a tenant's workload id is always a plain UUID, so
/// no record with this prefix is one of a lease's workloads.
pub const DATABASE_RECORD_PREFIX: &str = "pgdb-";

/// the one name of a database's data volume, from its record id. Placement, the start that mounts it
/// again, and the sweep that deletes it all use this function.
pub fn database_volume_name(record_id: &str) -> String {
    format!("openinfra-pgdata-{record_id}")
}

/// Whether a local-state record belongs to a managed database rather than a workload.
/// the secret folder that holds a managed database's CA key. It is named from the database's
/// workload uuid (as text), so the executor can erase it at the lease's end without agent-pgdb.
/// agent-pgdb's `database_ca_secret_key` returns this same name (its test checks it).
pub fn database_ca_folder(workload_uuid: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("openinfra-database-ca:{workload_uuid}").as_bytes());
    let h: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "pgdb-{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

pub fn is_database_record_id(workload_id: &str) -> bool {
    workload_id.starts_with(DATABASE_RECORD_PREFIX)
}

/// CP11: the current time in Unix seconds (0 before the epoch).
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod end_retention_tests {
    use super::*;

    /// Item (no tenant known): an end with no retention entry and no tenant writes nothing, so the volume has
    /// no entry and the sweep keeps it; the caller is told by the return value.
    #[test]
    fn an_end_with_no_tenant_and_no_entry_writes_nothing() {
        let dir = std::env::temp_dir().join(format!("end-retention-{}", uuid_like()));
        let state = LocalState::open(&dir).expect("state");
        let id = "pgdb-00000000-0000-0000-0000-000000000001";
        let made = state
            .end_database_retention(id, None, true, 1_000)
            .expect("end");
        assert!(
            !made,
            "an end with no tenant reported a retention it could not write"
        );
        assert!(state
            .volume_retentions()
            .expect("read")
            .iter()
            .all(|(entry_id, _)| entry_id != id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A later end cannot shorten a retention: the first deadline and the longest chain period stay.
    #[test]
    fn a_later_end_keeps_the_first_deadline_and_the_longest_period() {
        let dir = std::env::temp_dir().join(format!("end-retention-{}", uuid_like()));
        let state = LocalState::open(&dir).expect("state");
        let id = "pgdb-00000000-0000-0000-0000-000000000002";
        assert!(state
            .end_database_retention(id, Some([3u8; 32]), true, 5_000)
            .expect("first end"));
        assert!(state
            .end_database_retention(id, None, false, 1_000)
            .expect("second end"));
        let (_, entry) = state
            .volume_retentions()
            .expect("read")
            .into_iter()
            .find(|(entry_id, _)| entry_id == id)
            .expect("entry");
        assert_eq!(entry.retained_until, Some(5_000));
        assert_eq!(
            entry.chain_period_secs, DATABASE_VOLUME_RETENTION_SECS,
            "a later never-ran end shortened the retention"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// an end that comes after the chain's reading was anchored must give the chain clock the same
    /// period as the host clock. A database first ended without a run (no period) and anchored, then disputed
    /// (a run), keeps the full chain period from its anchor, not the zero period it was anchored with.
    #[test]
    fn a_later_run_end_gives_the_anchored_chain_clock_the_full_period() {
        let dir = std::env::temp_dir().join(format!("end-retention-{}", uuid_like()));
        let state = LocalState::open(&dir).expect("state");
        let id = "pgdb-00000000-0000-0000-0000-000000000003";
        assert!(state
            .end_database_retention(id, Some([4u8; 32]), false, 1_000)
            .expect("never-ran end"));
        state.anchor_volume_chain(id, 100).expect("anchor");
        assert!(state
            .end_database_retention(id, None, true, 2_000)
            .expect("disputed end"));
        let (_, entry) = state
            .volume_retentions()
            .expect("read")
            .into_iter()
            .find(|(entry_id, _)| entry_id == id)
            .expect("entry");
        // The anchor is the host's deadline (1_000), which is later than the chain reading plus its zero period.
        assert_eq!(
            entry.chain_until,
            Some(1_000 + DATABASE_VOLUME_RETENTION_SECS),
            "the chain clock keeps the period from the later of its reading and the host's deadline"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The period comes from the chain's reading, not the host's clock: a database whose host deadline is 97 days
    /// after the chain's reading keeps its volume 97 days from that reading, whatever the host's clock says.
    #[test]
    fn the_chain_period_does_not_come_from_the_host_clock() {
        const DAY: i64 = 86_400;
        let dir = std::env::temp_dir().join(format!("end-retention-{}", uuid_like()));
        let state = LocalState::open(&dir).expect("state");
        let id = "pgdb-00000000-0000-0000-0000-000000000006";
        let chain_now = 1_000_000;
        assert!(state
            .end_database_retention(id, Some([7u8; 32]), true, chain_now + 97 * DAY)
            .expect("ran end"));
        let entry = state
            .anchor_volume_chain(id, chain_now)
            .expect("anchor")
            .expect("entry");
        assert_eq!(entry.chain_until, Some(chain_now + 97 * DAY));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Clock skew, one direction: the host's clock is minutes ahead of the chain's reading. The volume goes
    /// on the chain's date, which is the host's deadline, late and finite, never early and never never.
    #[test]
    fn a_host_clock_ahead_of_the_chain_wipes_late_and_finite() {
        const MINUTE: i64 = 60;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("end-retention-{}", uuid_like()));
        let state = LocalState::open(&dir).expect("state");
        let id = "pgdb-00000000-0000-0000-0000-000000000007";
        let deadline = now + 3_600 + DATABASE_VOLUME_RETENTION_SECS;
        assert!(state
            .end_database_retention(id, Some([8u8; 32]), true, deadline)
            .expect("ran end"));
        let chain_now = now - 5 * MINUTE;
        let entry = state
            .anchor_volume_chain(id, chain_now)
            .expect("anchor")
            .expect("entry");
        let until = entry.chain_until.expect("a finite chain date");
        assert!(
            until >= deadline,
            "the volume would go before the host's deadline"
        );
        assert!(
            until <= deadline + 5 * MINUTE,
            "the chain date is later than the host's deadline by more than the skew"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Clock skew, the other direction: the chain's reading is minutes ahead of the host's clock, and the
    /// host's deadline is soon. The chain's own period counts from its reading, so the wipe is finite too.
    #[test]
    fn a_chain_reading_ahead_of_the_host_wipes_on_its_own_period() {
        const MINUTE: i64 = 60;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("end-retention-{}", uuid_like()));
        let state = LocalState::open(&dir).expect("state");
        let id = "pgdb-00000000-0000-0000-0000-000000000008";
        assert!(state
            .end_database_retention(id, Some([9u8; 32]), true, now + 3_600)
            .expect("ran end"));
        let chain_now = now + 5 * MINUTE;
        let entry = state
            .anchor_volume_chain(id, chain_now)
            .expect("anchor")
            .expect("entry");
        assert_eq!(
            entry.chain_until,
            Some(chain_now + DATABASE_VOLUME_RETENTION_SECS),
            "the chain's own period counts from its reading, not from the host's clock"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The chain's date is never earlier than the host's deadline: an anchor takes the later of the chain
    /// reading plus its period and the host's deadline.
    #[test]
    fn the_chain_anchor_is_never_before_the_host_deadline() {
        let dir = std::env::temp_dir().join(format!("end-retention-{}", uuid_like()));
        let state = LocalState::open(&dir).expect("state");
        let late = "pgdb-00000000-0000-0000-0000-000000000004";
        assert!(state
            .end_database_retention(late, Some([5u8; 32]), true, 9_000_000)
            .expect("ran end"));
        let entry = state
            .anchor_volume_chain(late, 100)
            .expect("anchor")
            .expect("entry");
        assert_eq!(
            entry.chain_until,
            Some(9_000_000),
            "the host's later deadline is the chain's date"
        );
        let early = "pgdb-00000000-0000-0000-0000-000000000005";
        assert!(state
            .end_database_retention(early, Some([6u8; 32]), true, 200)
            .expect("ran end"));
        let entry = state
            .anchor_volume_chain(early, 100)
            .expect("anchor")
            .expect("entry");
        assert_eq!(
            entry.chain_until,
            Some(100 + DATABASE_VOLUME_RETENTION_SECS),
            "the chain reading plus its period is later than the host's deadline"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// a tenant's stop of a lease whose database has no retention entry still stops the lease: the
    /// tenant on the record writes the entry, and the database is retained.
    #[test]
    fn dp97_a_database_without_an_entry_does_not_hold_up_its_lease_stop() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let id = "pgdb-6f1d2c3e-0000-4000-8000-000000000009";
        let record = WorkloadRecord {
            chain: None,
            tenant: Some([9; 32]),
            volume_uuid: None,
            tenant_key: None,
            tenant_network: false,
            gpu_devices: Vec::new(),
            workload_id: id.to_string(),
            lease_id: "7".to_string(),
            image: "example:tag".to_string(),
            spec_hash: [1; 32],
            container_id: Some(format!("c-{id}")),
            vm_handle: None,
            runtime: WorkloadRuntime::Container,
            phase: WorkloadPhase::Running,
            egress_mbps: 0,
            rate_limited: false,
            lease_end: Some(1_700_000_000),
            first_lease_end: None,
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
            verified_deploy: None,
        };
        state
            .reserve_workload(&record, 10)
            .expect("reserve the database without any retention entry");
        let retained = state
            .retain_databases_of_lease("7", 42)
            .expect("the lease's stop is not refused over the missing entry");
        assert_eq!(retained, vec![id.to_string()]);
        assert_eq!(
            state.workload(id).expect("database").phase,
            WorkloadPhase::Retained
        );
        let entry = state
            .volume_retentions()
            .expect("read")
            .into_iter()
            .find(|(key, _)| key == id)
            .expect("the tenant on the record wrote the entry");
        assert_eq!(entry.1.retained_until, Some(42));
    }

    /// Both clocks reach the same date when a database ends long before its lease. Its host deadline is
    #[test]
    fn a_run_end_with_a_late_host_deadline_gives_the_chain_the_same_date() {
        let dir = std::env::temp_dir().join(format!("end-retention-{}", uuid_like()));
        let state = LocalState::open(&dir).expect("state");
        let id = "pgdb-00000000-0000-0000-0000-000000000004";
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let host_until = now + 97 * 86_400;
        assert!(state
            .end_database_retention(id, Some([5u8; 32]), true, host_until)
            .expect("disputed end"));
        state.anchor_volume_chain(id, 100).expect("anchor");
        let (_, entry) = state
            .volume_retentions()
            .expect("read")
            .into_iter()
            .find(|(entry_id, _)| entry_id == id)
            .expect("entry");
        let chain_until = entry.chain_until.expect("anchored");
        assert!(
            chain_until >= 100 + 97 * 86_400 - 60,
            "the chain stops at {} days, the host holds to day 97",
            (chain_until - 100) / 86_400
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn uuid_like() -> String {
        format!(
            "{:?}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        )
    }
}

#[cfg(test)]
mod mesh_role_store_tests {
    use super::*;

    #[test]
    fn a_stored_role_and_the_first_start_survive_a_reopen() {
        let directory = tempfile::tempdir().expect("directory");
        let id = "0b5e3f2a-0000-4000-8000-000000000042";
        {
            let state = LocalState::open(directory.path()).expect("open state");
            assert_eq!(state.mesh_role(id).expect("read"), None);
            assert!(!state.database_started(id).expect("read"));
            state
                .set_mesh_role(id, MeshRoleRecord::DatabaseServer)
                .expect("write role");
            state.note_database_started(id).expect("note start");
        }
        let state = LocalState::open(directory.path()).expect("reopen state");
        assert_eq!(
            state.mesh_role(id).expect("read"),
            Some(MeshRoleRecord::DatabaseServer)
        );
        assert!(state.database_started(id).expect("read"));
    }

    #[test]
    fn an_unreadable_stored_role_is_an_error_not_a_role() {
        let directory = tempfile::tempdir().expect("directory");
        let id = "0b5e3f2a-0000-4000-8000-000000000043";
        let state = LocalState::open(directory.path()).expect("open state");
        state
            .mesh_roles
            .insert(id.as_bytes(), &[9u8][..])
            .expect("insert");
        assert!(matches!(
            state.mesh_role(id),
            Err(LocalStateError::CorruptMeshRole(_))
        ));
    }
}

/// The stored setup record of a database (see `LocalState::setup_record`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupRecordState {
    pub complete: bool,
    pub genesis: [u8; 32],
    pub lease: u64,
}

fn setup_bytes(phase: u8, genesis: &[u8; 32], lease: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(41);
    out.push(phase);
    out.extend_from_slice(genesis);
    out.extend_from_slice(&lease.to_be_bytes());
    out
}

#[cfg(test)]
mod setup_record_tests {
    use super::*;

    #[test]
    fn a_setup_record_goes_started_then_complete_and_is_kept_for_its_own_lease_only() {
        let dir =
            std::env::temp_dir().join(format!("setup-rec-{}-{}", std::process::id(), line!()));
        let st = LocalState::open(&dir).expect("state");
        let id = "pgdb-11111111-1111-1111-1111-111111111111";
        let g = [3u8; 32];
        assert!(st.setup_record(id).unwrap().is_none());
        st.note_setup_started(id, &g, 9).unwrap();
        let r = st.setup_record(id).unwrap().unwrap();
        assert!(!r.complete && r.genesis == g && r.lease == 9);
        // Complete only for the same genesis and lease.
        assert!(st.note_setup_complete(id, &[4u8; 32], 9).is_err());
        assert!(st.note_setup_complete(id, &g, 10).is_err());
        st.note_setup_complete(id, &g, 9).unwrap();
        assert!(st.setup_record(id).unwrap().unwrap().complete);
        // A complete record is never moved back to started.
        assert!(st.note_setup_started(id, &g, 9).is_err());
        st.forget_setup_record(id).unwrap();
        assert!(st.setup_record(id).unwrap().is_none());
    }
}

#[cfg(test)]
mod kept_named_volume_tests {
    use super::*;

    #[test]
    fn a_named_volume_is_kept_only_after_its_leases_are_over_and_until_it_is_erased() {
        const GIB: i64 = 1024 * 1024 * 1024;
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let idle = VolumeDeadline {
            chain_until: 100,
            wall_until: 100,
        };
        let set_idle = |name: &str| {
            let seen = state.volume_lifetime(name).expect("read");
            let mut next = seen.clone();
            next.idle = Some(idle);
            assert!(state
                .replace_volume_lifetime(name, &seen, &next)
                .expect("set"));
        };
        state
            .note_volume_lease("openinfra-volume-a", "lease-1")
            .expect("lease");
        state
            .note_volume_size("openinfra-volume-a", 2 * GIB)
            .expect("size");
        state
            .note_volume_size("openinfra-volume-a", 9 * GIB)
            .expect("a second size is ignored");
        // While its lease runs, the volume is held by that lease, not kept.
        assert_eq!(state.kept_named_volume_bytes(i64::MAX).expect("kept"), 0);
        set_idle("openinfra-volume-a");
        assert_eq!(
            state.kept_named_volume_bytes(i64::MAX).expect("kept"),
            2 * GIB
        );
        // A volume whose size was never recorded counts as the bytes given for it.
        state
            .note_volume_lease("openinfra-volume-b", "lease-2")
            .expect("lease b");
        set_idle("openinfra-volume-b");
        assert_eq!(state.kept_named_volume_bytes(GIB).expect("kept"), 3 * GIB);
        // Once erased, it is no longer kept.
        let seen = state.volume_lifetime("openinfra-volume-a").expect("read");
        let mut erased = seen.clone();
        erased.erased = Some(101);
        assert!(state
            .replace_volume_lifetime("openinfra-volume-a", &seen, &erased)
            .expect("erase"));
        assert_eq!(state.kept_named_volume_bytes(GIB).expect("kept"), GIB);
    }
}

#[cfg(test)]
mod retained_volume_capacity_tests {
    use super::*;

    #[test]
    fn a_retained_volume_takes_no_workload_slot() {
        // A retained database holds only its disk: every phase that runs or can run again takes a slot,
        // and the phases that are over do not.
        for phase in [
            WorkloadPhase::Provisioning,
            WorkloadPhase::Starting,
            WorkloadPhase::Running,
            WorkloadPhase::Stopping,
            WorkloadPhase::Fenced,
        ] {
            assert!(phase.consumes_capacity(), "{phase:?} takes a slot");
        }
        for phase in [
            WorkloadPhase::Stopped,
            WorkloadPhase::Failed,
            WorkloadPhase::Lost,
            WorkloadPhase::Retained,
        ] {
            assert!(!phase.consumes_capacity(), "{phase:?} takes no slot");
        }
    }

    #[test]
    fn a_retained_volume_keeps_its_deadline_across_a_restart() {
        const GIB: i64 = 1024 * 1024 * 1024;
        let directory = tempfile::tempdir().expect("temporary directory");
        let volume = VolumeRetention {
            tenant: [9; 32],
            volume_name: "vol-kept".to_string(),
            retained_until: Some(42),
            volume_bytes: 2 * GIB,
            chain_period_secs: 0,
            chain_until: None,
        };
        {
            let state = LocalState::open(directory.path()).expect("open state");
            state
                .begin_volume_retention("kept-db", &volume)
                .expect("retention");
        }
        let state = LocalState::open(directory.path()).expect("reopen state");
        assert_eq!(
            state.retained_volume_bytes().expect("retained bytes"),
            2 * GIB,
            "the volume is still retained after the restart"
        );
        let entries = state.volume_retention_entries().expect("entries");
        let (_, kept) = entries
            .iter()
            .find(|(id, _)| id.as_str() == "kept-db")
            .expect("the retained volume after the restart");
        assert_eq!(kept.as_ref().expect("decodes").retained_until, Some(42));
    }

    #[test]
    fn retained_bytes_count_only_volumes_that_reached_a_deadline() {
        const GIB: i64 = 1024 * 1024 * 1024;
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let volume = |name: &str, retained_until: Option<i64>, volume_bytes: i64| VolumeRetention {
            tenant: [9; 32],
            volume_name: name.to_string(),
            retained_until,
            volume_bytes,
            chain_period_secs: 0,
            chain_until: None,
        };
        state
            .begin_volume_retention("pending-db", &volume("vol-pending", None, GIB))
            .expect("pending retention");
        state
            .begin_volume_retention("kept-db", &volume("vol-kept", Some(42), 2 * GIB))
            .expect("kept retention");

        assert_eq!(
            state.retained_volume_bytes().expect("retained bytes"),
            2 * GIB
        );
        assert_eq!(
            state.database_volume_bytes_held().expect("held bytes"),
            3 * GIB,
            "a pending placement is promised its bytes, though not yet retained"
        );
        state.end_volume_retention("kept-db").expect("wiped");
        assert_eq!(state.retained_volume_bytes().expect("retained bytes"), 0);
    }
}

#[cfg(test)]
mod lease_index_tests {
    use super::*;

    #[test]
    fn a_lease_index_is_kept_for_its_own_chain_across_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let index = LeaseIndex {
            next_unread: 12,
            open: [3, 11].into(),
            map_cursor: Some(vec![7; 56]),
        };
        {
            let state = LocalState::open(dir.path()).expect("open");
            assert_eq!(state.lease_index(&[1; 32]).expect("read"), None);
            state.store_lease_index(&[1; 32], &index).expect("store");
        }
        let state = LocalState::open(dir.path()).expect("reopen");
        assert_eq!(state.lease_index(&[1; 32]).expect("read"), Some(index));
        assert_eq!(state.lease_index(&[2; 32]).expect("read"), None);
    }
}
