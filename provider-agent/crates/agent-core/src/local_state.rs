use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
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
const WORKLOAD_TREE: &str = "workloads-v1";
const EVENT_HEAD_TREE: &str = "event_heads";
const PENDING_ATTESTATION_TREE: &str = "pending_attestations";
const ATTESTATION_ENTRY_TREE: &str = "attestation_entries";
const METERING_TREE: &str = "metering-cursors-v1";

#[derive(Debug, Error)]
pub enum LocalStateError {
    #[error("local state storage failed: {0}")]
    Storage(#[from] sled::Error),
    #[error("stored heartbeat sequence is corrupt")]
    CorruptSequence,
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
    #[error("workload state serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("workload {0} was not found")]
    WorkloadNotFound(String),
    #[error("workload {0} already exists with another specification")]
    WorkloadConflict(String),
    #[error("maximum active workload count ({0}) reached")]
    WorkloadCapacity(usize),
    #[error("workload state lock is poisoned")]
    LockPoisoned,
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
}

impl WorkloadPhase {
    pub fn consumes_capacity(self) -> bool {
        !matches!(self, Self::Stopped | Self::Failed | Self::Lost)
    }
}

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadRecord {
    pub workload_id: String,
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

pub struct LocalState {
    database: sled::Db,
    workloads: sled::Tree,
    metering: sled::Tree,
    event_heads: sled::Tree,
    pending_attestations: sled::Tree,
    attestation_entries: sled::Tree,
    workload_lock: Mutex<()>,
}

impl LocalState {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LocalStateError> {
        let database = sled::open(path)?;
        let workloads = database.open_tree(WORKLOAD_TREE)?;
        let metering = database.open_tree(METERING_TREE)?;
        let event_heads = database.open_tree(EVENT_HEAD_TREE)?;
        let pending_attestations = database.open_tree(PENDING_ATTESTATION_TREE)?;
        let attestation_entries = database.open_tree(ATTESTATION_ENTRY_TREE)?;
        Ok(Self {
            attestation_entries,
            database,
            workloads,
            metering,
            event_heads,
            pending_attestations,
            workload_lock: Mutex::new(()),
        })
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

    /// Keeps one accepted attestation entry, encoded, so a tenant can read
    /// its workload's chain later. Keys are subject, then sequence, so one
    /// subject's entries are a contiguous range. Durable when it returns.
    pub fn record_attestation_entry(
        &self,
        subject_id: &[u8],
        sequence: u64,
        encoded: &[u8],
    ) -> Result<(), LocalStateError> {
        self.attestation_entries
            .insert(attestation_entry_key(subject_id, sequence), encoded)?;
        self.database.flush()?;
        Ok(())
    }

    /// Up to `limit` entries of one subject with sequence greater than
    /// `after_sequence`, oldest first.
    pub fn attestation_entries(
        &self,
        subject_id: &[u8],
        after_sequence: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Vec<u8>)>, LocalStateError> {
        let prefix = attestation_subject_prefix(subject_id);
        let start = attestation_entry_key(subject_id, after_sequence.saturating_add(1));
        let mut out = Vec::new();
        for item in self.attestation_entries.range(start..) {
            let (key, value) = item?;
            if !key.starts_with(&prefix) || out.len() >= limit {
                break;
            }
            let sequence_bytes: [u8; 8] = key[prefix.len()..]
                .try_into()
                .map_err(|_| LocalStateError::CorruptEventHead("attestation entry key".into()))?;
            out.push((u64::from_be_bytes(sequence_bytes), value.to_vec()));
        }
        Ok(out)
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
        self.database.insert(
            LEAF_CERTIFICATE_KEY,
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
        match self.database.get(LEAF_CERTIFICATE_KEY)? {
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
    pub fn reserve_workload(
        &self,
        candidate: &WorkloadRecord,
        max_active: usize,
    ) -> Result<Reservation, LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        if let Some(encoded) = self.workloads.get(candidate.workload_id.as_bytes())? {
            let existing: WorkloadRecord = serde_json::from_slice(&encoded)?;
            if existing.spec_hash != candidate.spec_hash {
                return Err(LocalStateError::WorkloadConflict(
                    candidate.workload_id.clone(),
                ));
            }
            // A Failed or Lost record holds no slot: retrying it needs a
            // free one again.
            if matches!(existing.phase, WorkloadPhase::Failed | WorkloadPhase::Lost) {
                self.check_capacity(candidate.runtime, max_active)?;
                // Nothing was ever created for it, so the retry starts
                // from the new request and takes the slot now.
                if existing.container_id.is_none() && existing.vm_handle.is_none() {
                    self.workloads.insert(
                        candidate.workload_id.as_bytes(),
                        serde_json::to_vec(candidate)?,
                    )?;
                    self.workloads.flush()?;
                }
            }
            return Ok(Reservation::Existing);
        }
        self.check_capacity(candidate.runtime, max_active)?;
        self.workloads.insert(
            candidate.workload_id.as_bytes(),
            serde_json::to_vec(candidate)?,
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
            .filter(|record| record.runtime == runtime && record.phase.consumes_capacity())
            .count();
        if active >= max_active {
            return Err(LocalStateError::WorkloadCapacity(max_active));
        }
        Ok(())
    }

    pub fn workload(&self, workload_id: &str) -> Result<WorkloadRecord, LocalStateError> {
        let encoded = self
            .workloads
            .get(workload_id.as_bytes())?
            .ok_or_else(|| LocalStateError::WorkloadNotFound(workload_id.to_string()))?;
        Ok(serde_json::from_slice(&encoded)?)
    }

    pub fn store_workload(&self, record: &WorkloadRecord) -> Result<(), LocalStateError> {
        let _guard = self
            .workload_lock
            .lock()
            .map_err(|_| LocalStateError::LockPoisoned)?;
        if !self.workloads.contains_key(record.workload_id.as_bytes())? {
            return Err(LocalStateError::WorkloadNotFound(
                record.workload_id.clone(),
            ));
        }
        self.workloads
            .insert(record.workload_id.as_bytes(), serde_json::to_vec(record)?)?;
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
            .workloads()?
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

/// The genesis-keyed marker key (issue #331): `prefix ++ genesis_hash`.
fn bond_satisfied_key(genesis_hash: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(BOND_SATISFIED_KEY_PREFIX.len() + 32);
    key.extend_from_slice(BOND_SATISFIED_KEY_PREFIX);
    key.extend_from_slice(genesis_hash);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue #283: opens the sled-backed `LocalState` at `path`, waiting
    /// bounded on sled's *asynchronous* release of the database-file lock.
    ///
    /// sled's drop path never joins its global write threadpool: the last
    /// `Arc<File>` -- and with it the exclusive `fs2` lock on the db file
    /// -- can still be held by a queued `write_to_log` task for a sliver
    /// after the final `Db` handle is dropped. A restart-shaped test that
    /// drops one `LocalState` and immediately reopens the same directory
    /// can therefore meet sled's non-blocking `try_lock_exclusive` still
    /// holding `WouldBlock` under CI load -- the #283 flake class, observed
    /// in CI (run 48224883320, job "Provider Agent / Rust") on
    /// `workload_mapping_survives_reopen_and_enforces_conflicts` below
    /// (`could not acquire lock on "/tmp/.tmp3aetrc/db": WouldBlock`), and
    /// reproduced under load on `renewal_nonce_survives_reopen...` here.
    ///
    /// The retry engages only for that exact contention error and is
    /// bounded by a hard deadline, so no assertion is weakened: every
    /// other storage error -- and a lock that is genuinely never released
    /// -- still fails the test loudly. (sled's own `testing` feature makes
    /// the same trade for the same reason: it blocks on `lock_exclusive`
    /// instead of `try_lock_exclusive` "because during testing there are
    /// many filesystem race condition[s] ... causing locks to be held for
    /// long periods of time".) The brief `thread::sleep` only ever blocks
    /// the current test thread while that contention window is open.
    ///
    /// This is the canonical, regression-tested copy of the helper (see
    /// `open_local_state_waits_out_a_briefly_held_db_lock` below); the
    /// agent-executor test suite carries a deliberate twin
    /// (`tests::open_local_state`) because `cfg(test)` items do not cross
    /// crate boundaries, and promoting test-only logic into agent-core's
    /// production API was rejected: production opens `LocalState` once per
    /// process and `flock` is per-fd, so a same-process drop->reopen is the
    /// only shape that can hit this race.
    fn open_local_state(path: &Path) -> LocalState {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match LocalState::open(path) {
                Ok(state) => return state,
                Err(err) if is_sled_db_lock_contention(&err) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "sled db lock at {} still held after 10s: {err}",
                        path.display()
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(err) => panic!("open local state at {}: {err}", path.display()),
            }
        }
    }

    /// The contention signal sled surfaces through `LocalStateError`:
    /// its failed `try_lock_exclusive` is an `io::Error` whose Display
    /// reads `could not acquire lock on "<path>": ... WouldBlock ...`
    /// (wrapped by sled as `IO error: ...`, then by `LocalStateError` as
    /// `local state storage failed: ...`). The inner `io::Error` carries
    /// no discriminating kind (`ErrorKind::Other` around the formatted
    /// message), so the text is the only precise signal; the matcher is
    /// kept byte-identical to the agent-executor twin's. Should sled ever
    /// reword it, the retry simply never engages and the test behaves
    /// exactly as before; it can never fail silently.
    fn is_sled_db_lock_contention(err: &LocalStateError) -> bool {
        matches!(err, LocalStateError::Storage(_))
            && err.to_string().contains("could not acquire lock")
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
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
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
    fn workloads_for_lease_scans_read_only_by_lease_id() {
        // Issue #228 Phase A slice 2 (design §3.3 check 4): the read-only
        // lease-keyed scan over the same workloads-v1 tree -- no schema
        // change, no new structure.
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let record = |workload_id: &str, lease_id: &str| WorkloadRecord {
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
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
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
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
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
    fn reserve_workload_counts_container_and_vm_capacity_independently() {
        // ADR-033 §6: a VM's per-instance overhead is not comparable to
        // a container's, so max_workloads and max_vm_workloads must be
        // enforced as two independent ceilings, never sharing one active
        // count.
        let directory = tempfile::tempdir().expect("temporary directory");
        let state = LocalState::open(directory.path()).expect("open state");
        let container_record = |id: &str| WorkloadRecord {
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
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
        };
        let vm_record = |id: &str| WorkloadRecord {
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
            volume_mounts: Vec::new(),
            security_group_rules: None,
            security_groups_applied: false,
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
}

fn event_head_key(subject_type: &str, subject_id: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(subject_type.len() + 1 + subject_id.len());
    key.extend_from_slice(subject_type.as_bytes());
    key.push(0);
    key.extend_from_slice(subject_id);
    key
}

/// The first bytes of every key for one subject: a 2-byte length, then the id.
fn attestation_subject_prefix(subject_id: &[u8]) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(2 + subject_id.len());
    prefix.extend_from_slice(&(subject_id.len() as u16).to_be_bytes());
    prefix.extend_from_slice(subject_id);
    prefix
}

fn attestation_entry_key(subject_id: &[u8], sequence: u64) -> Vec<u8> {
    let mut key = attestation_subject_prefix(subject_id);
    key.extend_from_slice(&sequence.to_be_bytes());
    key
}

fn describe_key(key: &[u8]) -> String {
    String::from_utf8_lossy(key).replace('\0', ":")
}

#[cfg(test)]
mod event_head_tests {
    use super::*;

    #[test]
    fn attestation_entries_page_per_subject_in_sequence_order() {
        let dir = tempfile::tempdir().unwrap();
        let state = LocalState::open(dir.path()).unwrap();
        for sequence in 1..=3u64 {
            state
                .record_attestation_entry(b"p:w1", sequence, format!("e{sequence}").as_bytes())
                .unwrap();
        }
        state
            .record_attestation_entry(b"p:w10", 1, b"other")
            .unwrap();
        state
            .record_attestation_entry(b"p:w1", 9, b"skip-free")
            .unwrap();

        let first = state.attestation_entries(b"p:w1", 0, 2).unwrap();
        assert_eq!(
            first.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            vec![1, 2]
        );
        let second = state.attestation_entries(b"p:w1", 2, 2).unwrap();
        assert_eq!(
            second.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            vec![3, 9]
        );
        assert!(state.attestation_entries(b"p:w1", 9, 2).unwrap().is_empty());
        // A subject whose id is a prefix of another's never reads the other's entries.
        assert_eq!(state.attestation_entries(b"p:w", 0, 10).unwrap().len(), 0);
    }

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
        let state = LocalState::open(dir.path()).unwrap();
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
        let state = LocalState::open(dir.path()).unwrap();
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
}
