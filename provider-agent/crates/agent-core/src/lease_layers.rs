//! Per-lease record of which blobs a tenant's own copy was fetched and opened
//! for (ADR-077, security reads I2, J1, J3, J5).
//!
//! A digest is an identifier, not a secret, and Docker's image store is shared
//! by every tenant on the provider. So a manifest is accepted for a lease only
//! when this tenant's own copies were fetched and opened for that lease, every
//! blob the manifest names included. The list of blobs comes from the verified
//! manifest bytes, never from the caller. Records live in memory: after a
//! restart they are empty, so nothing is served until fetched again (J5).

use crate::function_tie::FunctionFetchError;
use crate::tenant::TenantAccount;
use rand::RngCore;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Media types the mirror serves as manifests. Manifest lists are refused.
pub const SUPPORTED_MANIFEST_MEDIA_TYPES: [&str; 2] = [
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
];

/// A strict content digest: `sha256:` followed by 64 lowercase hex digits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(String);

#[derive(Debug, PartialEq, Eq)]
pub struct DigestError;

impl Digest {
    pub fn parse(text: &str) -> Result<Self, DigestError> {
        let hex = text.strip_prefix("sha256:").ok_or(DigestError)?;
        let well_formed = hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if well_formed {
            Ok(Self(text.to_owned()))
        } else {
            Err(DigestError)
        }
    }

    pub fn of(bytes: &[u8]) -> Self {
        use sha2::{Digest as _, Sha256};
        Self(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A tenant's account key (32 bytes, as on chain), from the one accessor the
/// Agent has for it (`TenantAccount`, ADR-079 §6).
pub type AccountId = TenantAccount;

/// The typed key of a lease: the tenant's account and the lease number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseKey {
    pub tenant: AccountId,
    pub lease: u64,
}

/// The name a lease's images are pulled under. It has 128 random bits, is
/// never reused, and is never shown to a tenant (J3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseName([u8; 16]);

impl LeaseName {
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Parses 32 lowercase hex digits. Anything else is not a lease name.
    pub fn parse(text: &str) -> Option<Self> {
        let well_formed = text.len() == 32
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !well_formed {
            return None;
        }
        let mut bytes = [0u8; 16];
        hex::decode_to_slice(text, &mut bytes).ok()?;
        Some(Self(bytes))
    }

    pub fn as_hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// A manifest the lease has accepted, with the blobs it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub digest: Digest,
    pub media_type: String,
    /// The config blob and every layer, in manifest order.
    pub blobs: Vec<Digest>,
    /// The declared size of each blob, in the same order as `blobs`.
    pub sizes: Vec<u64>,
}

/// The most layers one manifest may name. Real images stay far below this.
pub const MAX_MANIFEST_LAYERS: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub enum AcceptError {
    NoLease,
    /// The manifest bytes do not hash to the digest they were fetched under.
    ManifestDigestMismatch,
    /// A manifest list, an index, or another media type.
    UnsupportedMediaType(String),
    /// The manifest is not a valid image manifest: no config, or a bad digest.
    Malformed(String),
    /// The manifest, or a blob it names, was not fetched and opened for this lease.
    NotOpenedForLease {
        digest: Digest,
    },
}

/// The wire form of an image manifest. Strict on purpose (K1): an unknown key,
/// a repeated key, or a `urls` entry is refused by the parser, and the bytes
/// must equal this struct's own serialization. A manifest that Docker could
/// read two ways, or from an address the tenant chose, is never accepted.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireManifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: String,
    config: WireDescriptor,
    layers: Vec<WireDescriptor>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDescriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    size: u64,
    digest: String,
}

/// Config media types the mirror accepts.
const CONFIG_MEDIA_TYPES: [&str; 2] = [
    "application/vnd.docker.container.image.v1+json",
    "application/vnd.oci.image.config.v1+json",
];

/// Layer media types the mirror accepts. Foreign or non-distributable layers are refused.
const LAYER_MEDIA_TYPES: [&str; 3] = [
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
    "application/vnd.docker.image.rootfs.diff.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
];

/// The canonical bytes of a manifest with these fields. The push side writes
/// manifests in this form, so an image copied from elsewhere gets a new digest.
pub fn canonical_manifest(
    media_type: &str,
    config: (&str, u64, &Digest),
    layers: &[(&str, u64, &Digest)],
) -> Vec<u8> {
    let wire = WireManifest {
        schema_version: 2,
        media_type: media_type.to_owned(),
        config: WireDescriptor {
            media_type: config.0.to_owned(),
            size: config.1,
            digest: config.2.as_str().to_owned(),
        },
        layers: layers
            .iter()
            .map(|(m, size, d)| WireDescriptor {
                media_type: (*m).to_owned(),
                size: *size,
                digest: d.as_str().to_owned(),
            })
            .collect(),
    };
    serde_json::to_vec(&wire).expect("manifest serializes")
}

/// Parses a manifest's bytes and derives the blobs it names. `digest` must be
/// the hash of the bytes, and the bytes must be canonical (K1).
pub fn parse_manifest(digest: &Digest, bytes: &[u8]) -> Result<Manifest, AcceptError> {
    if Digest::of(bytes) != *digest {
        return Err(AcceptError::ManifestDigestMismatch);
    }
    let wire: WireManifest =
        serde_json::from_slice(bytes).map_err(|e| AcceptError::Malformed(e.to_string()))?;
    if serde_json::to_vec(&wire).map_err(|e| AcceptError::Malformed(e.to_string()))? != bytes {
        return Err(AcceptError::Malformed(
            "manifest bytes are not in canonical form: an image pushed by plain Docker is refused \
             (Docker's own manifest bytes differ). Push it with tenantctl push-layers, which writes \
             the canonical manifest (ADR-077 K1)"
                .into(),
        ));
    }
    if wire.schema_version != 2 {
        return Err(AcceptError::Malformed("schemaVersion must be 2".into()));
    }
    if !SUPPORTED_MANIFEST_MEDIA_TYPES.contains(&wire.media_type.as_str()) {
        return Err(AcceptError::UnsupportedMediaType(wire.media_type));
    }
    if !CONFIG_MEDIA_TYPES.contains(&wire.config.media_type.as_str()) {
        return Err(AcceptError::UnsupportedMediaType(wire.config.media_type));
    }
    if wire.layers.len() > MAX_MANIFEST_LAYERS {
        return Err(AcceptError::Malformed(format!(
            "more than {MAX_MANIFEST_LAYERS} layers"
        )));
    }
    let mut blobs = vec![parse_blob_digest(&wire.config.digest)?];
    let mut sizes = vec![wire.config.size];
    for layer in &wire.layers {
        if !LAYER_MEDIA_TYPES.contains(&layer.media_type.as_str()) {
            return Err(AcceptError::UnsupportedMediaType(layer.media_type.clone()));
        }
        blobs.push(parse_blob_digest(&layer.digest)?);
        sizes.push(layer.size);
    }
    Ok(Manifest {
        digest: digest.clone(),
        media_type: wire.media_type,
        blobs,
        sizes,
    })
}

fn parse_blob_digest(text: &str) -> Result<Digest, AcceptError> {
    Digest::parse(text).map_err(|_| AcceptError::Malformed(format!("bad digest {text:?}")))
}

/// What one lease may serve: the blobs its tenant opened, and its accepted manifests.
#[derive(Debug)]
pub struct LeaseEntry {
    pub name: LeaseName,
    covered: BTreeSet<Digest>,
    manifests: BTreeMap<Digest, Manifest>,
    /// References this lease had before a restart (under the name of an earlier start). A
    /// container created before the restart still holds one, so the lease end removes it too.
    previous: BTreeSet<String>,
}

impl LeaseEntry {
    /// A blob this lease may serve: its own copy was fetched and opened.
    pub fn serves_blob(&self, digest: &Digest) -> bool {
        self.covered.contains(digest)
    }

    /// A manifest this lease may serve: accepted, and every blob it names covered (J1).
    pub fn serves_manifest(&self, digest: &Digest) -> Option<&Manifest> {
        let manifest = self.manifests.get(digest)?;
        let all_covered = manifest.blobs.iter().all(|b| self.covered.contains(b))
            && self.covered.contains(digest);
        all_covered.then_some(manifest)
    }
}

/// Every live lease and its records.
#[derive(Debug, Default)]
pub struct LeaseLayers {
    by_key: BTreeMap<LeaseKey, LeaseEntry>,
    /// IL21: the blobs a try of a lease brought and verified, kept for its next try. In use until
    /// the lease ends or is refused, or is accepted.
    kept: BTreeMap<LeaseKey, BTreeSet<Digest>>,
    /// IL14: the chain and the commitment each lease's layers were stored for. A lease number is
    /// unique on one chain only: after a chain reset the same number is another lease.
    bindings: BTreeMap<LeaseKey, ([u8; 32], [u8; 32])>,
    by_name: BTreeMap<LeaseName, LeaseKey>,
    /// References of ended leases that Docker still holds. Kept until Docker
    /// confirms the removal, and retried at the next lease end and at start (IW1).
    pending: BTreeSet<String>,
    /// Digests an image fetch in progress needs, with a count per digest. Counted as in
    /// use, so no lease end deletes them before the fetch is accepted or has failed.
    fetching: BTreeMap<Digest, usize>,
    /// Bumped at every lease end, so a fetch can tell whether its lease ended since it began
    /// (IW6) without holding the lock during a network read.
    generation: u64,
    /// The generation at which each lease number ended (kept for the process lifetime).
    ended_at: BTreeMap<u64, u64>,
    /// Declared bytes of the downloads in progress (ID2): counted against the disk limit
    /// while they run, so two downloads cannot both pass the check.
    downloading_bytes: u64,
    /// Bytes held on Docker's disk: a layer fetch's exact unpacked size plus its compressed copy,
    /// held from its walk until its Docker pull ends, and an ordinary pull's largest size while it
    /// runs. Counted by every room check on that disk, so two pulls at once cannot both count the
    /// same free room.
    docker_held: u64,
    /// The part of `docker_held` that ordinary pulls hold (IL40): ordinary pulls check only the layers' holds.
    ordinary_docker_held: u64,
    /// The folder of Docker's data root: the disk Docker unpacks to, with the floor of that disk.
    /// None until the Agent reads it; a layer fetch waits until then (IL42).
    docker_root: Option<(std::path::PathBuf, u64)>,
    /// The exact bytes an accepted lease's image needs on Docker's disk (IL34): its next try holds
    /// them again when its pull is tried again.
    accepted_need: BTreeMap<LeaseKey, u64>,
    /// ADR-077 ID4: the background fetches of the delivery path (one per lease at a time).
    fetches: FetchSlots,
}

/// ADR-077 ID4: most background image fetches at once, over all tenants.
pub const FETCHES_OVERALL: usize = 4;
/// RD3e: most abandoned reads (helpers still inside a read) at once, over all tenants. Threads and
/// sockets are what they hold, so this is well above the running cap; reaching it stops every new
/// fetch on the Agent until a read returns, and logs an error the operator sees.
pub const STUCK_CAP: usize = 16;
/// ADR-077 ID4: most background image fetches at once, for one tenant.
pub const FETCHES_PER_TENANT: usize = 1;
/// A lease that has not asked for a slot for this long leaves the line, so an abandoned
/// lease cannot hold the front of it.
pub const FETCH_LINE_STALE: Duration = Duration::from_secs(60);

/// What a delivery asks of the background fetch of its lease's image (ID4).
#[derive(Debug, Clone)]
pub enum FetchAnswer {
    /// Start the fetch now, with this cancel flag. The caller runs it and reports with
    /// [`FetchSlots::finish`], passing the same flag back.
    Start(Arc<AtomicBool>),
    /// Not yet: the fetch runs, or waits for a slot, or failed for now. Ask again later.
    Retry,
    /// The image is accepted; this is the reference the container starts from.
    Ready(String),
    /// Refused for good for this lease.
    Refused(String),
}

/// RD3b: a running fetch that has not reported within this time is dropped from the slots, so a
/// download whose read never returns cannot hold a slot for ever. It is the image deadline plus
/// a margin (the deadline itself is checked between reads, which a hung read never reaches).
pub const FETCH_HOLD_LIMIT: Duration = Duration::from_secs(40 * 60);

/// RD7: while the stuck-read cap holds, the error is logged at most this often (not at every ask).
pub const CAP_LOG_EVERY: Duration = Duration::from_secs(60);
/// After a not-yet answer, a lease's fetch waits this long before it starts again.
pub const FETCH_BACKOFF: Duration = Duration::from_secs(5);

/// Tries of a fetch whose manifest or layer is on no holder, before the deployment is refused
/// with the digest and the holders named. A missing object can be a publish still in progress, so
/// it is tried a few times with a growing wait, not refused at once.
pub const MAX_MISSING_TRIES: u32 = 6;

/// How long a node may stay unreachable before a deployment is refused: a node can come back, so
/// it is retried for this long, with the growing wait of [`missing_wait`], then refused naming it.
pub const UNREACHABLE_BOUND: Duration = Duration::from_secs(30 * 60);

/// The outcome of a fetch whose node was unreachable for `elapsed`: a retry, or a final refusal
/// naming the node once the bound has passed.
pub fn unreachable_outcome(
    elapsed: Duration,
    reason: String,
) -> crate::function_tie::FunctionFetchError {
    use crate::function_tie::FunctionFetchError as E;
    if elapsed >= UNREACHABLE_BOUND {
        E::Refused(format!(
            "a storage node stayed unreachable for {} minutes: {reason}",
            UNREACHABLE_BOUND.as_secs() / 60
        ))
    } else {
        E::NotYet(reason)
    }
}

/// The wait before the next try of a fetch that found its object on no holder: five seconds after
/// the first try, doubling each time, capped at five minutes.
pub fn missing_wait(tries: u32) -> Duration {
    Duration::from_secs((5u64 << tries.min(6)).min(300))
}

/// ADR-077 ID4: the background image fetches, bounded overall and per tenant, in a line that
/// gives each tenant its turn. A fetch runs on its own task, so no delivery waits for a
/// download. Cancelled, with its reserved bytes returned, when its lease ends. The restored
/// functions' fetches take the same slots (RD4b).
#[derive(Debug, Default)]
pub struct FetchSlots {
    running: BTreeMap<LeaseKey, (Arc<AtomicBool>, Instant)>,
    line: VecDeque<(LeaseKey, Instant)>,
    ready: BTreeMap<LeaseKey, String>,
    refused: BTreeMap<LeaseKey, String>,
    not_before: BTreeMap<LeaseKey, Instant>,
    /// Tries per lease whose object was on no holder (see [`MAX_MISSING_TRIES`]).
    missing: BTreeMap<LeaseKey, u32>,
    /// When each lease's node was first unreachable, cleared on success (see [`UNREACHABLE_BOUND`]).
    unreachable_since: BTreeMap<LeaseKey, Instant>,
    /// Tries per lease whose node was unreachable: they wait as [`missing_wait`] does (IL16).
    unreachable_tries: BTreeMap<LeaseKey, u32>,
    /// Tries per lease that ended not yet, for any cause: one growing wait (IL19).
    not_yet_tries: BTreeMap<LeaseKey, u32>,
    /// RD3c: the reads abandoned for a lease, each with its helper's "finished" flag. While one
    /// is unfinished, its account starts no fetch, and the overall cap counts it.
    stuck: Vec<(LeaseKey, Arc<AtomicBool>)>,
    /// RD7: when the stuck-read cap was last logged.
    cap_logged: Option<Instant>,
}

impl FetchSlots {
    /// RD3c: an abandoned read of `key`; `finished` is set when its helper thread returns.
    pub fn note_stuck(&mut self, key: LeaseKey, finished: Arc<AtomicBool>) {
        self.stuck.push((key, finished));
    }

    fn prune_stuck(&mut self) {
        self.stuck
            .retain(|(_, finished)| !finished.load(Ordering::SeqCst));
    }

    /// Answers a delivery's ask for its lease's image. `now` is the caller's clock.
    pub fn ask(&mut self, key: LeaseKey, now: Instant) -> FetchAnswer {
        if let Some(reference) = self.ready.get(&key) {
            return FetchAnswer::Ready(reference.clone());
        }
        if let Some(reason) = self.refused.get(&key) {
            return FetchAnswer::Refused(reason.clone());
        }
        self.drop_overdue(now);
        self.prune_stuck();
        if self.running.contains_key(&key) {
            return FetchAnswer::Retry;
        }
        // RD3c: an account with an abandoned read starts nothing more; the overall cap counts them.
        if self
            .stuck
            .iter()
            .any(|(stuck, _)| stuck.tenant == key.tenant)
            || self.stuck.len() >= STUCK_CAP
        {
            if self.stuck.len() >= STUCK_CAP {
                let due = self
                    .cap_logged
                    .is_none_or(|at| now.saturating_duration_since(at) >= CAP_LOG_EVERY);
                if due {
                    tracing::error!(
                        stuck = self.stuck.len(),
                        "image fetches stopped: too many reads that never returned"
                    );
                    self.cap_logged = Some(now);
                }
            }
            return FetchAnswer::Retry;
        }
        if self.not_before.get(&key).is_some_and(|at| *at > now) {
            return FetchAnswer::Retry;
        }
        self.not_before.remove(&key);
        self.line
            .retain(|(_, seen)| now.saturating_duration_since(*seen) <= FETCH_LINE_STALE);
        match self.line.iter_mut().find(|(queued, _)| *queued == key) {
            Some(entry) => entry.1 = now,
            None => self.line.push_back((key, now)),
        }
        // The first lease in line whose tenant has no fetch running takes the slot.
        let next = self
            .line
            .iter()
            .map(|(queued, _)| *queued)
            .find(|queued| !self.tenant_running(queued.tenant));
        if self.running.len() < FETCHES_OVERALL && next == Some(key) {
            self.line.retain(|(queued, _)| *queued != key);
            let cancel = Arc::new(AtomicBool::new(false));
            self.running.insert(key, (Arc::clone(&cancel), now));
            return FetchAnswer::Start(cancel);
        }
        FetchAnswer::Retry
    }

    /// Reports a finished fetch. A report whose flag is not the running one changes nothing. A
    /// report after a cancel frees the slot and stores nothing (a lease that ended must not
    /// leave a ready answer behind).
    pub fn finish(
        &mut self,
        key: LeaseKey,
        token: &Arc<AtomicBool>,
        result: Result<String, FunctionFetchError>,
    ) {
        let is_current = self
            .running
            .get(&key)
            .is_some_and(|(flag, _)| Arc::ptr_eq(flag, token));
        if !is_current {
            return;
        }
        self.running.remove(&key);
        if token.load(Ordering::SeqCst) {
            return;
        }
        match result {
            Ok(reference) => {
                self.missing.remove(&key);
                self.not_yet_tries.remove(&key);
                self.note_reachable(key);
                self.ready.insert(key, reference);
            }
            Err(FunctionFetchError::Refused(reason)) => {
                self.refused.insert(key, reason);
            }
            Err(FunctionFetchError::NotYet(_)) => {
                // IL19: one growing wait for every not-yet cause, so a cause that is not named
                // anywhere still waits the growing way, and never retries every few seconds.
                let tries = self.not_yet_tries.entry(key).or_insert(0);
                let wait = missing_wait(*tries);
                *tries += 1;
                self.not_before.insert(key, Instant::now() + wait);
            }
            Err(FunctionFetchError::LeaseEnded) => {}
        }
    }

    /// IL11/IL12: a refusal for good decided outside a fetch (a deploy the Agent refused for
    /// good). The lease keeps no ready answer and starts nothing more.
    /// When `key`'s node was first found unreachable (`now` the first time).
    pub fn note_unreachable(&mut self, key: LeaseKey, now: Instant) -> Instant {
        *self.unreachable_since.entry(key).or_insert(now)
    }

    /// Counts one more try of `key` whose node was unreachable; returns the tries so far (IL16).
    pub fn note_unreachable_try(&mut self, key: LeaseKey) -> u32 {
        let tries = self.unreachable_tries.entry(key).or_insert(0);
        *tries += 1;
        *tries
    }

    /// A try of `key` ended with a node that answered, or with a result other than unreachable:
    /// the outage is over, so a later outage starts its own clock (IL16).
    pub fn note_reachable(&mut self, key: LeaseKey) {
        self.unreachable_since.remove(&key);
        self.unreachable_tries.remove(&key);
    }

    /// The unreachable or stalled tries of `key` so far (test support, IL16/IL18).
    #[cfg(test)]
    pub fn unreachable_tries_of(&self, key: LeaseKey) -> u32 {
        self.unreachable_tries.get(&key).copied().unwrap_or(0)
    }

    /// Whether an outage of `key` has started and not ended (test support, IL16/IL18).
    #[cfg(test)]
    pub fn outage_started(&self, key: LeaseKey) -> bool {
        self.unreachable_since.contains_key(&key)
    }

    /// Counts one more try of `key` whose object was on no holder; returns the tries so far.
    pub fn note_missing(&mut self, key: LeaseKey) -> u32 {
        let tries = self.missing.entry(key).or_insert(0);
        *tries += 1;
        *tries
    }

    pub fn refuse(&mut self, key: LeaseKey, reason: String) {
        self.ready.remove(&key);
        self.not_before.remove(&key);
        self.line.retain(|(queued, _)| *queued != key);
        self.refused.insert(key, reason);
    }

    /// A lease ended: its running fetch is cancelled (the flag is set, so the download stops
    /// before its next blob), and it leaves the line and forgets its answers. The slot is not
    /// freed here: it is freed when the fetch reports its end (RD3), so the bytes and the slot
    /// are given back only once the download has really stopped.
    pub fn cancel_lease(&mut self, lease: u64) {
        for (key, (flag, _)) in self.running.iter() {
            if key.lease == lease {
                flag.store(true, Ordering::SeqCst);
            }
        }
        self.line.retain(|(key, _)| key.lease != lease);
        self.ready.retain(|key, _| key.lease != lease);
        self.refused.retain(|key, _| key.lease != lease);
        self.not_before.retain(|key, _| key.lease != lease);
        // IL16: a lease number on another chain starts with no counts of its own.
        self.missing.retain(|key, _| key.lease != lease);
        self.unreachable_since.retain(|key, _| key.lease != lease);
        self.unreachable_tries.retain(|key, _| key.lease != lease);
        self.not_yet_tries.retain(|key, _| key.lease != lease);
    }

    /// Every lease the slots hold anything for (RD2: a lease with a fetch running and no record
    /// yet is still released when it ends).
    pub fn leases(&self) -> Vec<LeaseKey> {
        let mut keys: BTreeSet<LeaseKey> = BTreeSet::new();
        keys.extend(self.running.keys().copied());
        keys.extend(self.line.iter().map(|(key, _)| *key));
        keys.extend(self.ready.keys().copied());
        keys.extend(self.refused.keys().copied());
        keys.extend(self.not_before.keys().copied());
        keys.extend(self.stuck.iter().map(|(key, _)| *key));
        keys.into_iter().collect()
    }

    /// Fetches running now (over all tenants).
    pub fn running(&self) -> usize {
        self.running.len()
    }

    /// RD3b: a running fetch past the hold limit is dropped and its flag set; the slot is free
    /// again and the thread stops at its next check.
    fn drop_overdue(&mut self, now: Instant) {
        let overdue: Vec<LeaseKey> = self
            .running
            .iter()
            .filter(|(_, (_, started))| now.saturating_duration_since(*started) > FETCH_HOLD_LIMIT)
            .map(|(key, _)| *key)
            .collect();
        for key in overdue {
            if let Some((flag, _)) = self.running.remove(&key) {
                flag.store(true, Ordering::SeqCst);
            }
        }
    }

    fn tenant_running(&self, tenant: TenantAccount) -> bool {
        self.running.keys().any(|key| key.tenant == tenant)
    }
}

/// RD2: the leases the layer records and the fetch slots hold that the finalized chain says
/// ended. The keys are read under the lock, which is then released before any chain read (each
/// read can wait on the chain), so no fetch or accept is held up by the sweep.
pub fn ended_leases_of(
    records: &RwLock<LeaseLayers>,
    live: &dyn Fn(TenantAccount, u64) -> crate::layer_fetch::LiveRead,
) -> Vec<u64> {
    let keys = match records.read() {
        Ok(guard) => guard.leases(),
        Err(_) => return Vec::new(),
    };
    keys.iter()
        .filter(|key| live(key.tenant, key.lease) == crate::layer_fetch::LiveRead::Ended)
        .map(|key| key.lease)
        .collect()
}

/// What an ended lease leaves behind: the blobs its records covered, which the caller
/// deletes when no live lease covers them (IW4).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EndedLease {
    pub blobs: Vec<Digest>,
}

impl LeaseLayers {
    pub fn new() -> Self {
        Self::default()
    }

    /// The current generation. Read it before a network check, then ask `ended_since`
    /// under the lock.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// True when the lease number ended after the generation `since` was read.
    pub fn ended_since(&self, lease: u64, since: u64) -> bool {
        self.ended_at.get(&lease).is_some_and(|at| *at > since)
    }

    fn mark_ended(&mut self, lease: u64) {
        self.generation += 1;
        self.ended_at.insert(lease, self.generation);
        self.fetches.cancel_lease(lease);
    }

    /// IL11: a refusal for good ends the lease's layers and keeps the refusal. The end cancels the
    /// lease's fetch slots, and that would erase a refusal recorded before it, so the refusal is
    /// recorded after the end.
    pub fn refuse_for_good(&mut self, key: LeaseKey, reason: String, mirror: &str) -> EndedLease {
        let ended = self.end_lease_number(key.lease, mirror);
        self.fetches.refuse(key, reason);
        ended
    }

    /// IL14: binds a lease's layers to the chain (genesis) and the lease commitment they were
    /// stored for. Layers stored under another binding belong to another lease with the same
    /// number, so they are given back and the new lease starts clean. Returns the layers given
    /// back, or `None` when nothing was. The caller only binds a lease no workload record holds.
    pub fn bind(
        &mut self,
        key: LeaseKey,
        genesis: [u8; 32],
        commitment: [u8; 32],
        mirror: &str,
    ) -> Option<EndedLease> {
        let wanted = (genesis, commitment);
        match self.bindings.get(&key) {
            Some(held) if *held == wanted => None,
            Some(_) => {
                let ended = self.end_lease(key, mirror);
                self.bindings.insert(key, wanted);
                Some(ended)
            }
            None => {
                self.bindings.insert(key, wanted);
                None
            }
        }
    }

    /// The background fetches of the delivery path (ID4).
    pub fn fetches(&mut self) -> &mut FetchSlots {
        &mut self.fetches
    }

    /// ADR-077 restart: remembers a reference the lease held under an earlier start's name, so
    /// its end removes it as well. Returns false when the lease has no record open.
    pub fn remember_reference(&mut self, key: LeaseKey, reference: String, mirror: &str) -> bool {
        // Only a reference of this Agent's own mirror is remembered (RD low).
        if !reference.starts_with(&format!("{mirror}/")) {
            return false;
        }
        match self.by_key.get_mut(&key) {
            Some(entry) => {
                entry.previous.insert(reference);
                true
            }
            None => false,
        }
    }

    /// Opens the record for a lease and returns its name. A name is never reused.
    pub fn open_lease(&mut self, key: LeaseKey) -> LeaseName {
        if let Some(entry) = self.by_key.get(&key) {
            return entry.name.clone();
        }
        let name = loop {
            let candidate = LeaseName::random();
            if !self.by_name.contains_key(&candidate) {
                break candidate;
            }
        };
        self.by_name.insert(name.clone(), key);
        self.by_key.insert(
            key,
            LeaseEntry {
                name: name.clone(),
                covered: BTreeSet::new(),
                manifests: BTreeMap::new(),
                previous: BTreeSet::new(),
            },
        );
        name
    }

    /// Records that this tenant's copy of `digest` was fetched and opened for the lease.
    /// Call only after the fetch returned Ok for this tenant.
    pub fn record_opened(&mut self, key: LeaseKey, digest: &Digest) -> Result<(), AcceptError> {
        let entry = self.by_key.get_mut(&key).ok_or(AcceptError::NoLease)?;
        entry.covered.insert(digest.clone());
        Ok(())
    }

    /// Accepts a manifest for the lease. The blobs it names come from `bytes`
    /// alone, and every one of them, the manifest included, must be opened for
    /// this lease already (J1). The caller passes no list of digests.
    pub fn accept_manifest(
        &mut self,
        key: LeaseKey,
        digest: &Digest,
        bytes: &[u8],
    ) -> Result<&Manifest, AcceptError> {
        let manifest = parse_manifest(digest, bytes)?;
        let entry = self.by_key.get_mut(&key).ok_or(AcceptError::NoLease)?;
        if !entry.covered.contains(digest) {
            return Err(AcceptError::NotOpenedForLease {
                digest: digest.clone(),
            });
        }
        for blob in &manifest.blobs {
            if !entry.covered.contains(blob) {
                return Err(AcceptError::NotOpenedForLease {
                    digest: blob.clone(),
                });
            }
        }
        let key_digest = manifest.digest.clone();
        entry.manifests.insert(key_digest.clone(), manifest);
        Ok(entry.manifests.get(&key_digest).expect("just inserted"))
    }

    /// Drops a lease's records when it ends. Returns its name, so the caller can
    /// remove that reference from Docker (J3).
    pub fn release_lease(&mut self, key: LeaseKey) -> Option<LeaseName> {
        let entry = self.by_key.remove(&key)?;
        self.by_name.remove(&entry.name);
        Some(entry.name)
    }

    /// Ends a lease (J3). The serving record is dropped at once, so the listener refuses
    /// the lease from now on. The references it pulled under the mirror go to `pending`
    /// and stay there until Docker confirms each removal (IW1). Nothing else is touched:
    /// another lease's name never matches.
    pub fn end_lease(&mut self, key: LeaseKey, mirror: &str) -> EndedLease {
        self.mark_ended(key.lease);
        self.accepted_need.remove(&key);
        let Some(entry) = self.by_key.remove(&key) else {
            return EndedLease::default();
        };
        self.by_name.remove(&entry.name);
        for digest in entry.manifests.keys() {
            self.pending
                .insert(reference_for(mirror, &entry.name, digest));
        }
        self.pending.extend(entry.previous.iter().cloned());
        EndedLease {
            blobs: entry.covered.into_iter().collect(),
        }
    }

    /// Ends a lease by its on-chain number, for a stop that knows the number but not
    /// the tenant (the tenant is recorded only while the network setting is on). Lease
    /// numbers are unique on chain, so this matches the one lease that was delivered.
    pub fn end_lease_number(&mut self, lease: u64, mirror: &str) -> EndedLease {
        self.mark_ended(lease);
        let keys: Vec<LeaseKey> = self
            .by_key
            .keys()
            .filter(|key| key.lease == lease)
            .copied()
            .collect();
        let mut blobs = Vec::new();
        for key in keys {
            blobs.extend(self.end_lease(key, mirror).blobs);
        }
        // IL21: the blobs kept for the lease's next try are given back with it.
        let kept: Vec<LeaseKey> = self
            .kept
            .keys()
            .filter(|key| key.lease == lease)
            .copied()
            .collect();
        for key in kept {
            if let Some(digests) = self.kept.remove(&key) {
                blobs.extend(digests);
            }
        }
        EndedLease { blobs }
    }

    /// References whose removal Docker has not confirmed yet.
    pub fn pending_removals(&self) -> Vec<String> {
        self.pending.iter().cloned().collect()
    }

    /// IL1: references a pass did not reach are queued, so the next pass gets them.
    pub fn queue_removals(&mut self, references: impl IntoIterator<Item = String>) {
        self.pending.extend(references);
    }

    /// Records that Docker removed this reference.
    pub fn finish_removal(&mut self, reference: &str) {
        self.pending.remove(reference);
    }

    /// Whether `key`'s lease may serve this manifest right now: it was accepted for that lease
    /// and every blob it names is covered. Another tenant's or another lease's record never
    /// answers for this key.
    pub fn serves_manifest(&self, key: LeaseKey, digest: &Digest) -> bool {
        self.by_key
            .get(&key)
            .is_some_and(|entry| entry.serves_manifest(digest).is_some())
    }

    /// The mirror reference this lease's own copy serves for the digest (J2/J4), or `None`
    /// when the copy does not serve it. A container starts from this reference, never from
    /// the spec's own name (FI2).
    pub fn serving_reference(
        &self,
        key: LeaseKey,
        digest: &Digest,
        mirror: &str,
    ) -> Option<String> {
        let entry = self.by_key.get(&key)?;
        entry.serves_manifest(digest)?;
        Some(reference_for(mirror, &entry.name, digest))
    }

    /// Reserves the declared bytes of one download against the disk limit. `stored` is what
    /// the layer folder already holds. Refused when stored + downloads in progress + this one
    /// would pass `limit`. The bytes are given back with `release_download`.
    pub fn reserve_download(&mut self, bytes: u64, stored: u64, limit: u64) -> Result<(), String> {
        let total = stored
            .checked_add(self.downloading_bytes)
            .and_then(|sum| sum.checked_add(bytes))
            .ok_or_else(|| "the layer disk total overflows".to_string())?;
        if total > limit {
            return Err(format!(
                "the layer disk limit would be exceeded: {total} bytes against a limit of {limit}"
            ));
        }
        self.downloading_bytes += bytes;
        Ok(())
    }

    /// Gives back bytes reserved by `reserve_download`.
    pub fn release_download(&mut self, bytes: u64) {
        self.downloading_bytes = self.downloading_bytes.saturating_sub(bytes);
    }

    /// The leases with a record open, or a fetch held in the slots, for the sweep that releases
    /// ended ones (RD2).
    pub fn leases(&self) -> Vec<LeaseKey> {
        let mut keys: BTreeSet<LeaseKey> = self.by_key.keys().copied().collect();
        keys.extend(self.fetches.leases());
        keys.into_iter().collect()
    }

    /// Declared bytes of the downloads in progress (ID2).
    pub fn downloading_bytes(&self) -> u64 {
        self.downloading_bytes
    }

    /// The bytes held on Docker's disk now, by layer fetches and ordinary pulls.
    pub fn docker_held(&self) -> u64 {
        self.docker_held
    }

    /// The part of the Docker holds that layer fetches have (see `reserve_docker`).
    pub fn layer_docker_held(&self) -> u64 {
        self.docker_held.saturating_sub(self.ordinary_docker_held)
    }

    /// The part of the Docker holds that ordinary pulls have.
    pub fn ordinary_docker_held(&self) -> u64 {
        self.ordinary_docker_held
    }

    /// An ordinary pull holds `bytes` on Docker's disk while it runs (IL40).
    pub fn reserve_ordinary_docker(&mut self, bytes: u64) {
        self.ordinary_docker_held = self.ordinary_docker_held.saturating_add(bytes);
        self.reserve_docker(bytes);
    }

    /// IL40: an ordinary pull's hold shrinks to what it still has to write (`to` < `from`), or grows back
    /// to its allowance. The layers' checks count what is left, not the whole allowance.
    pub fn adjust_ordinary_docker(&mut self, from: u64, to: u64) {
        self.ordinary_docker_held = self
            .ordinary_docker_held
            .saturating_sub(from)
            .saturating_add(to);
        self.docker_held = self.docker_held.saturating_sub(from).saturating_add(to);
    }

    /// Gives back what an ordinary pull held.
    pub fn release_ordinary_docker(&mut self, bytes: u64) {
        self.ordinary_docker_held = self.ordinary_docker_held.saturating_sub(bytes);
        self.release_docker(bytes);
    }

    /// The exact Docker bytes a lease's accepted image needs (IL34), recorded when it is accepted.
    pub fn set_accepted_need(&mut self, key: LeaseKey, bytes: u64) {
        self.accepted_need.insert(key, bytes);
    }

    /// The Docker bytes an accepted lease's image needs, when it was accepted.
    pub fn accepted_need(&self, key: LeaseKey) -> Option<u64> {
        self.accepted_need.get(&key).copied()
    }

    /// Holds `bytes` on Docker's disk until the matching `release_docker`.
    pub fn reserve_docker(&mut self, bytes: u64) {
        self.docker_held = self.docker_held.saturating_add(bytes);
    }

    /// Gives back bytes held by `reserve_docker`.
    pub fn release_docker(&mut self, bytes: u64) {
        self.docker_held = self.docker_held.saturating_sub(bytes);
    }

    /// The folder of Docker's data root, when the Agent has read it.
    pub fn docker_root(&self) -> Option<&std::path::Path> {
        self.docker_root.as_ref().map(|(root, _)| root.as_path())
    }

    /// The floor of Docker's disk (IL42): its own, not the layer folder's.
    pub fn docker_floor(&self) -> u64 {
        self.docker_root.as_ref().map_or(0, |(_, floor)| *floor)
    }

    /// Sets the folder of Docker's data root, the disk the unpacked layers go to, and that disk's floor.
    pub fn set_docker_root(&mut self, root: std::path::PathBuf, floor: u64) {
        self.docker_root = Some((root, floor));
    }

    /// Reads Docker's disk right now. Layers are admitted only while this answers: an Agent that
    /// cannot read the free room must not take a new layer deploy it cannot measure. Read at each
    /// call, so a disk that comes back is admitted again without a restart.
    pub fn docker_disk_answers(&self) -> Result<(), String> {
        let Some(root) = self.docker_root() else {
            return Err("Docker's data root is not known to this Agent".to_string());
        };
        crate::layer_fetch::filesystem_space(root)
            .map(|_| ())
            .map_err(|error| format!("Docker's disk cannot be read right now ({error})"))
    }

    /// Counts these digests as in use while a fetch needs them.
    pub fn register_fetch(&mut self, digests: &[Digest]) {
        for digest in digests {
            *self.fetching.entry(digest.clone()).or_insert(0) += 1;
        }
    }

    /// Gives back the digests registered by `register_fetch`.
    pub fn release_fetch(&mut self, digests: &[Digest]) {
        for digest in digests {
            if let Some(count) = self.fetching.get_mut(digest) {
                *count -= 1;
                if *count == 0 {
                    self.fetching.remove(digest);
                }
            }
        }
    }

    /// Every blob a live lease covers, or an image fetch in progress needs. A blob outside
    /// this set may be deleted (IW4).
    pub fn digests_in_use(&self) -> BTreeSet<Digest> {
        self.by_key
            .values()
            .flat_map(|entry| entry.covered.iter().cloned())
            .chain(self.fetching.keys().cloned())
            .chain(self.kept.values().flat_map(|set| set.iter().cloned()))
            .collect()
    }

    /// IL21: keeps the blobs a try of `key` brought, for its next try. A lease that already ended
    /// keeps none.
    /// IL25: one kept set per tenant. A later try of another lease of the same tenant replaces the
    /// earlier set, and the blobs of the replaced set are returned for the caller to remove when
    /// no lease needs them.
    pub fn keep_verified(&mut self, key: LeaseKey, digests: &[Digest]) -> Vec<Digest> {
        if self.ended_since(key.lease, 0) {
            return Vec::new();
        }
        let others: Vec<LeaseKey> = self
            .kept
            .keys()
            .filter(|other| other.tenant == key.tenant && **other != key)
            .copied()
            .collect();
        let mut replaced = Vec::new();
        for other in others {
            if let Some(set) = self.kept.remove(&other) {
                replaced.extend(set);
            }
        }
        self.kept
            .entry(key)
            .or_default()
            .extend(digests.iter().cloned());
        replaced
    }

    /// IL23: whether a try of `key` kept this blob for its next try. Only the lease's own set
    /// counts: a file another lease or tenant left in the folder is not kept for this one.
    pub fn holds_kept(&self, key: LeaseKey, digest: &Digest) -> bool {
        self.kept.get(&key).is_some_and(|set| set.contains(digest))
    }

    /// IL29: the kept sets no fetch is using, the lowest lease number (the oldest) first, with
    /// their blobs. The caller picks which to give back.
    pub fn idle_kept(&self, except: Option<LeaseKey>) -> Vec<(LeaseKey, Vec<Digest>)> {
        let mut idle: Vec<(LeaseKey, Vec<Digest>)> = self
            .kept
            .iter()
            .filter(|(key, set)| {
                Some(**key) != except && !set.iter().any(|d| self.fetching.contains_key(d))
            })
            .map(|(key, set)| (*key, set.iter().cloned().collect()))
            .collect();
        idle.sort_by_key(|(key, _)| key.lease);
        idle
    }

    /// IL29: the blobs in use by live leases and fetches, not counting the kept sets.
    pub fn digests_in_use_uncounted(&self) -> BTreeSet<Digest> {
        self.by_key
            .values()
            .flat_map(|entry| entry.covered.iter().cloned())
            .chain(self.fetching.keys().cloned())
            .collect()
    }

    /// IL30: how many kept sets hold each digest, over all leases.
    pub fn kept_holders(&self) -> BTreeMap<Digest, usize> {
        let mut holders: BTreeMap<Digest, usize> = BTreeMap::new();
        for set in self.kept.values() {
            for digest in set {
                *holders.entry(digest.clone()).or_insert(0) += 1;
            }
        }
        holders
    }

    /// IL29: the blobs kept by any lease not in `except`.
    pub fn kept_digests_except(&self, except: &[LeaseKey]) -> BTreeSet<Digest> {
        self.kept
            .iter()
            .filter(|(key, _)| !except.contains(key))
            .flat_map(|(_, set)| set.iter().cloned())
            .collect()
    }

    /// IL29: gives back the kept sets of these leases; returns their blobs for the caller to remove
    /// when no lease needs them.
    pub fn take_kept(&mut self, keys: &[LeaseKey]) -> Vec<Digest> {
        let mut given = Vec::new();
        for key in keys {
            if let Some(set) = self.kept.remove(key) {
                given.extend(set);
            }
        }
        given
    }

    /// IL21: the lease's blobs are covered now (accepted), so nothing is kept for it.
    pub fn forget_kept(&mut self, key: LeaseKey) {
        self.kept.remove(&key);
    }

    /// The number of leases with kept blobs (test support, IL21).
    #[cfg(test)]
    pub fn kept_leases(&self) -> usize {
        self.kept.len()
    }

    /// The lease a name belongs to, for the serve path's liveness check (FN7).
    pub fn key_of_name(&self, name: &LeaseName) -> Option<LeaseKey> {
        self.by_name.get(name).copied()
    }

    pub fn entry_by_name(&self, name: &LeaseName) -> Option<&LeaseEntry> {
        let key = self.by_name.get(name)?;
        self.by_key.get(key)
    }

    /// The references Docker holds under this Agent's mirror address whose lease
    /// name has no live lease: they are removed at start (J5) and at lease end.
    pub fn references_to_remove(&self, mirror: &str, docker_references: &[String]) -> Vec<String> {
        let prefix = format!("{mirror}/");
        docker_references
            .iter()
            .filter(|reference| {
                let Some(rest) = reference.strip_prefix(&prefix) else {
                    return false;
                };
                let Some((name, _digest)) = rest.split_once('@') else {
                    return true;
                };
                LeaseName::parse(name).is_none_or(|n| !self.by_name.contains_key(&n))
            })
            .cloned()
            .collect()
    }
}

/// The reference the Agent asks Docker to pull: built here, never from the spec (J2).
pub fn reference_for(mirror: &str, name: &LeaseName, digest: &Digest) -> String {
    format!("{mirror}/{}@{}", name.as_hex(), digest)
}

/// Whether Docker's `RepoDigests` for an image holds this lease's exact reference (J4).
/// A check for the digest alone would also pass for another tenant's name.
pub fn has_exact_reference(
    repo_digests: &[String],
    mirror: &str,
    name: &LeaseName,
    digest: &Digest,
) -> bool {
    let wanted = reference_for(mirror, name, digest);
    repo_digests.contains(&wanted)
}

#[cfg(test)]
mod tests {
    #[test]
    fn docker_disk_is_read_at_each_call_so_a_broken_probe_refuses_and_a_recovered_one_admits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut layers = super::LeaseLayers::new();
        assert!(layers.docker_disk_answers().is_err(), "no root known");
        layers.set_docker_root(dir.path().to_path_buf(), 0);
        assert!(
            layers.docker_disk_answers().is_ok(),
            "a readable root admits"
        );
        layers.set_docker_root(dir.path().join("gone"), 0);
        assert!(
            layers
                .docker_disk_answers()
                .is_err_and(|reason| reason.contains("cannot be read right now")),
            "a root that stopped answering must refuse"
        );
        layers.set_docker_root(dir.path().to_path_buf(), 0);
        assert!(
            layers.docker_disk_answers().is_ok(),
            "a recovered root admits again"
        );
    }

    use super::*;
    use serde_json::json;

    fn key(lease: u64) -> LeaseKey {
        LeaseKey {
            tenant: TenantAccount::from_committed_lease([7u8; 32]),
            lease,
        }
    }

    /// IL14: a lease number that comes back on a new chain starts clean: a refusal or a fetch
    /// state kept for the old lease does not answer for the new one.
    #[test]
    fn il14_a_new_chain_binding_clears_what_the_old_lease_kept() {
        let mut layers = LeaseLayers::new();
        assert!(layers
            .bind(key(31), [1; 32], [9; 32], "127.0.0.1:5055")
            .is_none());
        layers
            .fetches()
            .refuse(key(31), "refused on the old chain".to_string());
        let ended = layers.bind(key(31), [2; 32], [9; 32], "127.0.0.1:5055");
        assert!(
            ended.is_some(),
            "a new genesis gives the old lease's layers back"
        );
        assert!(!matches!(
            layers.fetches().ask(key(31), Instant::now()),
            FetchAnswer::Refused(_)
        ));
    }

    /// IL14: the same chain and commitment keep what is held, and nothing is given back.
    #[test]
    fn il14_the_same_binding_keeps_its_layers() {
        let mut layers = LeaseLayers::new();
        layers.bind(key(32), [1; 32], [9; 32], "127.0.0.1:5055");
        layers
            .fetches()
            .refuse(key(32), "refused for good".to_string());
        assert!(layers
            .bind(key(32), [1; 32], [9; 32], "127.0.0.1:5055")
            .is_none());
        assert!(matches!(
            layers.fetches().ask(key(32), Instant::now()),
            FetchAnswer::Refused(_)
        ));
    }

    /// IL11: a refusal for good is kept after its lease ends. Recorded before the end, the end
    /// erases it (the order the deploy path had), so this goes through `refuse_for_good`.
    #[test]
    fn il11_a_refusal_for_good_survives_the_end_of_its_lease() {
        let mut layers = LeaseLayers::new();
        layers.refuse_for_good(key(21), "refused for good".to_string(), "127.0.0.1:5055");
        assert!(matches!(
            layers.fetches().ask(key(21), Instant::now()),
            FetchAnswer::Refused(reason) if reason == "refused for good"
        ));
    }

    /// IL11, the lost order: a refusal recorded before the lease ends does not survive the end.
    #[test]
    fn il11_a_refusal_recorded_before_the_end_is_lost() {
        let mut layers = LeaseLayers::new();
        layers
            .fetches()
            .refuse(key(22), "refused for good".to_string());
        layers.end_lease_number(22, "127.0.0.1:5055");
        assert!(!matches!(
            layers.fetches().ask(key(22), Instant::now()),
            FetchAnswer::Refused(_)
        ));
    }

    fn blob(n: u8) -> (Digest, Vec<u8>) {
        let bytes = vec![n; 40];
        (Digest::of(&bytes), bytes)
    }

    /// A Docker v2 manifest naming `config` and `layers`.
    fn manifest(media: &str, config: &Digest, layers: &[Digest]) -> (Digest, Vec<u8>) {
        let layer_list: Vec<(&str, u64, &Digest)> = layers
            .iter()
            .map(|d| ("application/vnd.docker.image.rootfs.diff.tar.gzip", 1, d))
            .collect();
        let bytes = canonical_manifest(
            media,
            ("application/vnd.docker.container.image.v1+json", 1, config),
            &layer_list,
        );
        (Digest::of(&bytes), bytes)
    }

    const V2: &str = "application/vnd.docker.distribution.manifest.v2+json";

    #[test]
    fn digests_are_strict() {
        assert!(Digest::parse(&format!("sha256:{}", "a".repeat(64))).is_ok());
        assert!(Digest::parse(&format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(Digest::parse(&"a".repeat(64)).is_err());
        assert!(Digest::parse("sha256:abc").is_err());
    }

    #[test]
    fn lease_names_are_random_hex_and_strict() {
        let a = LeaseName::random();
        let b = LeaseName::random();
        assert_ne!(a, b);
        assert_eq!(a.as_hex().len(), 32);
        assert_eq!(LeaseName::parse(&a.as_hex()), Some(a));
        assert_eq!(LeaseName::parse(&"A".repeat(32)), None);
        assert_eq!(LeaseName::parse("short"), None);
    }

    #[test]
    fn a_manifest_is_refused_while_any_blob_it_names_is_not_opened_for_the_lease() {
        let (layer, _) = blob(1);
        let (config, _) = blob(2);
        let (m, bytes) = manifest(V2, &config, std::slice::from_ref(&layer));
        let mut leases = LeaseLayers::new();
        leases.open_lease(key(1));
        leases.record_opened(key(1), &m).unwrap();
        leases.record_opened(key(1), &config).unwrap();
        // The layer was never opened for this lease.
        assert_eq!(
            leases.accept_manifest(key(1), &m, &bytes).unwrap_err(),
            AcceptError::NotOpenedForLease {
                digest: layer.clone()
            }
        );
        leases.record_opened(key(1), &layer).unwrap();
        let accepted = leases.accept_manifest(key(1), &m, &bytes).unwrap();
        assert_eq!(accepted.blobs, vec![config, layer]);
        assert!(leases
            .entry_by_name(&leases.by_key[&key(1)].name.clone())
            .unwrap()
            .serves_manifest(&m)
            .is_some());
    }

    #[test]
    fn the_blob_list_comes_from_the_manifest_bytes_not_the_caller() {
        let (layer, _) = blob(3);
        let (config, _) = blob(4);
        let (m, bytes) = manifest(V2, &config, std::slice::from_ref(&layer));
        let mut leases = LeaseLayers::new();
        leases.open_lease(key(1));
        leases.record_opened(key(1), &m).unwrap();
        // The config is not opened, so the manifest is refused even though the
        // caller could have named an empty list.
        assert!(matches!(
            leases.accept_manifest(key(1), &m, &bytes),
            Err(AcceptError::NotOpenedForLease { .. })
        ));
    }

    #[test]
    fn bytes_that_do_not_hash_to_the_digest_are_refused() {
        let (config, _) = blob(5);
        let (m, bytes) = manifest(V2, &config, &[]);
        let (other, _) = blob(6);
        assert_eq!(
            parse_manifest(&other, &bytes).unwrap_err(),
            AcceptError::ManifestDigestMismatch
        );
        assert_eq!(
            parse_manifest(&m, b"{}").unwrap_err(),
            AcceptError::ManifestDigestMismatch
        );
    }

    #[test]
    fn manifest_lists_and_unknown_media_types_are_refused() {
        let (config, _) = blob(7);
        let (m, bytes) = manifest(
            "application/vnd.docker.distribution.manifest.list.v2+json",
            &config,
            &[],
        );
        assert!(matches!(
            parse_manifest(&m, &bytes),
            Err(AcceptError::UnsupportedMediaType(_))
        ));
    }

    #[test]
    fn a_manifest_without_a_config_is_refused() {
        let bytes = serde_json::to_vec(&json!({"mediaType": V2, "layers": []})).unwrap();
        let digest = Digest::of(&bytes);
        assert!(matches!(
            parse_manifest(&digest, &bytes),
            Err(AcceptError::Malformed(_))
        ));
    }

    #[test]
    fn a_lease_that_is_not_open_accepts_nothing() {
        let (config, _) = blob(8);
        let (m, bytes) = manifest(V2, &config, &[]);
        assert_eq!(
            LeaseLayers::new()
                .accept_manifest(key(9), &m, &bytes)
                .unwrap_err(),
            AcceptError::NoLease
        );
    }

    #[test]
    fn serves_manifest_answers_only_for_its_own_accepted_lease() {
        let (layer, _) = blob(1);
        let (config, _) = blob(2);
        let (m, bytes) = manifest(V2, &config, std::slice::from_ref(&layer));
        let mut leases = LeaseLayers::new();
        leases.open_lease(key(1));
        for d in [&config, &layer, &m] {
            leases.record_opened(key(1), d).unwrap();
        }
        assert!(!leases.serves_manifest(key(1), &m), "not accepted yet");
        leases.accept_manifest(key(1), &m, &bytes).unwrap();
        assert!(leases.serves_manifest(key(1), &m));
        // Another lease of the same tenant, and the same lease of another tenant: no.
        assert!(!leases.serves_manifest(key(2), &m));
        let other_tenant = LeaseKey {
            tenant: crate::TenantAccount::from_committed_lease([8u8; 32]),
            lease: 1,
        };
        assert!(!leases.serves_manifest(other_tenant, &m));
        leases.release_lease(key(1));
        assert!(!leases.serves_manifest(key(1), &m), "ended lease");
    }

    #[test]
    fn releasing_a_lease_returns_its_name_and_drops_its_records() {
        let mut leases = LeaseLayers::new();
        let name = leases.open_lease(key(1));
        leases.record_opened(key(1), &blob(9).0).unwrap();
        assert_eq!(leases.release_lease(key(1)), Some(name.clone()));
        assert!(leases.entry_by_name(&name).is_none());
        assert!(leases.record_opened(key(1), &blob(9).0).is_err());
    }

    #[test]
    fn after_a_restart_every_lease_reference_is_removed() {
        // J5: the records are gone, so every reference under our address goes.
        let mirror = "127.0.0.1:5055";
        let old = LeaseLayers::new();
        let mut live = LeaseLayers::new();
        let kept = live.open_lease(key(1));
        let gone = LeaseName::random();
        let d = blob(10).0;
        let refs = vec![
            reference_for(mirror, &kept, &d),
            reference_for(mirror, &gone, &d),
            "docker.io/library/busybox@sha256:".to_owned() + &"b".repeat(64),
        ];
        assert_eq!(old.references_to_remove(mirror, &refs).len(), 2);
        assert_eq!(
            live.references_to_remove(mirror, &refs),
            vec![reference_for(mirror, &gone, &d)]
        );
    }

    #[test]
    fn the_exact_reference_is_required_not_the_digest_alone() {
        // J4: tenant B's name for A's digest must not pass as B's reference.
        let mirror = "127.0.0.1:5055";
        let d = blob(11).0;
        let a = LeaseName::random();
        let b = LeaseName::random();
        let repo_digests = vec![reference_for(mirror, &a, &d)];
        assert!(has_exact_reference(&repo_digests, mirror, &a, &d));
        assert!(!has_exact_reference(&repo_digests, mirror, &b, &d));
    }

    // K1: a manifest that Docker could read two ways is refused.
    fn digest_of(bytes: &[u8]) -> Digest {
        Digest::of(bytes)
    }

    #[test]
    fn a_manifest_with_a_second_pair_in_other_case_is_refused() {
        let config = blob(20).0;
        let text = format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"{V2}\",\"config\":{{\"mediaType\":\"application/vnd.docker.container.image.v1+json\",\"size\":1,\"digest\":\"{c}\"}},\"layers\":[],\"Config\":{{}}}}",
            c = config
        );
        let d = digest_of(text.as_bytes());
        assert!(parse_manifest(&d, text.as_bytes()).is_err());
    }

    #[test]
    fn a_repeated_key_is_refused() {
        let config = blob(21).0;
        let text = format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"{V2}\",\"config\":{{\"mediaType\":\"application/vnd.docker.container.image.v1+json\",\"size\":1,\"digest\":\"{c}\"}},\"layers\":[],\"layers\":[]}}",
            c = config
        );
        let d = digest_of(text.as_bytes());
        assert!(parse_manifest(&d, text.as_bytes()).is_err());
    }

    #[test]
    fn a_urls_entry_is_refused() {
        let config = blob(22).0;
        let layer = blob(23).0;
        let text = format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"{V2}\",\"config\":{{\"mediaType\":\"application/vnd.docker.container.image.v1+json\",\"size\":1,\"digest\":\"{c}\"}},\"layers\":[{{\"mediaType\":\"application/vnd.docker.image.rootfs.diff.tar.gzip\",\"size\":1,\"digest\":\"{l}\",\"urls\":[\"https://example.invalid/x\"]}}]}}",
            c = config,
            l = layer
        );
        let d = digest_of(text.as_bytes());
        assert!(parse_manifest(&d, text.as_bytes()).is_err());
    }

    #[test]
    fn a_manifest_that_is_not_in_canonical_form_is_refused() {
        let config = blob(24).0;
        let (d, bytes) = manifest(V2, &config, &[]);
        assert!(parse_manifest(&d, &bytes).is_ok());
        let spaced = String::from_utf8(bytes.clone()).unwrap().replace(':', ": ");
        let spaced_digest = Digest::of(spaced.as_bytes());
        assert!(parse_manifest(&spaced_digest, spaced.as_bytes()).is_err());
    }

    #[test]
    fn a_foreign_layer_type_is_refused() {
        let config = blob(25).0;
        let layer = blob(26).0;
        let bytes = canonical_manifest(
            V2,
            ("application/vnd.docker.container.image.v1+json", 1, &config),
            &[(
                "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
                1,
                &layer,
            )],
        );
        let d = Digest::of(&bytes);
        assert!(matches!(
            parse_manifest(&d, &bytes),
            Err(AcceptError::UnsupportedMediaType(_))
        ));
    }

    // PL1: the bytes push-layers writes (no trailing newline) are accepted with their own digest,
    // and the same bytes with a newline are refused, since that is not the canonical form.
    #[test]
    fn a_manifest_written_by_push_layers_is_accepted_and_a_newline_is_refused() {
        let bytes: &[u8] = include_bytes!("../testdata/push-layers-manifest.json");
        let digest = Digest::of(bytes);
        assert!(parse_manifest(&digest, bytes).is_ok());
        let mut with_newline = bytes.to_vec();
        with_newline.push(b'\n');
        let digest_with_newline = Digest::of(&with_newline);
        assert!(parse_manifest(&digest_with_newline, &with_newline).is_err());
    }

    // The Go and Rust writers share these vectors (ADR-077 K1).
    #[test]
    fn the_canonical_writer_matches_the_shared_vectors() {
        let raw = include_str!("../testdata/canonical-manifest-vectors.json");
        let file: serde_json::Value = serde_json::from_str(raw).unwrap();
        for case in file["cases"].as_array().unwrap() {
            let config = &case["config"];
            let config_digest = Digest::parse(config["digest"].as_str().unwrap()).unwrap();
            let layers: Vec<(String, u64, Digest)> = case["layers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| {
                    (
                        l["mediaType"].as_str().unwrap().to_owned(),
                        l["size"].as_u64().unwrap(),
                        Digest::parse(l["digest"].as_str().unwrap()).unwrap(),
                    )
                })
                .collect();
            let layer_refs: Vec<(&str, u64, &Digest)> =
                layers.iter().map(|(m, s, d)| (m.as_str(), *s, d)).collect();
            let bytes = canonical_manifest(
                case["media_type"].as_str().unwrap(),
                (
                    config["mediaType"].as_str().unwrap(),
                    config["size"].as_u64().unwrap(),
                    &config_digest,
                ),
                &layer_refs,
            );
            assert_eq!(
                String::from_utf8(bytes).unwrap(),
                case["bytes"].as_str().unwrap(),
                "{}",
                case["name"]
            );
        }
    }
}

#[cfg(test)]
mod fetch_slot_tests {
    use super::*;

    #[test]
    fn a_stuck_read_blocks_its_account_and_counts_toward_the_overall_cap() {
        let mut slots = FetchSlots::default();
        let now = Instant::now();
        let first_stuck = Arc::new(AtomicBool::new(false));
        slots.note_stuck(key(1, 1), Arc::clone(&first_stuck));
        // Its account starts nothing more, but another tenant still starts.
        assert!(matches!(slots.ask(key(1, 2), now), FetchAnswer::Retry));
        let other = started(slots.ask(key(2, 1), now));
        slots.finish(
            key(2, 1),
            &other,
            Err(FunctionFetchError::NotYet("x".to_string())),
        );
        // Stuck reads up to the cap (RD3e): no tenant starts, and the running cap is not the limit.
        for tenant in 3..(2 + STUCK_CAP as u8) {
            slots.note_stuck(key(tenant, 1), Arc::new(AtomicBool::new(false)));
        }
        assert_eq!(slots.stuck.len(), STUCK_CAP);
        assert!(matches!(slots.ask(key(200, 1), now), FetchAnswer::Retry));
        // A read that returns frees its account and its share of the cap.
        first_stuck.store(true, Ordering::SeqCst);
        started(slots.ask(key(1, 2), now));
    }

    #[test]
    fn rd7_the_cap_is_logged_once_a_minute_not_at_every_ask() {
        let now = Instant::now();
        let mut slots = FetchSlots::default();
        for tenant in 1..=(STUCK_CAP as u8) {
            slots.note_stuck(key(tenant, 1), Arc::new(AtomicBool::new(false)));
        }
        // The first ask at the cap logs; asks within the minute do not.
        assert!(matches!(slots.ask(key(200, 1), now), FetchAnswer::Retry));
        assert_eq!(slots.cap_logged, Some(now));
        assert!(matches!(
            slots.ask(key(201, 1), now + Duration::from_secs(30)),
            FetchAnswer::Retry
        ));
        assert_eq!(slots.cap_logged, Some(now));
        // A minute later it logs again.
        let later = now + CAP_LOG_EVERY;
        assert!(matches!(slots.ask(key(202, 1), later), FetchAnswer::Retry));
        assert_eq!(slots.cap_logged, Some(later));
    }

    fn key(tenant: u8, lease: u64) -> LeaseKey {
        LeaseKey {
            tenant: TenantAccount::from_committed_lease([tenant; 32]),
            lease,
        }
    }

    fn started(answer: FetchAnswer) -> Arc<AtomicBool> {
        match answer {
            FetchAnswer::Start(flag) => flag,
            other => panic!("expected a start, got {other:?}"),
        }
    }

    #[test]
    fn a_slow_fetch_for_one_tenant_does_not_hold_back_another_tenant() {
        let now = Instant::now();
        let mut slots = FetchSlots::default();
        let a = started(slots.ask(key(1, 10), now));
        // Tenant 1 has its one slot; its second lease waits. Tenant 2 starts at once.
        assert!(matches!(slots.ask(key(1, 11), now), FetchAnswer::Retry));
        let b = started(slots.ask(key(2, 20), now));
        assert_eq!(slots.running(), 2);
        assert!(!Arc::ptr_eq(&a, &b));
    }

    #[test]
    fn the_overall_limit_holds_and_a_freed_slot_goes_to_the_line_in_turn() {
        let now = Instant::now();
        let mut slots = FetchSlots::default();
        let mut flags = Vec::new();
        for tenant in 1..=FETCHES_OVERALL as u8 {
            flags.push((
                key(tenant, 100 + u64::from(tenant)),
                started(slots.ask(key(tenant, 100 + u64::from(tenant)), now)),
            ));
        }
        // A fifth tenant waits, however often it asks.
        let fifth = key(9, 900);
        assert!(matches!(slots.ask(fifth, now), FetchAnswer::Retry));
        assert!(matches!(slots.ask(fifth, now), FetchAnswer::Retry));
        assert_eq!(slots.running(), FETCHES_OVERALL);
        // Tenant 1 finishes: the fifth tenant is the next in line and takes the slot.
        let (done_key, token) = flags[0].clone();
        slots.finish(
            done_key,
            &token,
            Err(FunctionFetchError::NotYet("x".into())),
        );
        started(slots.ask(fifth, now));
        assert_eq!(slots.running(), FETCHES_OVERALL);
    }

    #[test]
    fn a_lease_that_stopped_asking_leaves_the_line_and_does_not_block_others() {
        let start = Instant::now();
        let mut slots = FetchSlots::default();
        // Four tenants fill the overall limit.
        let mut holders = Vec::new();
        for tenant in 3..=6u8 {
            holders.push((
                key(tenant, 30 + u64::from(tenant)),
                started(slots.ask(key(tenant, 30 + u64::from(tenant)), start)),
            ));
        }
        // Tenant 2 queues once, then goes quiet. Tenant 1's lease queues behind it.
        assert!(matches!(slots.ask(key(2, 20), start), FetchAnswer::Retry));
        assert!(matches!(slots.ask(key(1, 11), start), FetchAnswer::Retry));
        // A slot frees. Tenant 2's stale entry is still first in line at this moment.
        let (done, token) = holders[0].clone();
        slots.finish(done, &token, Err(FunctionFetchError::NotYet("x".into())));
        assert!(matches!(slots.ask(key(1, 11), start), FetchAnswer::Retry));
        // A minute on, tenant 2's entry has left the line, so tenant 1 takes the slot.
        let later = start + FETCH_LINE_STALE + Duration::from_secs(1);
        started(slots.ask(key(1, 11), later));
    }

    #[test]
    fn a_lease_end_after_a_restart_removes_the_reference_from_before_it() {
        // After a restart the lease opens under a new name; the container from before still
        // holds the old reference. Its end must leave both on the removal list.
        let mut records = LeaseLayers::new();
        let k = key(1, 10);
        let old = "127.0.0.1:5055/oldname@sha256:aa".to_string();
        let new_name = records.open_lease(k);
        assert!(records.remember_reference(k, old.clone(), "127.0.0.1:5055"));
        records.end_lease(k, "127.0.0.1:5055");
        let pending = records.pending_removals();
        assert!(pending.contains(&old), "{pending:?}");
        assert!(
            !records.remember_reference(k, "x".into(), "127.0.0.1:5055"),
            "the lease has ended"
        );
        let _ = new_name;
    }

    #[test]
    fn a_download_past_the_hold_limit_gives_its_slot_back() {
        // RD3b: a read that never returns cannot hold a slot for ever. Past the hold limit the
        // slot is free, and the stuck download is told to stop.
        let start = Instant::now();
        let mut slots = FetchSlots::default();
        let stuck = started(slots.ask(key(1, 10), start));
        let mid = start + FETCH_HOLD_LIMIT / 2;
        for tenant in 2..=FETCHES_OVERALL as u8 {
            started(slots.ask(key(tenant, 10 + u64::from(tenant)), mid));
        }
        let later = start + FETCH_HOLD_LIMIT + Duration::from_secs(1);
        started(slots.ask(key(9, 90), later));
        assert!(stuck.load(Ordering::SeqCst));
        assert_eq!(slots.running(), FETCHES_OVERALL);
    }

    #[test]
    fn a_not_yet_fetch_waits_before_it_starts_again() {
        // A back-off after not-yet: the next ask at once is a retry; a later one starts.
        let mut slots = FetchSlots::default();
        let now = Instant::now();
        let flag = started(slots.ask(key(1, 10), now));
        slots.finish(
            key(1, 10),
            &flag,
            Err(FunctionFetchError::NotYet("x".into())),
        );
        assert!(matches!(slots.ask(key(1, 10), now), FetchAnswer::Retry));
        let after = Instant::now() + FETCH_BACKOFF + Duration::from_secs(1);
        started(slots.ask(key(1, 10), after));
    }

    #[test]
    fn a_report_after_a_cancel_stores_no_ready_answer() {
        // A lease that ended between the accept and the report leaves no ready entry behind.
        let now = Instant::now();
        let mut slots = FetchSlots::default();
        let flag = started(slots.ask(key(1, 10), now));
        slots.cancel_lease(10);
        slots.finish(key(1, 10), &flag, Ok("mirror/name@sha256:aa".into()));
        assert!(!matches!(slots.ask(key(1, 10), now), FetchAnswer::Ready(_)));
    }

    #[test]
    fn ending_a_lease_through_the_records_cancels_its_running_fetch() {
        // The lease-end path (end_lease_number, end_lease) reaches the fetch through mark_ended.
        let now = Instant::now();
        let mut records = LeaseLayers::new();
        let flag = started(records.fetches().ask(key(1, 10), now));
        records.end_lease_number(10, "127.0.0.1:5055");
        assert!(flag.load(Ordering::SeqCst));
        // RD3: the slot is held until the fetch reports its end.
        assert_eq!(records.fetches().running(), 1);
        records
            .fetches()
            .finish(key(1, 10), &flag, Ok(String::new()));
        assert_eq!(records.fetches().running(), 0);
    }

    #[test]
    fn cancelling_a_lease_sets_its_flag_frees_its_slot_and_ignores_its_late_report() {
        let now = Instant::now();
        let mut slots = FetchSlots::default();
        let flag = started(slots.ask(key(1, 10), now));
        slots.cancel_lease(10);
        assert!(
            flag.load(Ordering::SeqCst),
            "the running download sees the cancel"
        );
        // RD3: the slot stays taken until the cancelled download reports it has stopped.
        assert_eq!(slots.running(), 1);
        // Another tenant is served meanwhile: the overall limit still has room.
        assert!(matches!(slots.ask(key(2, 20), now), FetchAnswer::Start(_)));
        assert_eq!(slots.running(), 2);
        slots.finish(key(1, 10), &flag, Err(FunctionFetchError::LeaseEnded));
        assert_eq!(slots.running(), 1);
        // A late report of the cancelled fetch with a result is not stored.
        slots.finish(key(1, 10), &flag, Ok("ref".into()));
        assert!(matches!(slots.ask(key(1, 10), now), FetchAnswer::Start(_)));
    }

    #[test]
    fn a_refusal_is_remembered_for_its_lease_and_forgotten_at_its_end() {
        let now = Instant::now();
        let mut slots = FetchSlots::default();
        let flag = started(slots.ask(key(1, 10), now));
        slots.finish(
            key(1, 10),
            &flag,
            Err(FunctionFetchError::Refused("bad bytes".into())),
        );
        assert!(matches!(slots.ask(key(1, 10), now), FetchAnswer::Refused(r) if r == "bad bytes"));
        slots.cancel_lease(10);
        assert!(matches!(slots.ask(key(1, 10), now), FetchAnswer::Start(_)));
    }

    #[test]
    fn a_ready_image_is_answered_with_its_reference_until_the_lease_ends() {
        let now = Instant::now();
        let mut slots = FetchSlots::default();
        let flag = started(slots.ask(key(1, 10), now));
        slots.finish(key(1, 10), &flag, Ok("mirror/name@sha256:aa".into()));
        assert!(
            matches!(slots.ask(key(1, 10), now), FetchAnswer::Ready(r) if r == "mirror/name@sha256:aa")
        );
    }
}

#[cfg(test)]
mod ended_leases_tests {
    use super::*;
    use crate::layer_fetch::LiveRead;

    fn key(lease: u64) -> LeaseKey {
        LeaseKey {
            tenant: TenantAccount::from_committed_lease([1; 32]),
            lease,
        }
    }

    #[test]
    fn only_the_leases_the_chain_says_ended_are_released() {
        // RD2: an open record of a lease with no workload or function still gets released once
        // the chain says its lease ended; a live one and an unknown one are kept.
        let records = RwLock::new(LeaseLayers::new());
        for lease in [10, 11, 12] {
            records.write().unwrap().open_lease(key(lease));
        }
        let live = |_: TenantAccount, lease: u64| match lease {
            10 => LiveRead::Ended,
            11 => LiveRead::Live,
            _ => LiveRead::Unknown,
        };
        assert_eq!(ended_leases_of(&records, &live), vec![10]);
    }

    #[test]
    fn a_lease_with_a_fetch_running_and_no_record_is_released_and_its_fetch_cancelled() {
        // RD2: a fetch running for a lease that has no record yet is still found by the sweep,
        // and the lease's end cancels it.
        let records = RwLock::new(LeaseLayers::new());
        let now = Instant::now();
        let flag = match records.write().unwrap().fetches().ask(key(20), now) {
            FetchAnswer::Start(flag) => flag,
            other => panic!("expected a start, got {other:?}"),
        };
        let ended = |_: TenantAccount, _: u64| LiveRead::Ended;
        let found = ended_leases_of(&records, &ended);
        assert_eq!(found, vec![20]);
        records
            .write()
            .unwrap()
            .end_lease_number(20, "127.0.0.1:5055");
        assert!(
            flag.load(Ordering::SeqCst),
            "the running download is cancelled"
        );
    }

    #[test]
    fn a_remembered_reference_must_be_of_this_mirror() {
        // RD low: the old reference comes from the local record; only this Agent's mirror counts.
        let mut records = LeaseLayers::new();
        records.open_lease(key(30));
        assert!(!records.remember_reference(
            key(30),
            "registry.example/other@sha256:aa".into(),
            "127.0.0.1:5055"
        ));
        assert!(records.remember_reference(
            key(30),
            "127.0.0.1:5055/old@sha256:aa".into(),
            "127.0.0.1:5055"
        ));
    }
}

#[cfg(test)]
mod missing_object_tests {
    use super::*;

    fn key(lease: u64) -> LeaseKey {
        LeaseKey {
            tenant: TenantAccount::from_committed_lease([7u8; 32]),
            lease,
        }
    }

    /// An object on no holder is counted per lease: the count reaches the bound on the last try,
    /// and the bound is six, so a missing manifest is refused after six tries, not thirty-seven.
    #[test]
    fn a_missing_object_is_counted_up_to_the_bound() {
        let mut slots = FetchSlots::default();
        for expected in 1..=MAX_MISSING_TRIES {
            assert_eq!(slots.note_missing(key(4)), expected);
        }
        assert_eq!(MAX_MISSING_TRIES, 6);
        // Another lease counts on its own.
        assert_eq!(slots.note_missing(key(5)), 1);
    }

    /// The wait grows with each try and is capped at five minutes.
    #[test]
    fn the_wait_for_a_missing_object_grows_and_is_capped() {
        assert_eq!(missing_wait(0), Duration::from_secs(5));
        assert_eq!(missing_wait(1), Duration::from_secs(10));
        assert_eq!(missing_wait(2), Duration::from_secs(20));
        assert!(missing_wait(3) > missing_wait(2));
        assert_eq!(missing_wait(20), Duration::from_secs(300));
    }

    /// A NotYet fetch of a lease whose object is missing waits the growing time, not the fixed
    /// five seconds: the hold `finish` sets is at least `missing_wait` of the count so far.
    #[test]
    fn a_retry_of_a_missing_object_waits_longer_than_a_plain_retry() {
        let mut slots = FetchSlots::default();
        let k = key(9);
        let now = Instant::now();
        let flag = Arc::new(AtomicBool::new(false));
        for _ in 0..4 {
            slots.running.insert(k, (Arc::clone(&flag), now));
            slots.note_missing(k);
            slots.finish(
                k,
                &flag,
                Err(FunctionFetchError::NotYet(
                    "the image manifest is on no storage node".into(),
                )),
            );
        }
        let hold = *slots.not_before.get(&k).expect("a hold after a retry");
        assert!(hold.duration_since(now) >= missing_wait(3) - Duration::from_millis(50));
        assert!(hold.duration_since(now) > FETCH_BACKOFF);
    }
}

#[cfg(test)]
mod unreachable_tests {
    use super::*;

    fn key_of(lease: u64) -> LeaseKey {
        LeaseKey {
            tenant: TenantAccount::from_committed_lease([7; 32]),
            lease,
        }
    }

    /// IL19: a try that ends not yet waits the growing way whatever its cause; a cause that is
    /// named nowhere (here, an unreachable node) is no exception. Without the rule a flat 5 s.
    #[test]
    fn unreachable_tries_wait_the_growing_way_not_the_flat_backoff() {
        let mut slots = FetchSlots::default();
        let key = key_of(1);
        let flag = Arc::new(AtomicBool::new(false));
        let now = Instant::now();
        for _ in 0..4 {
            slots.running.insert(key, (Arc::clone(&flag), now));
            slots.note_unreachable_try(key);
            slots.finish(key, &flag, Err(FunctionFetchError::NotYet("down".into())));
        }
        let hold = slots.not_before[&key].duration_since(now);
        assert!(
            hold >= missing_wait(3) - Duration::from_millis(50),
            "held {hold:?}, expected the growing wait {:?}",
            missing_wait(3)
        );
    }

    #[test]
    fn a_try_that_is_not_unreachable_starts_a_new_outage_clock() {
        let mut slots = FetchSlots::default();
        let key = key_of(2);
        let first = Instant::now();
        slots.note_unreachable(key, first);
        slots.note_reachable(key);
        let later = first + Duration::from_secs(1800);
        assert_eq!(slots.note_unreachable(key, later), later);
    }

    #[test]
    fn cancel_lease_forgets_the_counts_of_that_lease() {
        let mut slots = FetchSlots::default();
        let key = key_of(3);
        slots.note_unreachable(key, Instant::now());
        slots.note_unreachable_try(key);
        slots.note_missing(key);
        slots.cancel_lease(3);
        assert!(slots.unreachable_since.is_empty());
        assert!(slots.unreachable_tries.is_empty());
        assert!(slots.missing.is_empty());
    }

    use crate::function_tie::FunctionFetchError as E;

    #[test]
    fn unreachable_retries_until_the_bound_then_refuses_naming_the_node() {
        let reason = "layer sha256:aa: the node could not be reached".to_string();
        assert!(matches!(
            unreachable_outcome(Duration::from_secs(0), reason.clone()),
            E::NotYet(_)
        ));
        assert!(matches!(
            unreachable_outcome(UNREACHABLE_BOUND - Duration::from_secs(1), reason.clone()),
            E::NotYet(_)
        ));
        match unreachable_outcome(UNREACHABLE_BOUND, reason.clone()) {
            E::Refused(text) => {
                assert!(text.contains("stayed unreachable for 30 minutes"), "{text}");
                assert!(text.contains("could not be reached"), "{text}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn unreachable_since_is_kept_until_success() {
        let mut slots = FetchSlots::default();
        let key = LeaseKey {
            tenant: TenantAccount::from_committed_lease([7; 32]),
            lease: 1,
        };
        let first = Instant::now();
        assert_eq!(slots.note_unreachable(key, first), first);
        let later = first + Duration::from_secs(60);
        assert_eq!(slots.note_unreachable(key, later), first);
    }
}

#[cfg(test)]
mod ordinary_hold_tests {
    use super::*;

    #[test]
    fn an_ordinary_hold_shrinks_to_what_is_left_and_counts_for_the_layers_only_as_that() {
        let mut layers = LeaseLayers::new();
        layers.reserve_ordinary_docker(10 * 1024);
        layers.reserve_ordinary_docker(10 * 1024);
        assert_eq!(layers.docker_held(), 20 * 1024);
        // IL40: one pull has written most of its layers: it holds only what is still to come.
        layers.adjust_ordinary_docker(10 * 1024, 1024);
        assert_eq!(
            layers.docker_held(),
            11 * 1024,
            "the layers' checks count what is left"
        );
        assert_eq!(layers.ordinary_docker_held(), 11 * 1024);
        assert_eq!(
            layers.layer_docker_held(),
            0,
            "ordinary pulls are not layer holds"
        );
        // Given back in full when the pull ends: the other one's hold is still there.
        layers.release_ordinary_docker(1024);
        layers.release_ordinary_docker(10 * 1024);
        assert_eq!(layers.docker_held(), 0);
        assert_eq!(layers.ordinary_docker_held(), 0);
    }
}
