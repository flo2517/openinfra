//! ADR-051 §4 (Stage 2) Agent-side acceptance of a SecretUpdate for a running
//! workload. The order is fixed by the ADR and mirrored from the Control Plane's
//! `internal/secretupdate.Accept`:
//!
//!  1. deadline: `not_after_block` must not be below the finalized head;
//!  2. signature: the composite TSI signature must verify under the TSI public
//!     key from this Agent's own verified spec, never a key from the mailbox;
//!  3. version: strictly greater than the last applied version, persisted;
//!  4. open the envelope with the provider's key (injected, see [`EnvelopeOpener`]);
//!  5. write the value to the workload's secret mount with an atomic rename
//!     (the running container sees the new file without a restart);
//!  6. persist the applied version, and nothing else.
//!
//! Any refusal before step 5 leaves the last applied value in place. A refusal
//! carries a code only: never a value, a name or envelope bytes (ADR-051 §4).
//!
//! This module does not touch the deploy path or the executor. The mount that
//! [`SecretMount`] writes to is created by the executor in a later slice.

use crate::composite::CompositeError;
use crate::secret_update;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroize;

/// The fields a SecretUpdate carries, as the Agent receives them from the mailbox.
#[derive(Debug, Clone)]
pub struct Update {
    pub lease_id: u64,
    pub secret_id: [u8; 32],
    pub version: u64,
    pub not_after_block: u64,
    pub envelope: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Why an update was refused. Codes only; no value, name or envelope bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Expired,
    BadSignature,
    StaleVersion,
    /// The version store could not be read. Refused, never read as version 0:
    /// a misread store would let any older signed update roll a secret back.
    VersionUnreadable,
    OpenFailed,
    WriteFailed,
    PersistFailed,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Expired => "secret_update_expired",
            Refusal::BadSignature => "secret_update_bad_signature",
            Refusal::StaleVersion => "secret_update_stale_version",
            Refusal::VersionUnreadable => "secret_update_version_unreadable",
            Refusal::OpenFailed => "secret_update_open_failed",
            Refusal::WriteFailed => "secret_update_write_failed",
            Refusal::PersistFailed => "secret_update_persist_failed",
        }
    }
}

/// An opaque failure from a store, opener or mount. Carries no detail, so it
/// cannot leak a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failed;

/// Persisted last-applied version per (lease, secret). Stores numbers only.
/// One (lease, secret) version record (SU1c). `written` is false between "version N
/// recorded" and "version N written to the mount", so a crash or failure in between
/// is visible to the next pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionRecord {
    pub version: u64,
    pub written: bool,
}

/// States of a (lease, secret) record, and the rule for each incoming version N:
/// - absent or {v, written} with N > v: record {N, pending}, write, record {N, written};
/// - {N, pending}: rewrite N, then record {N, written};
/// - {N, written}, or any record with N < v: refused as stale.
pub trait VersionStore {
    /// The stored record. An absent record is `{0, written}`. A read or a malformed
    /// record is an error, never a 0.
    fn record(&self, lease_id: u64, secret_id: &[u8; 32]) -> Result<VersionRecord, Failed>;
    fn put(&self, lease_id: u64, secret_id: &[u8; 32], record: VersionRecord)
        -> Result<(), Failed>;
    /// The last recorded version (pending or written), `Ok(0)` when none.
    fn last_applied(&self, lease_id: u64, secret_id: &[u8; 32]) -> Result<u64, Failed> {
        Ok(self.record(lease_id, secret_id)?.version)
    }
    /// Record a version as written. Kept for callers that record a finished version.
    fn persist(&self, lease_id: u64, secret_id: &[u8; 32], version: u64) -> Result<(), Failed> {
        self.put(
            lease_id,
            secret_id,
            VersionRecord {
                version,
                written: true,
            },
        )
    }
}

/// The provider's envelope opener (ADR-045 §3 X-Wing, `info` from
/// `secret_update::info`). Returns the plaintext value, which the caller writes
/// to the mount and drops. Errors carry no detail.
pub trait EnvelopeOpener {
    fn open(&self, info: &[u8], envelope: &[u8]) -> Result<Vec<u8>, Failed>;
}

/// Where a secret's file lives inside a workload's mount.
pub trait SecretMount {
    fn write_atomic(&self, lease_id: u64, secret_name: &str, value: &[u8]) -> Result<(), Failed>;
}

/// A plaintext value, zeroed when dropped, on every path out of acceptance.
struct Wiped(Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The per-update context read from trusted sources, never from the mailbox.
pub struct Context<'a> {
    pub genesis: [u8; 32],
    pub tsi_public_key: &'a [u8],
    pub finalized_head: u64,
}

/// Run ADR-051 §4's acceptance for one update. `secret_name` names the file in
/// the mount and is known to the Agent from its verified spec, so the mailbox
/// never supplies it.
pub fn accept_update(
    ctx: &Context<'_>,
    versions: &dyn VersionStore,
    opener: &dyn EnvelopeOpener,
    mount: &dyn SecretMount,
    secret_name: &str,
    u: &Update,
) -> Result<u64, Refusal> {
    // 1. Deadline against the finalized head read by this Agent.
    if u.not_after_block < ctx.finalized_head {
        return Err(Refusal::Expired);
    }
    // 2. Composite TSI signature over the digest of the fields.
    secret_update::verify(
        ctx.tsi_public_key,
        &ctx.genesis,
        u.lease_id,
        &u.secret_id,
        u.version,
        u.not_after_block,
        &u.envelope,
        &u.signature,
    )
    .map_err(|_: CompositeError| Refusal::BadSignature)?;
    // 3. The stored record decides (SU1c). A lower version is always refused, and
    // so is the stored version once it is written. A pending one is rewritten.
    let rec = versions
        .record(u.lease_id, &u.secret_id)
        .map_err(|_| Refusal::VersionUnreadable)?;
    if u.version < rec.version || (u.version == rec.version && rec.written) {
        return Err(Refusal::StaleVersion);
    }
    // 4. Open the envelope, bound to this lease, secret and version.
    let info = secret_update::info(&ctx.genesis, u.lease_id, &u.secret_id, u.version);
    // The plaintext is wiped on every exit below (SU8), never left in memory.
    let value = Wiped(
        opener
            .open(&info, &u.envelope)
            .map_err(|_| Refusal::OpenFailed)?,
    );
    // 5. Three steps (SU1c): record "N, not yet written", write the mount, record
    // "N, written". A failure or a crash after any step leaves a record the next pass
    // handles: a lower version is refused while N is recorded, N is rewritten while
    // it is pending, and a written N is refused as stale.
    if u.version > rec.version {
        versions
            .put(
                u.lease_id,
                &u.secret_id,
                VersionRecord {
                    version: u.version,
                    written: false,
                },
            )
            .map_err(|_| Refusal::PersistFailed)?;
    }
    mount
        .write_atomic(u.lease_id, secret_name, &value.0)
        .map_err(|_| Refusal::WriteFailed)?;
    versions
        .put(
            u.lease_id,
            &u.secret_id,
            VersionRecord {
                version: u.version,
                written: true,
            },
        )
        .map_err(|_| Refusal::PersistFailed)?;
    Ok(u.version)
}

/// In-memory version store, for tests and for the single-process Agent until
/// the sled-backed store lands with the executor slice.
#[derive(Default)]
pub struct MemoryVersions {
    inner: Mutex<HashMap<(u64, [u8; 32]), VersionRecord>>,
}

impl VersionStore for MemoryVersions {
    fn record(&self, lease_id: u64, secret_id: &[u8; 32]) -> Result<VersionRecord, Failed> {
        let m = self.inner.lock().map_err(|_| Failed)?;
        Ok(m.get(&(lease_id, *secret_id))
            .copied()
            .unwrap_or(VersionRecord {
                version: 0,
                written: true,
            }))
    }

    fn put(
        &self,
        lease_id: u64,
        secret_id: &[u8; 32],
        record: VersionRecord,
    ) -> Result<(), Failed> {
        self.inner
            .lock()
            .map_err(|_| Failed)?
            .insert((lease_id, *secret_id), record);
        Ok(())
    }
}

/// Sled-backed version store (ADR-051 §4 step 3: "persisted in sled as a
/// number"). It holds only the last applied version per (lease, secret), 8 bytes
/// little-endian, and nothing else: never a value or a name. `persist` flushes
/// before returning, so a version the Agent reports applied survives a restart.
///
/// An entry is kept under its chain's genesis, then its lease: lease numbers
/// start again on a new chain, and an old version must not refuse a new
/// tenant's updates.
pub struct SledVersions {
    tree: sled::Tree,
    /// Every read and write fails until it is known.
    genesis: Option<[u8; 32]>,
}

impl SledVersions {
    /// Open (or create) the version tree inside the Agent's sled database
    /// directory at `path`. The directory is separate from the workload state
    /// so that secret versions never share a file with values.
    pub fn open(path: &Path) -> Result<Self, Failed> {
        crate::keyfile::ensure_private_directory(path).map_err(|_| Failed)?;
        let db = crate::local_state::open_database(path).map_err(|_| Failed)?;
        let tree = db.open_tree("secret_versions").map_err(|_| Failed)?;
        Ok(Self {
            tree,
            genesis: None,
        })
    }

    /// The store on the chain with this genesis.
    pub fn on_chain(self, genesis: [u8; 32]) -> Self {
        Self {
            genesis: Some(genesis),
            ..self
        }
    }

    fn lease_prefix(&self, lease_id: u64) -> Result<Vec<u8>, Failed> {
        let genesis = self.genesis.ok_or(Failed)?;
        Ok([genesis.as_slice(), &lease_id.to_le_bytes()].concat())
    }

    fn key(&self, lease_id: u64, secret_id: &[u8; 32]) -> Result<Vec<u8>, Failed> {
        Ok([self.lease_prefix(lease_id)?.as_slice(), secret_id].concat())
    }
}

impl SledVersions {
    /// Takes over the entries of a lease written before the genesis was in the
    /// key. The caller has proven that the lease's records are this chain's.
    pub fn adopt_lease(&self, lease_id: u64) -> Result<(), Failed> {
        let genesis = self.genesis.ok_or(Failed)?;
        for entry in self.tree.scan_prefix(lease_id.to_le_bytes()) {
            let (key, value) = entry.map_err(|_| Failed)?;
            // Lease and secret id, with no genesis.
            let Ok(old) = <[u8; 40]>::try_from(key.as_ref()) else {
                continue;
            };
            let new = [genesis.as_slice(), &old].concat();
            if !self.tree.contains_key(&new).map_err(|_| Failed)? {
                self.tree.insert(new, value).map_err(|_| Failed)?;
            }
        }
        self.tree.flush().map_err(|_| Failed)?;
        Ok(())
    }

    /// Says which lease this number is before its versions are read. The versions
    /// of another lease of the same number go: the chain started over from the
    /// same spec. `adopted` takes the entries of [`Self::adopt_lease`] first.
    pub fn on_lease(
        &self,
        lease_id: u64,
        commitment: Option<[u8; 32]>,
        adopted: bool,
    ) -> Result<(), Failed> {
        let key = [self.lease_prefix(lease_id)?.as_slice(), b"commitment"].concat();
        let known = self.tree.get(&key).map_err(|_| Failed)?;
        match (known, commitment) {
            (Some(known), Some(commitment)) if known == commitment => return Ok(()),
            (Some(_), Some(_)) => self.remove_lease(lease_id)?,
            _ if adopted => self.adopt_lease(lease_id)?,
            _ => {}
        }
        if let Some(commitment) = commitment {
            self.tree.insert(key, &commitment).map_err(|_| Failed)?;
            self.tree.flush().map_err(|_| Failed)?;
        }
        Ok(())
    }

    /// Drop every version entry of a lease once the lease has ended (SU6).
    pub fn remove_lease(&self, lease_id: u64) -> Result<(), Failed> {
        for entry in self.tree.scan_prefix(self.lease_prefix(lease_id)?) {
            let (key, _) = entry.map_err(|_| Failed)?;
            self.tree.remove(key).map_err(|_| Failed)?;
        }
        Ok(())
    }
}

impl VersionStore for SledVersions {
    fn record(&self, lease_id: u64, secret_id: &[u8; 32]) -> Result<VersionRecord, Failed> {
        match self
            .tree
            .get(self.key(lease_id, secret_id)?)
            .map_err(|_| Failed)?
        {
            None => Ok(VersionRecord {
                version: 0,
                written: true,
            }),
            // Records from before SU1c hold only the version, and it was written.
            Some(bytes) if bytes.len() == 8 => Ok(VersionRecord {
                version: u64::from_le_bytes(bytes[..8].try_into().map_err(|_| Failed)?),
                written: true,
            }),
            Some(bytes) if bytes.len() == 9 => Ok(VersionRecord {
                version: u64::from_le_bytes(bytes[..8].try_into().map_err(|_| Failed)?),
                written: match bytes[8] {
                    0 => false,
                    1 => true,
                    _ => return Err(Failed),
                },
            }),
            Some(_) => Err(Failed),
        }
    }

    fn put(
        &self,
        lease_id: u64,
        secret_id: &[u8; 32],
        record: VersionRecord,
    ) -> Result<(), Failed> {
        let mut bytes = [0u8; 9];
        bytes[..8].copy_from_slice(&record.version.to_le_bytes());
        bytes[8] = u8::from(record.written);
        self.tree
            .insert(self.key(lease_id, secret_id)?, &bytes[..])
            .map_err(|_| Failed)?;
        self.tree.flush().map_err(|_| Failed)?;
        Ok(())
    }
}

/// A file-backed mount: `<root>/<lease_id>/<secret_name>`, written with a temp
/// file, `fsync`, then `rename`. The file is owner-only (0600).
pub struct FileMount {
    pub root: PathBuf,
}

impl SecretMount for FileMount {
    fn write_atomic(&self, lease_id: u64, secret_name: &str, value: &[u8]) -> Result<(), Failed> {
        if !valid_name(secret_name) {
            return Err(Failed);
        }
        let dir = self.root.join(lease_id.to_string());
        fs::create_dir_all(&dir).map_err(|_| Failed)?;
        let final_path = dir.join(secret_name);
        let tmp_path = dir.join(format!(".{secret_name}.tmp"));
        write_owner_only(&tmp_path, value)?;
        fs::rename(&tmp_path, &final_path).map_err(|_| Failed)?;
        sync_dir(&dir)
    }
}

fn valid_name(name: &str) -> bool {
    // ADR-051 §3 name rule: [A-Za-z0-9][A-Za-z0-9._-]{0,63}, one plain component.
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-')
}

fn write_owner_only(path: &Path, value: &[u8]) -> Result<(), Failed> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|_| Failed)?;
    f.write_all(value).map_err(|_| Failed)?;
    f.sync_all().map_err(|_| Failed)
}

fn sync_dir(dir: &Path) -> Result<(), Failed> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| Failed)
}

/// Where the Agent pulls the newest pending update for a (lease, secret) from:
/// the mailbox's `GET /secret-updates/{lease}/{secret_id}` (ADR-044 Phase B
/// pull). `Ok(None)` means nothing is pending. An `Err` is a transport failure,
/// and the caller keeps the last applied value.
pub trait UpdateSource {
    fn fetch(&self, lease_id: u64, secret_id: &[u8; 32]) -> Result<Option<Update>, Failed>;
}

/// What one sync of one secret did. None of the variants carries a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOutcome {
    /// Nothing pending: the workload keeps its current value.
    NothingPending,
    /// The mailbox could not be reached: the last applied value stays.
    SourceUnavailable,
    /// An update was applied at this version.
    Applied(u64),
    /// An update was refused by the step named in the code.
    Refused(Refusal),
}

/// One pull-and-apply for one secret of one lease. The secret's identifier is
/// derived from its name in the Agent's own verified spec, so the mailbox never
/// chooses which secret is rotated.
pub fn sync_secret(
    ctx: &Context<'_>,
    source: &dyn UpdateSource,
    versions: &dyn VersionStore,
    opener: &dyn EnvelopeOpener,
    mount: &dyn SecretMount,
    lease_id: u64,
    secret_name: &str,
) -> SyncOutcome {
    let secret_id = secret_update::secret_id(secret_name);
    let update = match source.fetch(lease_id, &secret_id) {
        Ok(Some(update)) => update,
        Ok(None) => {
            // Nothing pending: say which version this Agent last applied, so a
            // stalled rotation shows which side has the newer one.
            let applied = versions.last_applied(lease_id, &secret_id).ok();
            tracing::info!(lease_id, secret = secret_name, applied = ?applied,
                "secret sync: the mailbox holds no pending update");
            return SyncOutcome::NothingPending;
        }
        Err(_) => {
            tracing::warn!(lease_id, secret = secret_name,
                "secret sync: the mailbox could not be read (refused, unreachable or a malformed reply)");
            return SyncOutcome::SourceUnavailable;
        }
    };
    tracing::info!(
        lease_id,
        secret = secret_name,
        mailbox_version = update.version,
        "secret sync: the mailbox holds a pending update"
    );
    // The mailbox's copy must name the secret and lease this Agent asked for.
    if update.lease_id != lease_id || update.secret_id != secret_id {
        tracing::warn!(
            lease_id,
            secret = secret_name,
            "secret sync: refused, the mailbox's copy names another lease or secret"
        );
        return SyncOutcome::Refused(Refusal::BadSignature);
    }
    match accept_update(ctx, versions, opener, mount, secret_name, &update) {
        Ok(version) => SyncOutcome::Applied(version),
        Err(refusal) => SyncOutcome::Refused(refusal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::CompositeKeyPair;
    use crate::composite::ParamSet;

    const GENESIS: [u8; 32] = [0x11; 32];
    const LEASE: u64 = 7;
    const ENVELOPE: &[u8] = b"sealed-envelope-bytes";

    /// The opener in tests returns the envelope as-is, and refuses when told to.
    struct PassOpener {
        fail: bool,
    }
    impl EnvelopeOpener for PassOpener {
        fn open(&self, _info: &[u8], envelope: &[u8]) -> Result<Vec<u8>, Failed> {
            if self.fail {
                Err(Failed)
            } else {
                Ok(envelope.to_vec())
            }
        }
    }

    fn tsi() -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x42u8; 64]).unwrap()
    }

    fn signed(key: &CompositeKeyPair, version: u64, not_after: u64, envelope: &[u8]) -> Update {
        let sid = secret_update::secret_id("db-password");
        let d = secret_update::signing_digest(&GENESIS, LEASE, &sid, version, not_after, envelope);
        let sig = key.sign(secret_update::COMPOSITE_CONTEXT, &d).unwrap();
        Update {
            lease_id: LEASE,
            secret_id: sid,
            version,
            not_after_block: not_after,
            envelope: envelope.to_vec(),
            signature: sig,
        }
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("oi-rot-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn ctx<'a>(pk: &'a [u8], head: u64) -> Context<'a> {
        Context {
            genesis: GENESIS,
            tsi_public_key: pk,
            finalized_head: head,
        }
    }

    /// A version store whose reads fail, or whose record is malformed.
    struct BrokenVersions;

    impl VersionStore for BrokenVersions {
        fn record(&self, _: u64, _: &[u8; 32]) -> Result<VersionRecord, Failed> {
            Err(Failed)
        }
        fn put(&self, _: u64, _: &[u8; 32], _: VersionRecord) -> Result<(), Failed> {
            Err(Failed)
        }
    }

    #[test]
    fn an_unreadable_version_store_refuses_and_never_reads_as_zero() {
        // SU1: a read error must not be taken as "no version yet", or any older
        // signed update would roll the secret back. The mount must stay as it was.
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("unreadable");
        let mount = FileMount { root: root.clone() };
        let u = signed(&k, 1, 1000, b"would-roll-back");
        let r = accept_update(
            &ctx(&pk, 900),
            &BrokenVersions,
            &PassOpener { fail: false },
            &mount,
            "db-password",
            &u,
        );
        assert_eq!(r, Err(Refusal::VersionUnreadable));
        assert!(!root.join("7").join("db-password").exists());
    }

    #[test]
    fn a_malformed_version_record_is_an_error_not_zero() {
        // SU1: a stored record of the wrong length is refused by the sled store.
        let dir = tmpdir("malformed");
        let versions = SledVersions::open(&dir).unwrap().on_chain([0xaa; 32]);
        let id = [9u8; 32];
        versions
            .tree
            .insert(versions.key(LEASE, &id).unwrap(), &[1u8, 2, 3][..])
            .unwrap();
        assert_eq!(versions.last_applied(LEASE, &id), Err(Failed));
        // A record that was never written is a legitimate zero.
        assert_eq!(versions.last_applied(LEASE, &[8u8; 32]), Ok(0));
    }

    #[test]
    fn accepted_update_is_written_and_version_persisted() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("ok");
        let mount = FileMount { root: root.clone() };
        let versions = MemoryVersions::default();
        let u = signed(&k, 1, 1000, b"new-value");
        let v = accept_update(
            &ctx(&pk, 900),
            &versions,
            &PassOpener { fail: false },
            &mount,
            "db-password",
            &u,
        )
        .unwrap();
        assert_eq!(v, 1);
        assert_eq!(versions.last_applied(LEASE, &u.secret_id), Ok(1));
        let got = fs::read(root.join("7").join("db-password")).unwrap();
        assert_eq!(got, b"new-value");
    }

    #[test]
    fn expired_is_refused_before_the_signature_is_checked() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("exp");
        let mount = FileMount { root };
        let mut u = signed(&k, 1, 899, b"v");
        u.signature = vec![0u8; 3];
        let r = accept_update(
            &ctx(&pk, 900),
            &MemoryVersions::default(),
            &PassOpener { fail: false },
            &mount,
            "db-password",
            &u,
        );
        assert_eq!(r, Err(Refusal::Expired));
    }

    #[test]
    fn bad_signature_is_refused_and_the_old_value_stays() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("badsig");
        let mount = FileMount { root: root.clone() };
        let versions = MemoryVersions::default();
        let good = signed(&k, 1, 1000, b"first");
        accept_update(
            &ctx(&pk, 900),
            &versions,
            &PassOpener { fail: false },
            &mount,
            "db-password",
            &good,
        )
        .unwrap();
        let mut bad = signed(&k, 2, 1000, b"second");
        bad.envelope = b"tampered".to_vec();
        let r = accept_update(
            &ctx(&pk, 900),
            &versions,
            &PassOpener { fail: false },
            &mount,
            "db-password",
            &bad,
        );
        assert_eq!(r, Err(Refusal::BadSignature));
        assert_eq!(
            fs::read(root.join("7").join("db-password")).unwrap(),
            b"first"
        );
        assert_eq!(versions.last_applied(LEASE, &good.secret_id), Ok(1));
    }

    #[test]
    fn replayed_and_lower_versions_are_refused_after_a_newer_one() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("replay");
        let mount = FileMount { root };
        let versions = MemoryVersions::default();
        let v3 = signed(&k, 3, 1000, b"v3");
        accept_update(
            &ctx(&pk, 900),
            &versions,
            &PassOpener { fail: false },
            &mount,
            "db-password",
            &v3,
        )
        .unwrap();
        for v in [2u64, 3u64] {
            let u = signed(&k, v, 1000, b"old");
            let r = accept_update(
                &ctx(&pk, 900),
                &versions,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &u,
            );
            assert_eq!(r, Err(Refusal::StaleVersion), "version {v}");
        }
    }

    #[test]
    fn open_failure_keeps_the_last_value_and_version() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("open");
        let mount = FileMount { root: root.clone() };
        let versions = MemoryVersions::default();
        accept_update(
            &ctx(&pk, 900),
            &versions,
            &PassOpener { fail: false },
            &mount,
            "db-password",
            &signed(&k, 1, 1000, b"a"),
        )
        .unwrap();
        let u = signed(&k, 2, 1000, b"b");
        let r = accept_update(
            &ctx(&pk, 900),
            &versions,
            &PassOpener { fail: true },
            &mount,
            "db-password",
            &u,
        );
        assert_eq!(r, Err(Refusal::OpenFailed));
        assert_eq!(fs::read(root.join("7").join("db-password")).unwrap(), b"a");
        assert_eq!(versions.last_applied(LEASE, &u.secret_id), Ok(1));
    }

    struct BrokenMount;

    impl SecretMount for BrokenMount {
        fn write_atomic(&self, _: u64, _: &str, _: &[u8]) -> Result<(), Failed> {
            Err(Failed)
        }
    }

    /// Reads as never applied, and cannot record a version: a persist that fails
    /// after the mount write (or a crash between the two steps).
    struct NoPersist;

    impl VersionStore for NoPersist {
        fn record(&self, _: u64, _: &[u8; 32]) -> Result<VersionRecord, Failed> {
            Ok(VersionRecord {
                version: 0,
                written: true,
            })
        }
        fn put(&self, _: u64, _: &[u8; 32], _: VersionRecord) -> Result<(), Failed> {
            Err(Failed)
        }
    }

    #[test]
    fn a_failed_write_keeps_the_version_so_the_update_is_retried() {
        // SU1b: nothing is recorded when the mount write fails, so the retry applies it.
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("write-fail");
        let v2 = signed(&k, 2, 1000, b"v2");
        let versions = MemoryVersions::default();
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &versions,
                &PassOpener { fail: false },
                &BrokenMount,
                "db-password",
                &v2,
            ),
            Err(Refusal::WriteFailed)
        );
        // SU1c: the record is N pending; the retry writes N and marks it written.
        assert_eq!(
            versions.record(LEASE, &v2.secret_id),
            Ok(VersionRecord {
                version: 2,
                written: false
            })
        );
        let mount = FileMount { root: root.clone() };
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &versions,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v2,
            ),
            Ok(2)
        );
        assert_eq!(fs::read(root.join("7").join("db-password")).unwrap(), b"v2");
    }

    #[test]
    fn a_crash_or_failed_persist_after_the_write_applies_again_on_retry() {
        // SU1b: the mount holds v2 but no version was recorded; the retry writes v2
        // again and records it. The mount never reads as the old value afterwards.
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("persist-fail");
        let mount = FileMount { root: root.clone() };
        let v2 = signed(&k, 2, 1000, b"v2");
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &NoPersist,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v2,
            ),
            Err(Refusal::PersistFailed)
        );
        assert!(!root.join("7").join("db-password").exists());
        let versions = MemoryVersions::default();
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &versions,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v2,
            ),
            Ok(2)
        );
        assert_eq!(
            versions.record(LEASE, &v2.secret_id),
            Ok(VersionRecord {
                version: 2,
                written: true
            })
        );
    }

    /// Fails the puts of one kind: pending records, or written ones (SU1c steps).
    struct Picky {
        inner: MemoryVersions,
        fail_pending: bool,
        fail_written: bool,
    }

    impl VersionStore for Picky {
        fn record(&self, l: u64, s: &[u8; 32]) -> Result<VersionRecord, Failed> {
            self.inner.record(l, s)
        }
        fn put(&self, l: u64, s: &[u8; 32], r: VersionRecord) -> Result<(), Failed> {
            if (r.written && self.fail_written) || (!r.written && self.fail_pending) {
                return Err(Failed);
            }
            self.inner.put(l, s, r)
        }
    }

    #[test]
    fn su1c_a_failed_pending_record_writes_nothing_and_applies_later() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("su1c-pending");
        let mount = FileMount { root: root.clone() };
        let v2 = signed(&k, 2, 1000, b"v2");
        let picky = Picky {
            inner: MemoryVersions::default(),
            fail_pending: true,
            fail_written: false,
        };
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &picky,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v2
            ),
            Err(Refusal::PersistFailed)
        );
        assert!(!root.join("7").join("db-password").exists());
        assert_eq!(
            picky.record(LEASE, &v2.secret_id),
            Ok(VersionRecord {
                version: 0,
                written: true
            })
        );
        let ok = Picky {
            inner: MemoryVersions::default(),
            fail_pending: false,
            fail_written: false,
        };
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &ok,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v2
            ),
            Ok(2)
        );
    }

    #[test]
    fn su1c_a_failed_written_record_is_rewritten_and_then_refused_as_stale() {
        // The mount has v2 but v2 is still pending: the retry rewrites v2 and marks it
        // written. A replay of v2 after that is refused.
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("su1c-written");
        let mount = FileMount { root: root.clone() };
        let v2 = signed(&k, 2, 1000, b"v2");
        let picky = Picky {
            inner: MemoryVersions::default(),
            fail_pending: false,
            fail_written: true,
        };
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &picky,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v2
            ),
            Err(Refusal::PersistFailed)
        );
        assert_eq!(fs::read(root.join("7").join("db-password")).unwrap(), b"v2");
        assert_eq!(
            picky.record(LEASE, &v2.secret_id),
            Ok(VersionRecord {
                version: 2,
                written: false
            })
        );
        let ok = Picky {
            inner: MemoryVersions::default(),
            fail_pending: false,
            fail_written: false,
        };
        ok.put(
            LEASE,
            &v2.secret_id,
            VersionRecord {
                version: 2,
                written: false,
            },
        )
        .unwrap();
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &ok,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v2
            ),
            Ok(2)
        );
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &ok,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v2
            ),
            Err(Refusal::StaleVersion)
        );
    }

    #[test]
    fn su1c_a_lower_version_is_refused_while_a_newer_one_is_pending() {
        // The write of v2 failed and v2 is pending: an older signed v1 must not replace it.
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("su1c-lower");
        let mount = FileMount { root: root.clone() };
        let v1 = signed(&k, 1, 1000, b"v1");
        let v2 = signed(&k, 2, 1000, b"v2");
        let versions = MemoryVersions::default();
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &versions,
                &PassOpener { fail: false },
                &BrokenMount,
                "db-password",
                &v2
            ),
            Err(Refusal::WriteFailed)
        );
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &versions,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v1
            ),
            Err(Refusal::StaleVersion)
        );
        assert!(!root.join("7").join("db-password").exists());
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &versions,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v2
            ),
            Ok(2)
        );
    }

    #[test]
    fn refusal_codes_carry_no_value() {
        let codes = [
            Refusal::Expired,
            Refusal::BadSignature,
            Refusal::StaleVersion,
            Refusal::VersionUnreadable,
            Refusal::OpenFailed,
            Refusal::WriteFailed,
            Refusal::PersistFailed,
        ];
        for c in codes {
            assert!(c.code().starts_with("secret_update_"));
            assert!(!c.code().contains("value"));
        }
    }

    #[test]
    fn names_outside_the_spec_rule_are_refused() {
        assert!(!valid_name("../etc"));
        assert!(!valid_name(".hidden"));
        assert!(!valid_name(""));
        assert!(valid_name("db-password.v2"));
    }

    /// The store it replaces can hold the folder's lock a moment longer (#283).
    #[test]
    fn the_version_store_waits_for_a_lock_about_to_be_freed() {
        let dir = tempfile::tempdir().unwrap();
        let holder = sled::open(dir.path()).unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(holder);
        });
        assert!(SledVersions::open(dir.path()).is_ok());
        releaser.join().unwrap();
    }

    #[test]
    fn replay_is_still_refused_after_an_agent_restart() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("restart");
        let db_dir = root.join("state");
        let mount = FileMount { root: root.clone() };
        let v2 = signed(&k, 2, 1000, b"v2");
        {
            let versions = SledVersions::open(&db_dir).unwrap().on_chain([0xaa; 32]);
            accept_update(
                &ctx(&pk, 900),
                &versions,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v2,
            )
            .unwrap();
        }
        // The Agent restarts: the sled database is closed and opened again.
        let versions = SledVersions::open(&db_dir).unwrap().on_chain([0xaa; 32]);
        assert_eq!(versions.last_applied(LEASE, &v2.secret_id), Ok(2));
        let replay = signed(&k, 2, 1000, b"replayed");
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &versions,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &replay
            ),
            Err(Refusal::StaleVersion)
        );
        assert_eq!(fs::read(root.join("7").join("db-password")).unwrap(), b"v2");
        let v3 = signed(&k, 3, 1000, b"v3");
        assert_eq!(
            accept_update(
                &ctx(&pk, 900),
                &versions,
                &PassOpener { fail: false },
                &mount,
                "db-password",
                &v3
            ),
            Ok(3)
        );
    }

    struct FixedSource(Option<Update>);
    impl UpdateSource for FixedSource {
        fn fetch(&self, _lease: u64, _sid: &[u8; 32]) -> Result<Option<Update>, Failed> {
            Ok(self.0.clone())
        }
    }
    struct DownSource;
    impl UpdateSource for DownSource {
        fn fetch(&self, _lease: u64, _sid: &[u8; 32]) -> Result<Option<Update>, Failed> {
            Err(Failed)
        }
    }

    #[test]
    fn sync_applies_a_pending_update_and_reports_its_version() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("sync-ok");
        let mount = FileMount { root: root.clone() };
        let versions = MemoryVersions::default();
        let u = signed(&k, 1, 1000, b"pulled");
        let src = FixedSource(Some(u));
        let out = sync_secret(
            &ctx(&pk, 900),
            &src,
            &versions,
            &PassOpener { fail: false },
            &mount,
            LEASE,
            "db-password",
        );
        assert_eq!(out, SyncOutcome::Applied(1));
        assert_eq!(
            fs::read(root.join("7").join("db-password")).unwrap(),
            b"pulled"
        );
    }

    #[test]
    fn sync_with_nothing_pending_or_mailbox_down_keeps_the_last_value() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("sync-keep");
        let mount = FileMount { root: root.clone() };
        let versions = MemoryVersions::default();
        let first = signed(&k, 1, 1000, b"kept");
        let out = sync_secret(
            &ctx(&pk, 900),
            &FixedSource(Some(first)),
            &versions,
            &PassOpener { fail: false },
            &mount,
            LEASE,
            "db-password",
        );
        assert_eq!(out, SyncOutcome::Applied(1));
        let none = sync_secret(
            &ctx(&pk, 900),
            &FixedSource(None),
            &versions,
            &PassOpener { fail: false },
            &mount,
            LEASE,
            "db-password",
        );
        assert_eq!(none, SyncOutcome::NothingPending);
        let down = sync_secret(
            &ctx(&pk, 900),
            &DownSource,
            &versions,
            &PassOpener { fail: false },
            &mount,
            LEASE,
            "db-password",
        );
        assert_eq!(down, SyncOutcome::SourceUnavailable);
        assert_eq!(
            fs::read(root.join("7").join("db-password")).unwrap(),
            b"kept"
        );
    }

    #[test]
    fn versions_of_one_chain_say_nothing_on_another() {
        const OLD: [u8; 32] = [0xaa; 32];
        const NEW: [u8; 32] = [0xbb; 32];
        let dir = tempfile::tempdir().unwrap();
        let secret = [5u8; 32];
        let versions = SledVersions::open(&dir.path().join("v")).unwrap();
        assert_eq!(
            versions.last_applied(7, &secret),
            Err(Failed),
            "no chain known: no answer, not zero"
        );
        let versions = versions.on_chain(OLD);
        versions.persist(7, &secret, 4).unwrap();

        let versions = versions.on_chain(NEW);
        assert_eq!(versions.last_applied(7, &secret), Ok(0));
        versions.persist(7, &secret, 1).unwrap();
        versions.remove_lease(7).unwrap();

        let versions = versions.on_chain(OLD);
        assert_eq!(versions.last_applied(7, &secret), Ok(4), "kept");
    }

    #[test]
    fn versions_go_with_the_lease_they_were_applied_for() {
        let dir = tempfile::tempdir().unwrap();
        let secret = [5u8; 32];
        let versions = SledVersions::open(&dir.path().join("v"))
            .unwrap()
            .on_chain([0xaa; 32]);
        versions.on_lease(7, Some([1; 32]), false).unwrap();
        versions.persist(7, &secret, 4).unwrap();
        versions.on_lease(7, Some([1; 32]), false).unwrap();
        assert_eq!(versions.last_applied(7, &secret), Ok(4));
        versions.on_lease(7, Some([2; 32]), false).unwrap();
        assert_eq!(versions.last_applied(7, &secret), Ok(0), "another lease");
    }

    #[test]
    fn versions_from_before_the_genesis_count_once_their_lease_is_adopted() {
        let dir = tempfile::tempdir().unwrap();
        let secret = [5u8; 32];
        let versions = SledVersions::open(&dir.path().join("v"))
            .unwrap()
            .on_chain([0xaa; 32]);
        let mut old_value = 4u64.to_le_bytes().to_vec();
        old_value.push(1);
        for lease in [7u64, 8] {
            let old_key = [lease.to_le_bytes().as_slice(), &secret].concat();
            versions.tree.insert(old_key, old_value.clone()).unwrap();
        }
        assert_eq!(versions.last_applied(7, &secret), Ok(0));
        versions.adopt_lease(7).unwrap();
        assert_eq!(versions.last_applied(7, &secret), Ok(4));
        assert_eq!(versions.last_applied(8, &secret), Ok(0));

        // Adopting again never takes a version back.
        versions.persist(7, &secret, 6).unwrap();
        versions.adopt_lease(7).unwrap();
        assert_eq!(versions.last_applied(7, &secret), Ok(6));
    }

    #[test]
    fn a_removed_lease_leaves_no_version_entries_and_others_stay() {
        // SU6: an ended lease's version records go; another lease's records stay.
        let dir = tempfile::tempdir().unwrap();
        let versions = SledVersions::open(&dir.path().join("v"))
            .unwrap()
            .on_chain([0xaa; 32]);
        let secret = [5u8; 32];
        versions.persist(7, &secret, 4).unwrap();
        versions.persist(8, &secret, 6).unwrap();
        versions.remove_lease(7).unwrap();
        assert_eq!(versions.last_applied(7, &secret).unwrap(), 0);
        assert_eq!(versions.last_applied(8, &secret).unwrap(), 6);
    }

    #[test]
    fn sync_refuses_an_update_for_another_lease_or_secret() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("sync-mismatch");
        let mount = FileMount { root };
        let versions = MemoryVersions::default();
        // A signed update for lease 9 served on lease 7's path.
        let sid = secret_update::secret_id("db-password");
        let d = secret_update::signing_digest(&GENESIS, 9, &sid, 1, 1000, ENVELOPE);
        let sig = k.sign(secret_update::COMPOSITE_CONTEXT, &d).unwrap();
        let wrong = Update {
            lease_id: 9,
            secret_id: sid,
            version: 1,
            not_after_block: 1000,
            envelope: ENVELOPE.to_vec(),
            signature: sig,
        };
        let out = sync_secret(
            &ctx(&pk, 900),
            &FixedSource(Some(wrong)),
            &versions,
            &PassOpener { fail: false },
            &mount,
            LEASE,
            "db-password",
        );
        assert_eq!(out, SyncOutcome::Refused(Refusal::BadSignature));
    }
}
