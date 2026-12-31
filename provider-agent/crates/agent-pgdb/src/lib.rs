//! Single-instance managed PostgreSQL (ADR-058 Stage 1, #350).
//!
//! One member, no replication. The container runs a PostgreSQL image pinned by
//! digest, its data sits on a named volume with a quota, its password comes
//! from the Agent's secret store and reaches the container as a file (never in
//! the environment), and it starts only if the epoch fence allows writes.
//! Backup and restore are not implemented here: `backup` returns
//! `PgError::NotImplemented`, never a fake success.

use agent_api::proto::SecretFile;
use agent_core::epoch_fence::{EpochFence, Refusal};
use agent_core::local_state::VolumeMount;
use agent_core::TenantAccount;
use agent_executor::{
    ContainerEngine, ContainerSpec, ExecutorError, SecretStore, TenantNetwork, TenantNetworkGrant,
    TenantNetworkPolicy, SECRETS_MOUNT_PATH,
};
use std::collections::HashMap;
use thiserror::Error;
use uuid::Uuid;

/// Where the official image reads its superuser password from (`*_FILE` convention).
pub const PASSWORD_FILE_ENV: &str = "POSTGRES_PASSWORD_FILE";
/// The secret name the password is stored under in the secret store.
pub const PASSWORD_SECRET_NAME: &str = "postgres_password";
/// Where PostgreSQL keeps its data inside the container.
/// The volume's mount point: the whole PostgreSQL 18 tree (DR6).
pub const DATA_DIR: &str = "/var/lib/postgresql";
/// The data directory, set explicitly as PGDATA (DR6).
pub const PGDATA: &str = "/var/lib/postgresql/18/docker";

/// The Agent's own access file, in the secret mount: applied at every start with
/// `-c hba_file=`, so the entrypoint's appended line is in a file nobody reads.
pub const HBA_FILE_NAME: &str = "pg_hba.conf";
/// The tenant's server certificate and key, from the tenant's sealed secrets.
pub const SERVER_CERT_NAME: &str = "server.crt";
pub const SERVER_KEY_NAME: &str = "server.key";

/// The entrypoint's superuser: a fixed internal name. The tenant never gets this role.
pub const ADMIN_USER: &str = "openinfra_admin";
/// The tenant's SCRAM verifier, from the tenant's sealed secrets.
pub const SCRAM_VERIFIER_NAME: &str = "scram_verifier";

/// The only tenant secret names a database workload may carry. Any other name is
/// refused, and so is a missing one. The Agent's own files never come from the tenant.
pub fn check_tenant_secret_names(names: &[&str]) -> Result<(), PgError> {
    const REQUIRED: [&str; 3] = [SERVER_CERT_NAME, SERVER_KEY_NAME, SCRAM_VERIFIER_NAME];
    for name in names {
        if !REQUIRED.contains(name) {
            return Err(PgError::Refused(format!(
                "the database refuses the tenant secret {name}: only server.crt, server.key and scram_verifier are allowed"
            )));
        }
    }
    for required in REQUIRED {
        if !names.contains(&required) {
            return Err(PgError::Refused(format!(
                "the database needs the tenant secret {required}"
            )));
        }
    }
    Ok(())
}

/// The SCRAM-SHA-256 verifier format (RFC 5802 as PostgreSQL stores it): the iteration count, a base64
/// salt, and the base64 of StoredKey and ServerKey, each 32 bytes. Checked before it goes into SQL.
pub fn validate_scram_verifier(verifier: &str) -> Result<(), PgError> {
    let refused = || PgError::Refused("the SCRAM verifier is not in SCRAM-SHA-256 format".into());
    let rest = verifier
        .strip_prefix("SCRAM-SHA-256$")
        .ok_or_else(refused)?;
    let (iter_salt, keys) = rest.split_once('$').ok_or_else(refused)?;
    let (iterations, salt) = iter_salt.split_once(':').ok_or_else(refused)?;
    let (stored, server) = keys.split_once(':').ok_or_else(refused)?;
    let iterations: u32 = iterations.parse().map_err(|_| refused())?;
    if !(4096..=1_000_000).contains(&iterations) {
        return Err(refused());
    }
    let b64 = |text: &str, decoded_len: usize| {
        text.len() == base64_len(decoded_len)
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    };
    if !(salt.len() >= 16 && b64(salt, salt.len() * 3 / 4)) || !b64(stored, 32) || !b64(server, 32)
    {
        return Err(refused());
    }
    Ok(())
}

/// revision 3.1: the certificate's public key (SPKI, DER) hashes to `server_key` in the signed
/// block. The pin is what the tenant's client checks; the Agent refuses to start otherwise. The
/// private key's match with the certificate is checked separately (not yet: needs a signing crate).
pub fn check_server_pin(cert_pem: &[u8], server_key: &[u8]) -> Result<(), PgError> {
    use sha2::{Digest, Sha256};
    let refused = |why: &str| {
        PgError::Refused(format!(
            "the server certificate does not start the database: {why}"
        ))
    };
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem).map_err(|_| refused("not PEM"))?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(&pem.contents).map_err(|_| refused("not X.509"))?;
    let spki = cert.public_key().raw;
    let digest = Sha256::digest(spki);
    if server_key.len() != 32 || digest.as_slice() != server_key {
        return Err(refused(
            "its public key does not hash to server_key in the signed block",
        ));
    }
    Ok(())
}

/// The customer's workload id as it goes in the database's name: a lower-case hyphenated UUID, the only form
/// `tenantctl database create` puts in a certificate.
pub fn database_name_id(workload_id: &str) -> Result<Uuid, PgError> {
    Uuid::parse_str(workload_id)
        .ok()
        .filter(|id| id.hyphenated().to_string() == workload_id)
        .ok_or_else(|| {
            PgError::Refused("a database's workload id must be a lower-case UUID".into())
        })
}

/// The database's name on its tenant network.
pub fn database_dns_name(id: Uuid) -> String {
    format!("{id}.{}", agent_executor::DATABASE_ALIAS_SUFFIX)
}

/// The server certificate is for exactly the name the database gets: with any other, every client that checks
/// the name (`verify-full`, the only documented mode) would be refused.
pub fn check_server_name(cert_pem: &[u8], id: Uuid) -> Result<(), PgError> {
    let refused = |why: &str| {
        PgError::Refused(format!(
            "the server certificate does not start the database: {why}"
        ))
    };
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem).map_err(|_| refused("not PEM"))?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(&pem.contents).map_err(|_| refused("not X.509"))?;
    let names = cert
        .subject_alternative_name()
        .map_err(|_| refused("its names are not read"))?;
    let expected = database_dns_name(id);
    match names
        .as_ref()
        .map(|names| names.value.general_names.as_slice())
    {
        Some([x509_parser::extensions::GeneralName::DNSName(name)]) if *name == expected => Ok(()),
        _ => Err(refused(
            "its name is not the database's, <workload id>.pgdb.openinfra.internal",
        )),
    }
}

/// revision 3.2: the private key matches the certificate. The check uses the same provider the
/// Agent's TLS uses. "Unknown" (the key type cannot say what its public key is) is a refusal, never a match.
pub fn check_server_key_pair(cert_pem: &[u8], key_pem: &[u8]) -> Result<(), PgError> {
    // DL10: a size cap and exactly one PEM block each, with no trailing data.
    const MAX_PEM: usize = 16 * 1024;
    if cert_pem.len() > MAX_PEM || key_pem.len() > MAX_PEM {
        return Err(PgError::Refused(
            "a server secret is over the size cap".into(),
        ));
    }
    for pem in [cert_pem, key_pem] {
        let text = std::str::from_utf8(pem)
            .map_err(|_| PgError::Refused("a server secret is not PEM text".into()))?;
        if text.matches("-----BEGIN ").count() != 1 {
            return Err(PgError::Refused(
                "each server secret must hold exactly one PEM block".into(),
            ));
        }
    }
    let refused =
        |why: &str| PgError::Refused(format!("the server key does not start the database: {why}"));
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut &cert_pem[..])
            .collect::<Result<_, _>>()
            .map_err(|_| refused("the certificate is not PEM"))?;
    if certs.is_empty() {
        return Err(refused("no certificate"));
    }
    let key = rustls_pemfile::private_key(&mut &key_pem[..])
        .map_err(|_| refused("the key is not PEM"))?
        .ok_or_else(|| refused("no private key"))?;
    let provider = agent_tls::openinfra_crypto_provider();
    // DL1: Ed25519 only, by the algorithm the key reports, never by what the TLS library accepts.
    let signing = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|_| refused("the key does not load"))?;
    if signing.algorithm() != rustls::SignatureAlgorithm::ED25519 {
        return Err(refused("the key is not Ed25519"));
    }
    let certified = rustls::sign::CertifiedKey::from_der(certs, key, &provider)
        .map_err(|_| refused("the key does not load or does not match the certificate"))?;
    match certified.keys_match() {
        Ok(()) => Ok(()),
        Err(_) => Err(refused(
            "the key does not match the certificate, or cannot be checked",
        )),
    }
}

/// (owner's decision, 22 Dec): retained database volumes may use at most a share of the provider's
/// disk. When the total is over the share, the retained volumes with the earliest deadline go first, one by
/// one, until the total is within it. Live databases are never in this list. Returns the volume ids to erase.
pub fn volumes_to_erase_for_share(
    retained: &[(String, i64, u64)],
    share_bytes: u64,
) -> Vec<String> {
    let mut total: u64 = retained.iter().map(|(_, _, bytes)| *bytes).sum();
    let mut order: Vec<&(String, i64, u64)> = retained.iter().collect();
    order.sort_by_key(|(id, deadline, _)| (*deadline, id.clone()));
    let mut erase = Vec::new();
    for (id, _, bytes) in order {
        if total <= share_bytes {
            break;
        }
        total -= bytes;
        erase.push(id.clone());
    }
    erase
}

/// The PostgreSQL major version the image is pinned to ( revision 4, section 5).
pub const PG_MAJOR: &str = "18";

/// What a start of the database's container does with its data directory ( revision 4, section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartMode {
    /// The data directory does not exist yet: the entrypoint runs init, with the init script mounted.
    FirstStart,
    /// The data directory exists and belongs to this lease and major version: init never runs again.
    Restart,
}

/// What the Agent knows about the data directory before a start.
pub struct DataDirFacts<'a> {
    /// Whether the data directory exists on the volume.
    pub present: bool,
    /// The contents of the data directory's PG_VERSION file, if there is one.
    pub pg_version: Option<&'a str>,
    /// The lease the Agent recorded for this database's volume.
    pub recorded_lease: Option<&'a str>,
    /// The lease of the spec being started.
    pub spec_lease: &'a str,
    /// The lease the Agent wrote into the completion marker, written only after init has fully succeeded
    /// ( revision 4, section 5). `None` means the first start never completed.
    pub completion_marker: Option<&'a str>,
}

/// Decides the start mode from the data directory (section 6). A directory from another major version,
/// or one recorded for another lease, is refused: it is never started, and never initialised over.
pub fn start_mode(facts: &DataDirFacts) -> Result<StartMode, PgError> {
    if !facts.present {
        return Ok(StartMode::FirstStart);
    }
    match facts.pg_version.map(str::trim) {
        Some(version) if version == PG_MAJOR => {}
        Some(other) => {
            return Err(PgError::Refused(format!(
                "the data directory is PostgreSQL major {other}, not {PG_MAJOR}; it is not started"
            )))
        }
        None => {
            return Err(PgError::Refused(
                "the data directory has no version file; it is not started or initialised over"
                    .into(),
            ))
        }
    }
    // A directory whose first start never completed (the version file comes early in init) is not served.
    match facts.completion_marker {
        Some(lease) if lease == facts.spec_lease => {}
        Some(_) => {
            return Err(PgError::Refused(
                "the completion marker names another lease; the data directory is not started"
                    .into(),
            ))
        }
        None => return Err(PgError::Refused(
            "the first start never completed (no completion marker); the database is not served"
                .into(),
        )),
    }
    match facts.recorded_lease {
        Some(lease) if lease == facts.spec_lease => Ok(StartMode::Restart),
        _ => Err(PgError::Refused(
            "the data directory is recorded for another lease; it is not started".into(),
        )),
    }
}

/// What the Agent does with a data directory whose first start never completed (section 5 of revision 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterruptedAction {
    /// The tenant never had the port: the directory may be wiped and the first start run again.
    WipeAndRestart,
    /// The tenant may have reached the port: keep the data and refuse to serve it.
    KeepAndRefuse,
}

/// Wiping an interrupted first start is allowed only when the tenant never had the port (section 5).
pub fn interrupted_action(port_opened_to_tenant: bool) -> InterruptedAction {
    if port_opened_to_tenant {
        InterruptedAction::KeepAndRefuse
    } else {
        InterruptedAction::WipeAndRestart
    }
}

/// Whether the init script is mounted for a start: only on a first start, so a restart never runs init (section 6).
pub fn init_script_mounted(mode: StartMode) -> bool {
    mode == StartMode::FirstStart
}

/// Length of the padded base64 text of `bytes` bytes.
fn base64_len(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

#[derive(Debug, Error)]
pub enum PgError {
    /// The same spec for the same lease was already placed: nothing new is created.
    #[error("the same spec for this lease was already placed; nothing new was created")]
    AlreadyPlaced,
    #[error("refused: {0}")]
    Refused(String),
    #[error("write fence refused the start: {0:?}")]
    Fenced(Refusal),
    #[error("container engine: {0}")]
    Engine(#[from] ExecutorError),
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
    /// The setup run exited with a status other than 0. Display carries the status only; the masked tail of
    /// its output is in the Debug form, which the test output prints, never the provider's message.
    #[error("the database setup exited with status {code}: nothing is served")]
    SetupExited { code: i64, tail: String },
}

/// The masked, shortened output of a setup run: lines that could hold a secret are replaced, and each line
/// and the whole are cut, so a provider's logs never carry a secret or an unbounded text.
pub(crate) fn masked_tail(output: &str) -> String {
    // Words that always end what is shown: a value can follow them anywhere, paths included.
    const ALWAYS: [&str; 4] = ["password", "passwd", "token", "scram"];
    let lines: Vec<String> = output
        .lines()
        .map(|line| {
            // Lower-casing ASCII keeps every byte position, so a found position indexes the original line.
            let lower = line.to_ascii_lowercase();
            let mut cut: Option<usize> = ALWAYS
                .iter()
                .filter_map(|word| lower.find(word).map(|at| at + word.len()))
                .min();
            // "secret" is a value's label only when it is set as "secret=" or "secret:", so a path such as
            // a secrets folder stays readable.
            let mut from = 0;
            while let Some(found) = lower[from..].find("secret") {
                let at = from + found + "secret".len();
                let rest = lower[at..].trim_start();
                if rest.starts_with('=') || rest.starts_with(':') {
                    cut = Some(cut.map_or(at, |c| c.min(at)));
                    break;
                }
                from = at;
            }
            let shown = match cut {
                Some(end) => format!("{} [value masked]", &line[..end]),
                None => line.to_string(),
            };
            shown.chars().take(240).collect()
        })
        .collect();
    let start = lines.len().saturating_sub(60);
    lines[start..].join("\n")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgSpec {
    pub workload_id: Uuid,
    /// Must be `<repository>@sha256:<64 hex>`. A tag is refused.
    pub image: String,
    pub volume_name: String,
    pub memory_bytes: i64,
    pub nano_cpus: i64,
    pub pids_limit: i64,
    /// ADR-079: sizes of the container layer and of each volume. Required.
    pub disk_limits: agent_executor::DiskQuota,
    pub username: String,
    pub database: String,
    /// The customer's own workload id, which names the database on its network (`workload_id` above is the Agent's
    /// key, made from the tenant and the lease: the customer never sees it). `None`: no name.
    pub name_id: Option<Uuid>,
}

/// Handle to a provisioned instance: the container id and the secret directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgInstance {
    pub container_id: String,
    pub workload_id: Uuid,
    /// The data volume the container mounts. The start passes it through the
    /// snapshot gate, so a pass that reads the database's data holds its start.
    pub volume_name: String,
    /// Served again from a volume that was there before. It may hold a customer's data from an earlier run, and its
    /// new container has not started: a withdraw would take it for a database that never ran and wipe the
    /// volume, so a delivery that recovers a database never withdraws it.
    pub recovered: bool,
}

/// The key a database's record, secret directory and backup are named by: the prefix
/// `pgdb-` and the database's UUID. A tenant's workload id is always a plain UUID, so the two spaces
/// cannot meet.
pub fn database_secret_key(workload: Uuid) -> String {
    format!("pgdb-{workload}")
}

/// The time limit of the one-shot setup run (design revision 2).
pub const SETUP_TIME_LIMIT: std::time::Duration = std::time::Duration::from_secs(300);

/// Runs a one-shot setup container to its end and removes it. Exit status 0 is the only success: a run
/// that exits otherwise, or outlives `limit` (it is then stopped), is refused. The volume is mounted for the run.
/// The refusal of a setup run that could not be confirmed stopped. It may still write to its volume.
pub(crate) const UNCONFIRMED_SETUP: &str =
    "the database setup could not be confirmed stopped: the volume is not touched";

/// Whether a failed placement must keep its volume: a setup that may still be running is never cleaned up.
pub(crate) fn keeps_volume(error: &PgError) -> bool {
    matches!(error, PgError::Refused(text) if text == UNCONFIRMED_SETUP)
}

pub async fn run_setup(
    engine: &dyn ContainerEngine,
    setup: &ContainerSpec,
    volume: &str,
    limit: std::time::Duration,
) -> Result<(), PgError> {
    let setup_id = engine.create(setup).await?;
    let status = async {
        engine
            .start(&setup_id, agent_core::gate::StartMounts::Volumes(&[volume]))
            .await?;
        engine.wait_exit(&setup_id, limit).await
    }
    .await;
    if matches!(status, Ok(None)) {
        // a run that outlived its limit may still write to the volume. Stop it, then confirm it is
        // not running before the volume is touched by anything else.
        let _ = engine.stop(&setup_id).await;
        let mut confirmed = false;
        for _ in 0..30 {
            match engine.inspect(&setup_id).await {
                Ok(observed) if !observed.running => {
                    confirmed = true;
                    break;
                }
                _ => tokio::time::sleep(std::time::Duration::from_secs(1)).await,
            }
        }
        if !confirmed {
            return Err(PgError::Refused(UNCONFIRMED_SETUP.into()));
        }
    }
    // The output is read before the container is removed, and only for a run that failed.
    let failure = match &status {
        Ok(Some(code)) if *code != 0 => Some((
            *code,
            format!(
                "run as {}\n{}",
                setup.user.as_deref().unwrap_or("the image's default user"),
                engine
                    .log_tail(&setup_id, 40)
                    .await
                    .unwrap_or_else(|error| format!("(logs unavailable: {error})")),
            ),
        )),
        _ => None,
    };
    // a removal that fails is not hidden: nothing else touches the volume while the run may exist.
    engine.remove(&setup_id).await?;
    if let Some((code, output)) = failure {
        let listing = setup_listing(engine, setup, volume).await;
        return Err(PgError::SetupExited {
            code,
            tail: format!("{listing}\n{}", masked_tail(&output)),
        });
    }
    match status {
        Ok(Some(0)) => Ok(()),
        Ok(Some(_)) => Err(PgError::Refused(
            "the database setup exited without success: nothing is served".into(),
        )),
        Ok(None) => Err(PgError::Refused(
            "the database setup outlived its time limit: nothing is served".into(),
        )),
        Err(error) => Err(error.into()),
    }
}

/// The owner, group and mode of the setup's secret and init files, and the user it runs as, read inside a
/// container with the same mounts and user. Only names and modes are listed, never file contents.
async fn setup_listing(
    engine: &dyn ContainerEngine,
    setup: &ContainerSpec,
    volume: &str,
) -> String {
    let mut diag = setup.clone();
    diag.name = format!(
        "openinfra-pgdiag-{}",
        setup.name.trim_start_matches("openinfra-pgsetup-")
    );
    diag.cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        "id; stat -c '%n %U:%G %a' /run/openinfra/secrets/* /docker-entrypoint-initdb.d/* /var/lib/postgresql 2>&1; exit 0"
            .to_string(),
    ];
    let Ok(id) = engine.create(&diag).await else {
        return "(file listing unavailable: the diagnostic container was not created)".to_string();
    };
    let mut out = String::new();
    if engine
        .start(&id, agent_core::gate::StartMounts::Volumes(&[volume]))
        .await
        .is_ok()
    {
        let _ = engine
            .wait_exit(&id, std::time::Duration::from_secs(30))
            .await;
        out = engine
            .log_tail(&id, 80)
            .await
            .unwrap_or_else(|error| format!("(listing unavailable: {error})"));
    }
    let _ = engine.remove(&id).await;
    out
}

/// The Agent's record of a setup: begun before the setup run, completed after the marker is on
/// disk. The expected marker bytes are the genesis and the lease. `NoMarks` is for a create with no local state.
pub trait SetupMarks: Sync {
    fn begin(&self) -> Result<(), PgError>;
    fn expected_marker(&self) -> Vec<u8>;
    fn complete(&self) -> Result<(), PgError>;
}

/// No record is kept: the create path with no local state (tests, and callers that keep their own).
pub struct NoMarks;

impl SetupMarks for NoMarks {
    fn begin(&self) -> Result<(), PgError> {
        Ok(())
    }
    fn expected_marker(&self) -> Vec<u8> {
        // Sixty-four zero bytes: the marker of no genesis and no lease. Production never uses NoMarks.
        vec![0u8; 64]
    }
    fn complete(&self) -> Result<(), PgError> {
        Ok(())
    }
}

/// What a database holds once its volume exists and before its setup run: nothing is started.
pub struct PreparedDatabase {
    pub setup: ContainerSpec,
    pub serving: ContainerSpec,
    pub volume_name: String,
    pub workload_id: Uuid,
}

/// The user a database container runs as, from the image's postgres user read by its numeric ids. Its
/// entrypoint then skips the root-only steps, so no container needs a capability. Root is refused.
pub(crate) fn run_as(ids: Option<(u32, u32)>) -> Result<String, PgError> {
    match ids {
        Some((0, _)) | Some((_, 0)) => Err(PgError::Refused(
            "the image's postgres user is root: nothing is created".into(),
        )),
        Some((uid, gid)) => Ok(format!("{uid}:{gid}")),
        None => Err(PgError::Refused(
            "the image has no postgres user: nothing is created".into(),
        )),
    }
}

/// The run-as user of an image's postgres user, read by both ids. A missing id refuses.
pub(crate) async fn database_run_as(
    engine: &dyn ContainerEngine,
    image: &str,
) -> Result<String, PgError> {
    let uid = engine.image_user_uid(image, DATABASE_SERVER_USER).await?;
    let gid = engine.image_user_gid(image, DATABASE_SERVER_USER).await?;
    run_as(uid.zip(gid))
}

/// Runs the setup of a prepared database. The init folder is erased whatever the outcome.
pub async fn run_prepared_setup(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    prepared: &PreparedDatabase,
) -> Result<(), PgError> {
    let run = run_setup(
        engine,
        &prepared.setup,
        &prepared.volume_name,
        SETUP_TIME_LIMIT,
    )
    .await;
    let _ = store.erase(&database_init_secret_key(prepared.workload_id));
    run
}

/// Provisions a database with the operation lock released for its setup run; see
/// `create_database_stepped`.
#[allow(clippy::too_many_arguments)]
pub async fn provision_with_material_stepped<'a>(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    spec: &PgSpec,
    password: &str,
    placement: &Placement,
    material: &[SecretFile],
    lock: Option<&'a tokio::sync::Mutex<()>>,
    guard: &mut Option<tokio::sync::MutexGuard<'a, ()>>,
    recheck: &(dyn Fn() -> Result<(), PgError> + Sync),
    marks: &dyn SetupMarks,
) -> Result<PgInstance, PgError> {
    validate_image(&spec.image)?;
    validate_ident("username", &spec.username)?;
    validate_ident("database", &spec.database)?;
    create_database_stepped(
        engine, store, spec, password, placement, material, lock, guard, recheck, marks,
    )
    .await
}

/// Creates the serving container of a database whose setup has completed; nothing else is started.
pub async fn finish_prepared(
    engine: &dyn ContainerEngine,
    prepared: &PreparedDatabase,
) -> Result<String, PgError> {
    Ok(engine.create(&prepared.serving).await?)
}

/// The one-shot setup run of a database: the image's own `docker-enforce-initdb.sh` with the server's
/// arguments, no network, no published port, restart never. It exits 0 only once the init has finished.
fn setup_container_spec(
    spec: &PgSpec,
    secrets_dir: std::path::PathBuf,
    init_dir: std::path::PathBuf,
    network: &TenantNetwork,
    run_as: &str,
) -> ContainerSpec {
    let mut setup = container_spec(spec, secrets_dir, network, run_as);
    setup.name = format!("openinfra-pgsetup-{}", spec.workload_id);
    setup.network = None;
    // The setup run has no network, so it has no name either.
    setup.network_alias = None;
    setup.isolated = true;
    setup.init_dir = Some(init_dir);
    let mut cmd = vec!["docker-enforce-initdb.sh".to_string()];
    cmd.extend(server_command());
    setup.cmd = cmd;
    setup
}

/// The key of a database's expected-marker folder, used by its marker helper only.
pub fn database_marker_secret_key(workload: Uuid) -> String {
    format!("pgdb-marker-{workload}")
}

/// The key the init folder of a database is named by (design point 1): its own secret
/// directory, so it is erased with the database's other files and never mixed into them.
pub fn database_init_secret_key(workload: Uuid) -> String {
    format!("pgdb-init-{workload}")
}

/// Checks the image is pinned by digest.
pub fn validate_image(image: &str) -> Result<(), PgError> {
    let Some((repo, digest)) = image.split_once("@sha256:") else {
        return Err(PgError::Refused(
            "image must be pinned by sha256 digest".into(),
        ));
    };
    if repo.is_empty() || digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PgError::Refused(
            "image digest must be 64 hex characters".into(),
        ));
    }
    Ok(())
}

/// Accepts plain SQL identifiers only (no quoting, no injection surface).
fn validate_ident(kind: &str, value: &str) -> Result<(), PgError> {
    let ok = !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_lowercase() || b == b'_' || (i > 0 && b.is_ascii_digit()));
    if ok {
        Ok(())
    } else {
        Err(PgError::Refused(format!(
            "{kind} must be a lowercase SQL identifier"
        )))
    }
}

/// Random 32-byte password, hex-encoded. Generated here, stored only in the secret store.
pub fn generate_password() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Builds the container spec. The password is never in `env`; only its file path is.
pub fn container_spec(
    spec: &PgSpec,
    secrets_dir: std::path::PathBuf,
    network: &TenantNetwork,
    run_as: &str,
) -> ContainerSpec {
    let mut labels = HashMap::new();
    labels.insert("openinfra.kind".to_string(), "managed-postgres".to_string());
    let workload_label = database_secret_key(spec.workload_id);
    labels.insert("openinfra.workload".to_string(), workload_label.clone());
    // ADR-058 (DP16): the database's name on its own tenant network is the one in the customer's certificate
    // (tenantdbkeys): the customer's workload id and the suffix. Its label tells the create check which one.
    if let Some(id) = spec.name_id {
        labels.insert(
            agent_executor::DATABASE_NAME_LABEL.to_string(),
            id.to_string(),
        );
    }
    ContainerSpec {
        network_alias: spec.name_id.map(database_dns_name),
        // The tenant's own network, from `ContainerEngine::ensure_tenant_network` (ADR-079 §6).
        network: Some(network.clone()),
        name: format!("openinfra-pg-{}", spec.workload_id),
        image: spec.image.clone(),
        labels,
        memory_bytes: spec.memory_bytes,
        nano_cpus: spec.nano_cpus,
        pids_limit: spec.pids_limit,
        egress_mbps: 0,
        volume_mounts: vec![VolumeMount {
            volume_name: spec.volume_name.clone(),
            mount_path: DATA_DIR.to_string(),
            read_only: false,
        }],
        security_group_rules: None,
        secrets_dir: Some(secrets_dir),
        // Set by `create_database` only: the init folder is mounted on the first start.
        init_dir: None,
        isolated: false,
        gpu_device_ids: Vec::new(),
        env: vec![
            format!("{PASSWORD_FILE_ENV}={SECRETS_MOUNT_PATH}/{PASSWORD_SECRET_NAME}"),
            // The entrypoint's own superuser is the Agent's fixed internal name, never the tenant's role
            //: the tenant's role is created by the init script, without superuser rights.
            format!("POSTGRES_USER={ADMIN_USER}"),
            "POSTGRES_DB=postgres".to_string(),
            format!("PGDATA={PGDATA}"),
        ],
        cmd: server_command(),
        disk_quota: Some(spec.disk_limits),
        user: Some(run_as.to_string()),
    }
}

/// Where a database runs (ADR-079 §6): the grant for its tenant. A grant exists only when the
/// executor allows the tenant's own network (`TenantNetworkPolicy::grant`), so a placement cannot
/// name the shared network or an account the Agent refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    grant: TenantNetworkGrant,
}

impl Placement {
    /// The placement of a database for a verified tenant, through the executor's own policy
    /// (`DockerExecutor::tenant_policy`). Refused when the policy grants no network to that
    /// tenant. The tenant is the one the verified lease names, so the network is that tenant's.
    pub fn for_verified_tenant(
        policy: &TenantNetworkPolicy,
        tenant: TenantAccount,
    ) -> Result<Self, PgError> {
        policy
            .grant(Some(tenant))
            .map(|grant| Self { grant })
            .ok_or_else(|| {
                PgError::Refused(
                    "a database needs its tenant's own network: executor.tenant_networks is off, or the account is denied (ADR-079 §6)"
                        .into(),
                )
            })
    }

    /// The tenant this placement is for.
    pub fn tenant(&self) -> TenantAccount {
        self.grant.tenant()
    }
}

/// Provision: validate, check the placement, store the password as a secret, ensure the volume,
/// attach the tenant's network and create the container. The container is not started here.
/// Nothing is written or created on refusal.
pub async fn provision(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    spec: &PgSpec,
    password: &str,
    placement: &Placement,
) -> Result<PgInstance, PgError> {
    provision_with_material(engine, store, spec, password, placement, &[]).await
}

/// `provision` with the tenant's own files: the server certificate, its key and the SCRAM verifier, from
/// the sealed spec. Exactly those three names are taken, each once; the key is 0400 and owned by the
/// user the image's server runs as, read from the image.
pub async fn provision_with_material(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    spec: &PgSpec,
    password: &str,
    placement: &Placement,
    material: &[SecretFile],
) -> Result<PgInstance, PgError> {
    validate_image(&spec.image)?;
    validate_ident("username", &spec.username)?;
    validate_ident("database", &spec.database)?;
    create_database(engine, store, spec, password, placement, material).await
}

/// The image's user that runs the database server; the key files are owned by it.
pub const DATABASE_SERVER_USER: &str = "postgres";

/// The tenant's files, checked: exactly the three database names, each once, nothing else.
fn database_material(material: &[SecretFile]) -> Result<Vec<SecretFile>, PgError> {
    const NAMES: [&str; 3] = [SERVER_CERT_NAME, SERVER_KEY_NAME, SCRAM_VERIFIER_NAME];
    if let Some(other) = material.iter().find(|s| !NAMES.contains(&s.name.as_str())) {
        return Err(PgError::Refused(format!(
            "the spec's secret {:?} is not a database file: nothing is created",
            other.name
        )));
    }
    for name in NAMES {
        if material.iter().filter(|s| s.name == name).count() != 1 {
            return Err(PgError::Refused(format!(
                "the spec must carry exactly one {name:?}: nothing is created"
            )));
        }
    }
    Ok(material
        .iter()
        .map(|s| SecretFile {
            name: s.name.clone(),
            value: s.value.clone(),
        })
        .collect())
}

/// The container step of `provision`.
async fn create_database(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    spec: &PgSpec,
    password: &str,
    placement: &Placement,
    material: &[SecretFile],
) -> Result<PgInstance, PgError> {
    let mut no_lock = None;
    create_database_stepped(
        engine,
        store,
        spec,
        password,
        placement,
        material,
        None,
        &mut no_lock,
        &|| Ok(()),
        &NoMarks,
    )
    .await
}

/// The create step, with the operation lock released for the setup run. `guard` holds the caller's lock
/// when the call starts; it is dropped before the setup and taken again after it, and `recheck` then reads the
/// state under the lock. Without a lock, both are no-ops.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_database_stepped<'a>(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    spec: &PgSpec,
    password: &str,
    placement: &Placement,
    material: &[SecretFile],
    lock: Option<&'a tokio::sync::Mutex<()>>,
    guard: &mut Option<tokio::sync::MutexGuard<'a, ()>>,
    recheck: &(dyn Fn() -> Result<(), PgError> + Sync),
    marks: &dyn SetupMarks,
) -> Result<PgInstance, PgError> {
    if password.is_empty() {
        return Err(PgError::Refused("an empty password is refused".into()));
    }
    if spec.disk_limits.container_bytes <= 0 || spec.disk_limits.volume_bytes <= 0 {
        return Err(PgError::Refused("disk limits must be positive".into()));
    }
    // ADR-079: the same checks as a workload deploy, before anything is written.
    engine.verify_isolation().await?;
    engine.verify_disk_quota().await?;
    // the owner of the server key is the user the image's server runs as, read from the image. An
    // image without that user is refused; the owner is never assumed.
    let server_uid = engine
        .image_user_uid(&spec.image, DATABASE_SERVER_USER)
        .await?
        .ok_or_else(|| {
            PgError::Refused("the image has no postgres user: nothing is created".into())
        })?;
    let run_as = database_run_as(engine, &spec.image).await?;
    let tenant_files = database_material(material)?;
    let network = engine.ensure_tenant_network(&placement.grant).await?;
    // the access file names the subnet Docker gave the tenant's network, read back from the network.
    let subnet = engine.tenant_network_subnet(&network).await?;
    // ADR-058 amendment 4: the CA lives on the Agent's own mount, under its own key. The
    // database's mount receives only the CA certificate, for `ssl_ca_file`.
    let ca_cert = ca::ensure_ca_on_mount(
        store,
        &ca::database_ca_secret_key(spec.workload_id),
        time::OffsetDateTime::now_utc(),
    )?;
    let mut secrets = vec![
        SecretFile {
            name: PASSWORD_SECRET_NAME.to_string(),
            value: password.as_bytes().to_vec(),
        },
        SecretFile {
            name: rules::DATABASE_CA_NAME.to_string(),
            value: ca_cert.into_bytes(),
        },
    ];
    secrets.extend(tenant_files);
    // the access file is written at create, as the start check requires it. Without it no database
    // starts, so it is part of what create makes.
    secrets.push(SecretFile {
        name: HBA_FILE_NAME.to_string(),
        value: rules::hba_conf(&spec.database, &spec.username, &subnet)?.into_bytes(),
    });
    //: the init script holds the tenant's verifier, never the password. It is
    // written here, mounted read-only on the first start only, and erased once the start is recorded.
    let verifier = material
        .iter()
        .find(|s| s.name == SCRAM_VERIFIER_NAME)
        .map(|s| String::from_utf8_lossy(&s.value).into_owned())
        .ok_or_else(|| PgError::Refused("the spec must carry the scram verifier".into()))?;
    let init_sql = rules::init_sql(&spec.database, &spec.username, &verifier)?;
    let secrets_dir = store
        .materialize_with(
            &database_secret_key(spec.workload_id),
            &secrets,
            &[(
                SERVER_KEY_NAME,
                agent_executor::secret_store::FileMode {
                    mode: 0o400,
                    owner: Some(server_uid),
                },
            )],
        )
        .map_err(PgError::Engine)?;
    let init_dir = store
        .materialize_with(
            &database_init_secret_key(spec.workload_id),
            &[SecretFile {
                name: rules::INIT_FILE_NAME.to_string(),
                value: init_sql.into_bytes(),
            }],
            &[(
                rules::INIT_FILE_NAME,
                agent_executor::secret_store::FileMode {
                    mode: 0o400,
                    owner: Some(server_uid),
                },
            )],
        )
        .map_err(PgError::Engine)?;
    let prepared = PreparedDatabase {
        setup: setup_container_spec(spec, secrets_dir.clone(), init_dir, &network, &run_as),
        serving: container_spec(spec, secrets_dir, &network, &run_as),
        volume_name: spec.volume_name.clone(),
        workload_id: spec.workload_id,
    };
    let outcome: Result<String, PgError> = async {
        // the record says "started" before the volume exists: a stop between the two leaves a volume that a
        // record names, never one that is kept for good because nobody can say what it holds.
        marks.begin()?;
        engine
            .ensure_volume(&spec.volume_name, Some(spec.disk_limits.volume_bytes))
            .await?;
        // a setup run can take its whole time limit; the operation lock is not held for it.
        *guard = None;
        let run = run_prepared_setup(engine, store, &prepared).await;
        // back under the lock, the state is read again before the serving container is made.
        if let Some(lock) = lock {
            *guard = Some(lock.lock().await);
        }
        run?;
        recheck()?;
        // the marker goes on the volume, then the record says "complete". Only then is anything served.
        let expected = marker::expected_bytes_for(&marks.expected_marker());
        let expected_dir = store
            .materialize_with(
                &database_marker_secret_key(spec.workload_id),
                &[SecretFile {
                    name: marker::EXPECTED_NAME.to_string(),
                    value: expected,
                }],
                &[],
            )
            .map_err(PgError::Engine)?;
        let write = marker::write_spec(
            &spec.image,
            &spec.volume_name,
            expected_dir,
            &format!("openinfra-pgmarker-{}", spec.workload_id),
            &run_as,
            spec.disk_limits,
        );
        let written = marker::write(engine, &write, &spec.volume_name).await;
        let _ = store.erase(&database_marker_secret_key(spec.workload_id));
        if !written? {
            return Err(PgError::Refused(
                "the completion marker was not written: nothing is served".into(),
            ));
        }
        marks.complete()?;
        finish_prepared(engine, &prepared).await
    }
    .await;
    match outcome {
        Ok(container_id) => Ok(PgInstance {
            container_id,
            workload_id: spec.workload_id,
            volume_name: spec.volume_name.clone(),
            recovered: false,
        }),
        Err(error) => {
            // A failed provision leaves no secret on disk: the container never existed.
            let _ = store.erase(&database_secret_key(spec.workload_id));
            let _ = store.erase(&database_init_secret_key(spec.workload_id));
            let _ = store.erase(&ca::database_ca_secret_key(spec.workload_id));
            Err(error)
        }
    }
}

/// Starts a database after the write fence allows it: the access check, then the start.
pub async fn start(
    engine: &dyn ContainerEngine,
    store: &agent_executor::SecretStore,
    fence: &EpochFence<String>,
    instance: &PgInstance,
    now_ms: u64,
) -> Result<(), PgError> {
    fence.check_write(now_ms).map_err(PgError::Fenced)?;
    let proof = prepare_start(
        engine,
        store,
        &database_secret_key(instance.workload_id),
        &instance.container_id,
    )
    .await?;
    start_checked(
        engine,
        proof,
        agent_core::gate::StartMounts::Volumes(&[instance.volume_name.as_str()]),
    )
    .await
}

/// Clean stop: stop the container, remove it, erase its secret files. The
/// data volume stays, so a later start resumes the same data.
pub async fn stop(
    engine: &dyn ContainerEngine,
    store: &SecretStore,
    instance: &PgInstance,
) -> Result<(), PgError> {
    engine.stop(&instance.container_id).await?;
    engine.remove(&instance.container_id).await?;
    store
        .erase(&database_secret_key(instance.workload_id))
        .map_err(PgError::Engine)?;
    store
        .erase(&database_init_secret_key(instance.workload_id))
        .map_err(PgError::Engine)?;
    // the CA key leaves the memory mount with the container; a start makes a new CA.
    store
        .erase(&ca::database_ca_secret_key(instance.workload_id))
        .map_err(PgError::Engine)?;
    Ok(())
}

/// Stub: backup needs the snapshot format of ADR-057 and the object store (#58).
pub async fn backup(_instance: &PgInstance) -> Result<(), PgError> {
    Err(PgError::NotImplemented(
        "backup waits for ADR-057 snapshots and the object store",
    ))
}

pub mod backup;
pub mod caller;
pub mod epoch_source;
pub mod first_start;
pub mod marker;
pub mod rotate;
pub mod rules;
pub mod setup_cleanup;
mod start_gate;
pub mod started;
pub mod volumes;
/// The access file, the init SQL and the server command live only in `rules` (the reviewed copy, ADR-058 amendment 4).
pub use rules::{check_start_files, hba_conf, init_sql, server_command, INIT_FILE_NAME};
pub use start_gate::{prepare_start, start_checked, AccessChecked};

pub mod ca;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod access_tests {
    use super::*;

    #[test]
    fn the_access_file_lets_only_the_tenant_role_in_over_tls() {
        let conf = hba_conf("tenantdb", "tenant_app", "10.210.0.0/16").expect("hba");
        // The Agent's superuser on the local socket, with its password (peer would refuse it, 3.2).
        assert!(conf.contains("local all openinfra_admin scram-sha-256"));
        assert!(!conf.contains("peer"));
        // The tenant's line is samenet only, and the backup role takes its own certificate line (ADR-058 amendment 4).
        assert!(conf.contains("hostssl \"tenantdb\" \"tenant_app\" samenet scram-sha-256"));
        assert!(!conf.contains("0.0.0.0/0"));
        assert!(conf.contains(
            "hostssl replication \"openinfra_backup\" 10.210.0.0/16 cert clientcert=verify-full"
        ));
        assert!(!conf
            .lines()
            .any(|l| l.starts_with("host ") && !l.ends_with("reject")));
        assert!(conf
            .trim_end()
            .ends_with("host all all all reject\nlocal all all reject"));
    }

    #[test]
    fn a_name_that_is_not_a_plain_identifier_is_refused() {
        assert!(hba_conf("db;drop", "role", "10.210.0.0/16").is_err());
        assert!(hba_conf("db", "postgres x", "10.210.0.0/16").is_err());
        assert!(hba_conf("", "role", "10.210.0.0/16").is_err());
        assert!(hba_conf("1db", "role", "10.210.0.0/16").is_err());
    }

    #[test]
    fn the_server_is_started_with_the_access_file_and_tls_from_the_mount() {
        let cmd = server_command();
        assert_eq!(cmd[0], "postgres");
        assert!(cmd
            .iter()
            .any(|a| a == &format!("hba_file={SECRETS_MOUNT_PATH}/pg_hba.conf")));
        assert!(cmd.iter().any(|a| a == "ssl=on"));
    }
}

#[cfg(test)]
mod tenant_material_tests {
    use super::*;

    fn verifier() -> String {
        // 16-byte salt, two 32-byte keys, 4096 iterations (the shape PostgreSQL writes).
        format!(
            "SCRAM-SHA-256$4096:{}${}:{}",
            "c2FsdHNhbHRzYWx0c2FsdA==",
            "A".repeat(43) + "=",
            "A".repeat(43) + "="
        )
    }

    #[test]
    fn the_tenant_secret_names_are_exactly_the_three_reserved_ones() {
        assert!(check_tenant_secret_names(&[
            SERVER_CERT_NAME,
            SERVER_KEY_NAME,
            SCRAM_VERIFIER_NAME
        ])
        .is_ok());
        assert!(check_tenant_secret_names(&[SERVER_CERT_NAME, SERVER_KEY_NAME]).is_err());
        assert!(check_tenant_secret_names(&[
            SERVER_CERT_NAME,
            SERVER_KEY_NAME,
            SCRAM_VERIFIER_NAME,
            "extra"
        ])
        .is_err());
        assert!(check_tenant_secret_names(&[
            "pg_hba.conf",
            SERVER_KEY_NAME,
            SERVER_CERT_NAME,
            SCRAM_VERIFIER_NAME
        ])
        .is_err());
        assert!(check_tenant_secret_names(&[
            PASSWORD_SECRET_NAME,
            SERVER_KEY_NAME,
            SERVER_CERT_NAME,
            SCRAM_VERIFIER_NAME
        ])
        .is_err());
    }

    #[test]
    fn a_verifier_must_have_the_scram_shape() {
        assert!(validate_scram_verifier(&verifier()).is_ok());
        assert!(validate_scram_verifier("md5abc").is_err());
        assert!(validate_scram_verifier("SCRAM-SHA-256$10:c2FsdHNhbHRzYWx0c2FsdA==$A:B").is_err());
        // A quote or a space has no place in a verifier and must never reach SQL.
        assert!(validate_scram_verifier(&verifier().replace('A', "'")).is_err());
        assert!(validate_scram_verifier(&format!("{}; DROP", verifier())).is_err());
    }

    #[test]
    fn the_init_script_makes_a_plain_role_that_owns_only_its_database() {
        let sql = init_sql("tenantdb", "tenant_app", &verifier()).expect("sql");
        assert!(
            sql.contains("CREATE ROLE \"tenant_app\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE")
        );
        assert!(sql.contains("CREATE DATABASE \"tenantdb\" OWNER \"tenant_app\""));
        assert!(sql.contains("REVOKE CONNECT ON DATABASE \"tenantdb\" FROM PUBLIC"));
        assert!(init_sql("tenantdb", "postgres", &verifier()).is_err());
        assert!(init_sql("tenantdb\"; DROP", "tenant_app", &verifier()).is_err());
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    #[test]
    fn the_pin_must_be_the_sha256_of_the_certificates_public_key() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["db.test".to_string()]).expect("cert");
        let cert_pem = certified.cert.pem();
        let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).expect("pem");
        let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).expect("x509");
        use sha2::Digest;
        let pin: [u8; 32] = sha2::Sha256::digest(cert.public_key().raw).into();
        assert!(check_server_pin(cert_pem.as_bytes(), &pin).is_ok());
        let mut other = pin;
        other[0] ^= 1;
        assert!(check_server_pin(cert_pem.as_bytes(), &other).is_err());
        assert!(check_server_pin(cert_pem.as_bytes(), &pin[..31]).is_err());
        assert!(check_server_pin(b"not a certificate", &pin).is_err());
    }
}

#[cfg(test)]
mod key_pair_tests {
    use super::*;

    /// An Ed25519 self-signed certificate and its key, as PEM (DL1: the database's keys are Ed25519).
    fn ed25519_pair(name: &str) -> (String, String) {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519 key");
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).expect("params");
        let cert = params.self_signed(&key_pair).expect("cert");
        (cert.pem(), key_pair.serialize_pem())
    }

    #[test]
    fn a_key_from_another_certificate_is_refused() {
        let (cert, key) = ed25519_pair("db.test");
        let (_, other_key) = ed25519_pair("db.test");
        assert!(check_server_key_pair(cert.as_bytes(), key.as_bytes()).is_ok());
        assert!(check_server_key_pair(cert.as_bytes(), other_key.as_bytes()).is_err());
        assert!(check_server_key_pair(b"not pem", key.as_bytes()).is_err());
        assert!(check_server_key_pair(cert.as_bytes(), b"not a key").is_err());
    }

    #[test]
    fn a_p256_key_is_refused_even_when_it_matches() {
        let p256 = rcgen::generate_simple_self_signed(vec!["db.test".to_string()]).expect("p256");
        assert!(check_server_key_pair(
            p256.cert.pem().as_bytes(),
            p256.key_pair.serialize_pem().as_bytes()
        )
        .is_err());
    }

    #[test]
    fn two_pem_blocks_in_one_secret_are_refused() {
        let (cert, key) = ed25519_pair("db.test");
        let doubled = format!("{cert}{cert}");
        assert!(check_server_key_pair(doubled.as_bytes(), key.as_bytes()).is_err());
    }
}

#[cfg(test)]
mod revision_four_tests {
    use super::*;

    #[test]
    fn the_retained_share_erases_the_earliest_deadlines_first_until_within_the_share() {
        let retained = vec![
            ("late".to_string(), 300, 40),
            ("early".to_string(), 100, 40),
            ("middle".to_string(), 200, 40),
        ];
        assert_eq!(
            volumes_to_erase_for_share(&retained, 80),
            vec!["early".to_string()]
        );
        assert_eq!(
            volumes_to_erase_for_share(&retained, 0),
            vec![
                "early".to_string(),
                "middle".to_string(),
                "late".to_string()
            ]
        );
        assert!(volumes_to_erase_for_share(&retained, 120).is_empty());
    }

    #[test]
    fn the_server_is_locked_to_x25519_tls13_and_keeps_failing_statements_out_of_the_log() {
        let cmd = server_command().join(" ");
        assert!(cmd.contains("ssl_groups=X25519"));
        assert!(cmd.contains("ssl_min_protocol_version=TLSv1.3"));
        assert!(cmd.contains("log_min_error_statement=panic"));
    }

    #[test]
    fn the_superuser_is_locked_as_the_last_init_statement() {
        let verifier = format!(
            "SCRAM-SHA-256$4096:{}${}:{}",
            "c2FsdHNhbHRzYWx0c2FsdA==",
            "A".repeat(43) + "=",
            "A".repeat(43) + "="
        );
        let sql = init_sql("tenantdb", "tenant_app", &verifier).expect("sql");
        let last = sql.trim_end().lines().last().expect("a line");
        assert_eq!(last, format!("ALTER ROLE {ADMIN_USER} NOLOGIN;"));
    }
}

#[cfg(test)]
mod restart_tests {
    use super::*;

    fn facts<'a>(
        present: bool,
        version: Option<&'a str>,
        recorded: Option<&'a str>,
        spec: &'a str,
    ) -> DataDirFacts<'a> {
        DataDirFacts {
            present,
            pg_version: version,
            recorded_lease: recorded,
            spec_lease: spec,
            completion_marker: Some(spec),
        }
    }

    #[test]
    fn an_absent_data_directory_is_a_first_start_with_the_init_script() {
        let mode = start_mode(&facts(false, None, None, "lease-1")).expect("mode");
        assert_eq!(mode, StartMode::FirstStart);
        assert!(init_script_mounted(mode));
    }

    #[test]
    fn a_restart_of_the_same_lease_and_major_never_mounts_init() {
        let mode =
            start_mode(&facts(true, Some("18\n"), Some("lease-1"), "lease-1")).expect("mode");
        assert_eq!(mode, StartMode::Restart);
        assert!(!init_script_mounted(mode));
    }

    #[test]
    fn another_major_version_is_refused() {
        assert!(start_mode(&facts(true, Some("17"), Some("lease-1"), "lease-1")).is_err());
    }

    #[test]
    fn a_directory_without_a_version_file_is_refused_not_initialised_over() {
        assert!(start_mode(&facts(true, None, Some("lease-1"), "lease-1")).is_err());
    }

    #[test]
    fn a_directory_recorded_for_another_lease_is_refused() {
        assert!(start_mode(&facts(true, Some("18"), Some("lease-2"), "lease-1")).is_err());
        assert!(start_mode(&facts(true, Some("18"), None, "lease-1")).is_err());
    }

    fn unmarked<'a>(
        version: Option<&'a str>,
        recorded: Option<&'a str>,
        spec: &'a str,
    ) -> DataDirFacts<'a> {
        DataDirFacts {
            present: true,
            pg_version: version,
            recorded_lease: recorded,
            spec_lease: spec,
            completion_marker: None,
        }
    }

    #[test]
    fn an_interrupted_first_start_is_never_served() {
        // The version file is written early, so the directory looks like major 18 with no marker.
        assert!(start_mode(&unmarked(Some("18"), Some("lease-1"), "lease-1")).is_err());
    }

    #[test]
    fn a_marker_for_another_lease_is_refused() {
        let mut f = unmarked(Some("18"), Some("lease-1"), "lease-1");
        f.completion_marker = Some("lease-2");
        assert!(start_mode(&f).is_err());
    }

    #[test]
    fn an_interrupted_start_is_wiped_only_if_the_tenant_never_had_the_port() {
        assert_eq!(interrupted_action(false), InterruptedAction::WipeAndRestart);
        assert_eq!(interrupted_action(true), InterruptedAction::KeepAndRefuse);
    }
}

#[cfg(test)]
mod reserved_names_tests {
    /// the database's own names and the names the Agent reserves must be the same three.
    #[test]
    fn the_database_names_are_the_reserved_ones() {
        let mut ours = [
            super::SERVER_CERT_NAME,
            super::SERVER_KEY_NAME,
            super::SCRAM_VERIFIER_NAME,
        ];
        let mut reserved = agent_core::DATABASE_ONLY_SECRET_NAMES;
        ours.sort_unstable();
        reserved.sort_unstable();
        assert_eq!(ours, reserved);
    }

    /// the executor erases the CA folder by the same name the database uses for it.
    #[test]
    fn the_ca_folder_name_is_the_one_the_executor_erases() {
        let uuid = uuid::Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        assert_eq!(
            crate::ca::database_ca_secret_key(uuid),
            agent_core::local_state::database_ca_folder(&uuid.to_string())
        );
    }
}

#[cfg(test)]
mod setup_failure_tests {
    use super::{masked_tail, PgError};

    #[test]
    fn a_setup_failure_names_its_status_and_masks_lines_that_could_hold_a_secret() {
        let tail = masked_tail("initdb ok\nPASSWORD_FILE=/run/x\nsecond line");
        assert_eq!(tail, "initdb ok\nPASSWORD [value masked]\nsecond line");
        // A path and a reason stay readable, even when they name the secrets folder or a certificate.
        let reason =
            "FATAL:  could not load server certificate file \"/run/openinfra/secrets/server.crt\"";
        assert_eq!(masked_tail(reason), reason);
        // Every label that can carry a value hides the value, wherever it sits on the line.
        assert_eq!(masked_tail("secret: abc123"), "secret [value masked]");
        assert_eq!(masked_tail("set token xyz"), "set token [value masked]");
        assert_eq!(
            masked_tail("/run/openinfra/secrets/postgres_password: denied"),
            "/run/openinfra/secrets/postgres_password [value masked]"
        );
        assert_eq!(
            masked_tail("SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:c2VydmVy"),
            "SCRAM [value masked]"
        );
        let error = PgError::SetupExited {
            code: 3,
            tail: "a line the provider must never see".into(),
        };
        assert_eq!(
            error.to_string(),
            "the database setup exited with status 3: nothing is served"
        );
    }
}

#[cfg(test)]
mod run_as_tests {
    use super::run_as;

    #[test]
    fn a_database_runs_as_its_numeric_image_uid_and_never_as_root() {
        assert_eq!(run_as(Some((999, 999))).unwrap(), "999:999");
        assert!(run_as(Some((0, 999))).is_err(), "root is refused");
        assert!(
            run_as(None).is_err(),
            "an image with no postgres user is refused"
        );
    }
}
