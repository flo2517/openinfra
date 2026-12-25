//! Pure rules of the managed PostgreSQL instance (ADR-058, DP16 revision 4, #350).
//!
//! Nothing here touches a container, a file or the chain: every function takes its
//! inputs and returns a decision, so each rule has a unit test. The Agent's start,
//! placement and secret mount use these rules; they are not wired into a caller here.

use crate::PgError;
use agent_executor::SECRETS_MOUNT_PATH;

/// Where the official image reads its superuser password from (`*_FILE` convention).
pub const PASSWORD_FILE_ENV: &str = "POSTGRES_PASSWORD_FILE";
/// The secret name the password is stored under in the secret store.
pub const PASSWORD_SECRET_NAME: &str = "postgres_password";
/// The volume's mount point: the whole PostgreSQL 18 tree, so the data is on the quota'd, retained volume (DR6).
pub const DATA_DIR: &str = "/var/lib/postgresql";
/// The data directory, set explicitly as PGDATA: the PostgreSQL 18 image keeps its data under the mount point (DR6).
pub const PGDATA: &str = "/var/lib/postgresql/18/docker";

/// The Agent's own access file, in the secret mount (DP16 revision 3): applied at every start with
/// `-c hba_file=`, so the entrypoint's appended line is in a file nobody reads.
pub const HBA_FILE_NAME: &str = "pg_hba.conf";
/// The backup role (ADR-058 amendment 4): made at init with no password; accepted only by a client certificate.
pub const BACKUP_ROLE: &str = "openinfra_backup";
/// The database's own authority, under the secrets mount: it signs the server's and the job's certificates.
pub const DATABASE_CA_NAME: &str = "database-ca.crt";

/// Names the Agent keeps for itself: the backup role's prefix, and the access file's own words (BR1).
pub fn reserved_name(name: &str) -> bool {
    name.starts_with("openinfra_")
        || matches!(
            name,
            "all" | "replication" | "sameuser" | "samerole" | "samegroup"
        )
}
/// The tenant's server certificate and key, from the tenant's sealed secrets (DP16 revision 3).
pub const SERVER_CERT_NAME: &str = "server.crt";
pub const SERVER_KEY_NAME: &str = "server.key";

/// The entrypoint's superuser: a fixed internal name. The tenant never gets this role.
pub const ADMIN_USER: &str = "openinfra_admin";
/// The tenant's SCRAM verifier, from the tenant's sealed secrets (DP16 revision 3).
pub const SCRAM_VERIFIER_NAME: &str = "scram_verifier";

/// The one file of the init folder: the image runs `*.sql` files of its init folder on the first start.
pub const INIT_FILE_NAME: &str = "01-openinfra-init.sql";

/// The only tenant secret names a database workload may carry (DP16 revision 3). Any other name is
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
    // DR2: strict base64. The value must decode, re-encode to the same text (canonical padding, no stray '='),
    // and decode to the exact length. PostgreSQL hashes any other text as a clear password (DL16).
    use base64::Engine;
    let strict = |text: &str, min_len: usize, exact: Option<usize>| {
        match base64::engine::general_purpose::STANDARD.decode(text) {
            Ok(bytes) => {
                bytes.len() >= min_len
                    && exact.is_none_or(|n| bytes.len() == n)
                    && base64::engine::general_purpose::STANDARD.encode(&bytes) == text
            }
            Err(_) => false,
        }
    };
    if !strict(salt, 16, None) || !strict(stored, 32, Some(32)) || !strict(server, 32, Some(32)) {
        return Err(refused());
    }
    Ok(())
}

/// DP16 revision 3.1: the certificate's public key (SPKI, DER) hashes to `server_key` in the signed
/// block. The pin is what the tenant's client checks; the Agent refuses to start otherwise. The
/// private key's match with the certificate is checked separately (not yet: needs a signing crate).
/// DR5: the text is one PEM block and nothing else: whitespace may surround it, but any other text, before or
/// after the block, is refused.
fn is_only_one_pem_block(text: &str) -> bool {
    let t = text.trim();
    if !t.starts_with("-----BEGIN ") {
        return false;
    }
    let Some(end_at) = t.find("-----END ") else {
        return false;
    };
    let after_marker = &t[end_at + "-----END ".len()..];
    let Some(close) = after_marker.find("-----") else {
        return false;
    };
    let block_end = end_at + "-----END ".len() + close + "-----".len();
    t[block_end..].trim().is_empty()
}

/// DR5: the server's certificate, key and signed pin are checked together, as one decision. The pin must
/// hash the certificate's public key, and the key must be the certificate's own (DP16 sections 2 and 5).
pub fn check_server_identity(
    cert_pem: &[u8],
    key_pem: &[u8],
    server_key_pin: &[u8],
) -> Result<(), PgError> {
    check_server_pin(cert_pem, server_key_pin)?;
    check_server_key_pair(cert_pem, key_pem)
}

/// The signed `server_key` must be the SHA-256 of the server certificate's SPKI (DP16 section 2, DT3).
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

/// DP16 revision 3.2: the private key matches the certificate. The check uses the same provider the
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
        if text.matches("-----BEGIN ").count() != 1 || !is_only_one_pem_block(text) {
            return Err(PgError::Refused(
                "each server secret must hold exactly one PEM block and nothing else (DL10, DR5)"
                    .into(),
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

/// DP17 (owner's decision, 22 Dec): retained database volumes may use at most a share of the provider's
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

/// The PostgreSQL major version the image is pinned to (DP16 revision 4, section 5).
pub const PG_MAJOR: &str = "18";

/// What a start of the database's container does with its data directory (DP16 revision 4, section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartMode {
    /// The data directory does not exist yet: the entrypoint runs init, with the init script mounted.
    FirstStart,
    /// The data directory exists and belongs to this lease and major version: init never runs again.
    Restart,
}

/// What the Agent knows about the data directory before a start.
pub struct DataDirFacts<'a> {
    /// Whether PGDATA exists on the volume. The mount point always exists, so this is about PGDATA, not the mount (DT2).
    pub present: bool,
    /// The contents of the data directory's PG_VERSION file, if there is one.
    pub pg_version: Option<&'a str>,
    /// The lease the Agent recorded for this database's volume.
    pub recorded_lease: Option<&'a str>,
    /// The lease of the spec being started.
    pub spec_lease: &'a str,
    /// The lease the Agent wrote into the completion marker, written only after init has fully succeeded
    /// (DP16 revision 4, section 5). `None` means the first start never completed.
    pub completion_marker: Option<&'a str>,
}

/// Decides the start mode from the data directory (section 6). A directory from another major version,
/// or one recorded for another lease, is refused: it is never started, and never initialised over.
pub fn start_mode(facts: &DataDirFacts) -> Result<StartMode, PgError> {
    if !facts.present {
        // DR3: a record or a marker with no directory means the volume did not mount. Refuse; never
        // initialise an empty database in its place.
        if facts.recorded_lease.is_some() || facts.completion_marker.is_some() {
            return Err(PgError::Refused(
                "the data directory is missing but this database has a record or a marker; it is not initialised".into(),
            ));
        }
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

/// The init script (DP16 revision 3): creates the tenant's role with the verified SCRAM verifier, and
/// its database owned by that role. The role is not a superuser and cannot create roles or databases.
/// The identifiers are validated plain names, quoted; the verifier is validated and contains no quote.
pub fn init_sql(database: &str, role: &str, verifier: &str) -> Result<String, PgError> {
    // Reuses the identifier rule of the access file, so one check covers both.
    check_names(database, role)?;
    // The tenant's role is never the superuser, never a built-in pg_ role, never the Agent's own.
    if role == "postgres" || role.starts_with("pg_") || role == ADMIN_USER {
        return Err(PgError::Refused(
            "the tenant's role cannot be postgres, a pg_ role, or the Agent's own superuser".into(),
        ));
    }
    validate_scram_verifier(verifier)?;
    Ok(format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{verifier}';\n\
         CREATE ROLE \"{BACKUP_ROLE}\" LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;\n\
         CREATE DATABASE \"{database}\" OWNER \"{role}\";\n\
         REVOKE CONNECT ON DATABASE \"{database}\" FROM PUBLIC;\n\
         GRANT CONNECT ON DATABASE \"{database}\" TO \"{role}\";\n\
         ALTER ROLE {ADMIN_USER} NOLOGIN;\n"
    ))
}

/// The names of the tenant's database and role, as the access file and the init script need them.
fn check_names(database: &str, role: &str) -> Result<(), PgError> {
    // Plain lower-case identifiers only (DR1): quoted in the file, so no keyword in the access file
    // ("all", "replication", "sameuser", "samerole") can change its meaning.
    let identifier = |name: &str| {
        !name.is_empty()
            && name.len() <= 63
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    if reserved_name(database) || reserved_name(role) {
        return Err(PgError::Refused(
            "names that start with openinfra_ or are access-file words are reserved (ADR-058 amendment 4, BR1)".into(),
        ));
    }
    if !identifier(database) || !identifier(role) {
        return Err(PgError::Refused(
            "the database and role names must be lower-case plain identifiers".into(),
        ));
    }
    const RESERVED_DATABASES: &[&str] = &[
        "all",
        "replication",
        "sameuser",
        "samerole",
        "samenet",
        "template0",
        "template1",
        "postgres",
    ];
    if RESERVED_DATABASES.contains(&database) {
        return Err(PgError::Refused(format!(
            "the database name {database} is reserved"
        )));
    }
    if role == "postgres" || role.starts_with("pg_") || role == ADMIN_USER || role == "all" {
        return Err(PgError::Refused(format!(
            "the role name {role} is reserved"
        )));
    }
    // DP16 section 4: the client range is samenet, every network the container is attached to (DL17 keeps
    // the container on its tenant network only), never 0.0.0.0/0 or ::/0.
    Ok(())
}

/// The subnet the backup line names: one IPv4 network, with a prefix length from 1 to 32. Anything else is refused.
pub fn check_subnet(subnet: &str) -> Result<(), PgError> {
    let valid = subnet
        .split_once('/')
        .and_then(|(address, bits)| {
            Some((
                address.parse::<std::net::Ipv4Addr>().ok()?,
                bits.parse::<u8>().ok()?,
            ))
        })
        .is_some_and(|(_, bits)| (1..=32).contains(&bits));
    if valid {
        Ok(())
    } else {
        Err(PgError::Refused(
            "the tenant network's subnet is not one IPv4 network: nothing is created or started"
                .into(),
        ))
    }
}

/// The mesh's address range (ADR-058 Amendment 6, point 6). A tenant network whose subnet overlaps it is refused
/// for an attach.
pub const MESH_RANGE: &str = "10.254.0.0/27";

/// Whether `subnet` (IPv4 CIDR) shares an address with `range` (IPv4 CIDR). A subnet that does not parse is an error.
pub fn subnets_overlap(subnet: &str, range: &str) -> Result<bool, PgError> {
    fn span(cidr: &str) -> Option<(u32, u32)> {
        let (address, bits) = cidr.split_once('/')?;
        let address: std::net::Ipv4Addr = address.parse().ok()?;
        let bits: u32 = bits.parse().ok().filter(|b| (0..=32).contains(b))?;
        let mask = if bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        };
        let first = u32::from(address) & mask;
        Some((first, first | !mask))
    }
    match (span(subnet), span(range)) {
        (Some((a, b)), Some((c, d))) => Ok(a <= d && c <= b),
        _ => Err(PgError::Refused(
            "the tenant network's subnet is not one IPv4 network: nothing is attached".into(),
        )),
    }
}

#[cfg(test)]
mod overlap_tests {
    use super::*;

    #[test]
    fn a_subnet_that_shares_an_address_with_the_mesh_range_overlaps_it() {
        assert!(subnets_overlap("10.254.0.0/16", MESH_RANGE).unwrap());
        assert!(subnets_overlap("10.254.0.16/28", MESH_RANGE).unwrap());
        assert!(subnets_overlap("10.0.0.0/8", MESH_RANGE).unwrap());
        assert!(!subnets_overlap("10.254.0.32/27", MESH_RANGE).unwrap());
        assert!(!subnets_overlap("10.210.0.0/16", MESH_RANGE).unwrap());
    }

    #[test]
    fn a_subnet_that_does_not_parse_is_refused_not_passed() {
        assert!(subnets_overlap("samenet", MESH_RANGE).is_err());
        assert!(subnets_overlap("10.1.0.0/33", MESH_RANGE).is_err());
    }
}

/// The access file with its backup line naming `subnet`, and nothing else changed. A file without that line
/// is refused: the start never writes a line it did not make.
pub fn with_backup_subnet(conf: &str, subnet: &str) -> Result<String, PgError> {
    check_subnet(subnet)?;
    let prefix = format!("hostssl replication \"{BACKUP_ROLE}\" ");
    let mut found = 0;
    let mut out = String::new();
    for line in conf.lines() {
        if line.starts_with(&prefix) {
            found += 1;
            out.push_str(&format!(
                "hostssl replication \"{BACKUP_ROLE}\" {subnet} cert clientcert=verify-full\n"
            ));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if found != 1 {
        return Err(PgError::Refused(
            "the access file has no single backup line to name the subnet on".into(),
        ));
    }
    Ok(out)
}

/// The access file (DP16 revision 3): the Agent's superuser reaches the local socket only, with its password; the tenant's role reaches its own
/// database over TLS with SCRAM and nothing else; every other connection is rejected. The backup role's line names the
/// tenant network's IPv4 subnet, as Docker gave it (DP103); `subnet` is refused unless it is one IPv4 network.
pub fn hba_conf(database: &str, role: &str, subnet: &str) -> Result<String, PgError> {
    check_names(database, role)?;
    check_subnet(subnet)?;
    Ok(format!(
        "# Written by the Agent (DP16 revision 4, section 4). Applied with -c hba_file=.\n\
         local all {ADMIN_USER} scram-sha-256\n\
         hostssl \"{database}\" \"{role}\" samenet scram-sha-256\n\
         hostssl replication \"{BACKUP_ROLE}\" {subnet} cert clientcert=verify-full\n\
         host all all all reject\n\
         local all all reject\n"
    ))
}

pub fn server_command() -> Vec<String> {
    let dir = SECRETS_MOUNT_PATH;
    vec![
        "postgres".to_string(),
        "-c".to_string(),
        format!("hba_file={dir}/{HBA_FILE_NAME}"),
        "-c".to_string(),
        "ssl=on".to_string(),
        "-c".to_string(),
        format!("ssl_cert_file={dir}/{SERVER_CERT_NAME}"),
        "-c".to_string(),
        format!("ssl_key_file={dir}/{SERVER_KEY_NAME}"),
        // Client certificates (the backup role) are checked against the database's own authority.
        "-c".to_string(),
        format!("ssl_ca_file={dir}/{DATABASE_CA_NAME}"),
        "-c".to_string(),
        "ssl_groups=X25519".to_string(),
        "-c".to_string(),
        "ssl_min_protocol_version=TLSv1.3".to_string(),
        "-c".to_string(),
        // A failing init statement must not put its text, with the verifier, in the server log (DL13).
        "log_min_error_statement=panic".to_string(),
        // Amendment 4, item 4: one replication session at a time, and no replication slot (a slot holds WAL).
        "-c".to_string(),
        "max_wal_senders=1".to_string(),
        "-c".to_string(),
        "max_replication_slots=0".to_string(),
    ]
}

/// The files the database needs in its secret mount before it may start (DP16 revision 3). A missing
/// file refuses the start; the database is not started without its access file and TLS material.
pub fn check_start_files(secrets_dir: &std::path::Path) -> Result<(), PgError> {
    for name in [
        PASSWORD_SECRET_NAME,
        HBA_FILE_NAME,
        SERVER_CERT_NAME,
        SERVER_KEY_NAME,
        DATABASE_CA_NAME,
    ] {
        if !secrets_dir.join(name).is_file() {
            return Err(PgError::Refused(format!(
                "the database does not start: {name} is missing from its secret mount"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod access_tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn the_access_file_lets_only_the_tenant_role_in_over_tls() {
        let conf = hba_conf("tenantdb", "tenant_app", "10.210.0.0/16").expect("hba");
        // The Agent's superuser on the local socket, with its password (peer would refuse it, DP16 3.2).
        assert!(conf.contains("local all openinfra_admin scram-sha-256"));
        assert!(!conf.contains("peer"));
        assert!(conf.contains("hostssl \"tenantdb\" \"tenant_app\" samenet scram-sha-256"));
        assert!(!conf.contains("0.0.0.0/0") && !conf.contains("::/0"));
        assert!(!conf
            .lines()
            .any(|l| l.starts_with("host ") && !l.ends_with("reject")));
        assert!(conf
            .trim_end()
            .ends_with("host all all all reject\nlocal all all reject"));
    }

    #[test]
    fn a_new_subnet_rewrites_only_the_backup_line() {
        let before = hba_conf("tenantdb", "tenant_app", "10.210.0.0/16").expect("hba");
        let after = with_backup_subnet(&before, "10.240.0.0/16").expect("rewritten");
        assert!(after.contains("hostssl replication \"openinfra_backup\" 10.240.0.0/16 cert"));
        assert!(!after.contains("10.210.0.0/16"));
        assert!(after.contains("hostssl \"tenantdb\" \"tenant_app\" samenet scram-sha-256"));
        assert_eq!(
            with_backup_subnet(&after, "10.240.0.0/16").expect("same"),
            after
        );
        assert!(with_backup_subnet("local all all reject\n", "10.240.0.0/16").is_err());
        for bad in ["samenet", "10.240.0.0", "fd00::/64"] {
            assert!(
                with_backup_subnet(&before, bad).is_err(),
                "{bad} must be refused"
            );
        }
    }

    #[test]
    fn the_backup_line_names_the_tenant_network_subnet_and_nothing_else() {
        let conf = hba_conf("tenantdb", "tenant_app", "10.210.0.0/16").expect("hba");
        assert!(conf.contains("hostssl replication \"openinfra_backup\" 10.210.0.0/16 cert"));
        assert!(!conf.contains("replication \"openinfra_backup\" samenet"));
        for subnet in [
            "samenet",
            "",
            "10.210.0.0",
            "10.210.0.0/0",
            "fd00::/64",
            "10.210.0.0/16 all",
        ] {
            assert!(
                hba_conf("tenantdb", "tenant_app", subnet).is_err(),
                "the subnet {subnet:?} must be refused"
            );
        }
    }

    #[test]
    fn reserved_and_upper_case_names_are_refused_in_the_access_file() {
        for db in [
            "all",
            "replication",
            "sameuser",
            "samerole",
            "template1",
            "postgres",
            "Tenant",
        ] {
            assert!(
                hba_conf(db, "tenant_app", "10.210.0.0/16").is_err(),
                "database {db} must be refused"
            );
        }
        for role in [
            "all",
            "postgres",
            "pg_read_all_data",
            "openinfra_admin",
            "Tenant",
        ] {
            assert!(
                hba_conf("tenantdb", role, "10.210.0.0/16").is_err(),
                "role {role} must be refused"
            );
        }
    }

    #[test]
    fn the_verifier_must_be_strict_base64_with_exact_lengths() {
        let good = "SCRAM-SHA-256$4096:c2FsdHNhbHRzYWx0c2FsdA==$".to_string()
            + &"A".repeat(43)
            + "=:"
            + &"A".repeat(43)
            + "=";
        assert!(validate_scram_verifier(&good).is_ok());
        // A stored key with '=' in the middle, of the right length (DR2).
        let bad = good.replacen(&"A".repeat(43), &format!("{}=", "A".repeat(42)), 1);
        assert!(validate_scram_verifier(&bad).is_err());
    }

    #[test]
    fn a_missing_directory_with_a_record_or_marker_is_refused_not_initialised() {
        let facts = DataDirFacts {
            present: false,
            pg_version: None,
            recorded_lease: Some("lease-1"),
            spec_lease: "lease-1",
            completion_marker: Some("lease-1"),
        };
        assert!(start_mode(&facts).is_err());
        let fresh = DataDirFacts {
            present: false,
            pg_version: None,
            recorded_lease: None,
            spec_lease: "lease-1",
            completion_marker: None,
        };
        assert!(matches!(start_mode(&fresh), Ok(StartMode::FirstStart)));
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

    #[test]
    fn a_missing_file_refuses_the_start() {
        let dir = std::env::temp_dir().join(format!("pgdb-start-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("dir");
        assert!(check_start_files(&dir).is_err());
        for name in [
            PASSWORD_SECRET_NAME,
            HBA_FILE_NAME,
            SERVER_CERT_NAME,
            SERVER_KEY_NAME,
            DATABASE_CA_NAME,
        ] {
            std::fs::write(dir.join(name), b"x").expect("write");
        }
        assert!(check_start_files(&dir).is_ok());
        std::fs::remove_file(dir.join(DATABASE_CA_NAME)).expect("remove");
        assert!(check_start_files(&dir).is_err());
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
        let absent = DataDirFacts {
            present: false,
            pg_version: None,
            recorded_lease: None,
            spec_lease: "lease-1",
            completion_marker: None,
        };
        let mode = start_mode(&absent).expect("mode");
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
mod pem_text_tests {
    use super::*;

    const BLOCK: &str = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";

    #[test]
    fn one_pem_block_with_surrounding_whitespace_is_accepted() {
        assert!(is_only_one_pem_block(BLOCK));
        assert!(is_only_one_pem_block(&format!("\n{BLOCK}\n\n")));
    }

    #[test]
    fn trailing_or_leading_text_after_the_block_is_refused() {
        assert!(!is_only_one_pem_block(&format!("{BLOCK}trailing")));
        assert!(!is_only_one_pem_block(&format!("junk\n{BLOCK}")));
        assert!(!is_only_one_pem_block(&format!(
            "{BLOCK}-----BEGIN PRIVATE KEY-----"
        )));
    }
}

#[cfg(test)]
mod backup_role_tests {
    use super::*;

    fn verifier() -> String {
        format!(
            "SCRAM-SHA-256$4096:{}${}:{}",
            "c2FsdHNhbHRzYWx0c2FsdA==",
            "A".repeat(43) + "=",
            "A".repeat(43) + "="
        )
    }

    #[test]
    fn reserved_names_are_refused_in_both_checks() {
        for name in [
            "openinfra_backup",
            "openinfra_anything",
            "all",
            "replication",
            "sameuser",
            "samerole",
            "samegroup",
        ] {
            assert!(
                init_sql("tenantdb", name, &verifier()).is_err(),
                "role {name} must be refused at init"
            );
            assert!(
                hba_conf("tenantdb", name, "10.210.0.0/16").is_err(),
                "role {name} must be refused in the access file"
            );
            assert!(
                hba_conf(name, "tenant_app", "10.210.0.0/16").is_err(),
                "database {name} must be refused in the access file"
            );
        }
    }

    #[test]
    fn the_backup_line_follows_the_tenant_line_and_precedes_the_rejects() {
        let conf = hba_conf("tenantdb", "tenant_app", "10.210.0.0/16").expect("hba");
        let tenant = conf
            .find("hostssl \"tenantdb\" \"tenant_app\" samenet")
            .expect("tenant line");
        let backup = conf
            .find("hostssl replication \"openinfra_backup\" 10.210.0.0/16 cert clientcert=verify-full")
            .expect("backup line");
        let reject = conf.find("host all all all reject").expect("reject");
        assert!(tenant < backup && backup < reject, "order: {conf}");
    }

    #[test]
    fn the_backup_role_is_made_at_init_with_no_password() {
        let sql = init_sql("tenantdb", "tenant_app", &verifier()).expect("sql");
        let line = sql
            .lines()
            .find(|l| l.contains("\"openinfra_backup\""))
            .expect("backup role line");
        assert!(line.starts_with("CREATE ROLE \"openinfra_backup\" LOGIN REPLICATION"));
        assert!(
            !line.contains("PASSWORD"),
            "the backup role has no password: {line}"
        );
        assert!(
            !line.contains("CONNECTION LIMIT"),
            "not applied to replication: {line}"
        );
    }

    #[test]
    fn the_server_allows_one_replication_session_and_no_slot() {
        let command = server_command().join(" ");
        assert!(command.contains("max_wal_senders=1"));
        assert!(command.contains("max_replication_slots=0"));
    }
}
