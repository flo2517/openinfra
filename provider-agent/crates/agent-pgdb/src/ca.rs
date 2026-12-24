//! The database's certificate authority and the job's client certificate (ADR-058 amendment 4).
//!
//! One CA per database, with path length 0. It signs only the backup job's client certificate: the
//! server's certificate is the tenant's own, self-signed, and the job trusts exactly that (BR11). The CA
//! key is a file of its own, made without overwriting (O_EXCL) with mode 0600, and it stays on the
//! Agent's memory mount: the database's container receives only the CA certificate (BR12, BR14).
//! Everything here is Ed25519 (item 6).

use crate::{rules::BACKUP_ROLE, PgError};
use agent_api::proto::SecretFile;
use agent_executor::SecretStore;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// The CA's key, in the Agent's own mount. Never in the database's container.
pub const CA_KEY_NAME: &str = "database-ca.key";
/// The CA's certificate: the only part the database's container receives.
pub const CA_CERT_NAME: &str = crate::rules::DATABASE_CA_NAME;
/// The CA's name, in its certificate and in the leaves it signs.
pub const CA_COMMON_NAME: &str = "openinfra database CA";
/// The CA lasts at most two years (item 5).
pub const CA_LIFETIME_DAYS: i64 = 730;
/// The job's client certificate is valid for ten minutes (item 3).
pub const JOB_LEAF_MINUTES: i64 = 10;

fn refused(why: &str) -> PgError {
    PgError::Refused(format!("the database certificate authority: {why}"))
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), PgError> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| {
            refused(&format!(
                "{} cannot be created without overwriting: {e}",
                path.display()
            ))
        })?;
    file.write_all(bytes)
        .map_err(|e| refused(&format!("{} cannot be written: {e}", path.display())))
}

/// Makes a new CA as PEM: the key (PKCS#8) and the certificate.
/// An Ed25519 key as PKCS#8 PEM version 1, the form OpenSSL 3.0 and PostgreSQL read (BR16). rcgen writes
/// version 2, which carries the public key; the seed is the same in both.
pub fn pkcs8_v1_pem(key: &rcgen::KeyPair) -> Result<String, PgError> {
    use base64::Engine;
    const PREFIX_V2: [u8; 16] = [
        0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    const PREFIX_V1: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let der = key.serialize_der();
    if der.len() < 48 || der[..16] != PREFIX_V2 {
        return Err(refused(
            "the key is not an Ed25519 key in the expected form",
        ));
    }
    let mut v1 = PREFIX_V1.to_vec();
    v1.extend_from_slice(&der[16..48]);
    let body = base64::engine::general_purpose::STANDARD.encode(&v1);
    let wrapped: Vec<String> = body
        .as_bytes()
        .chunks(64)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect();
    Ok(format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        wrapped.join("\n")
    ))
}

pub fn generate_ca(now: OffsetDateTime) -> Result<(String, String), PgError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|_| refused("the key cannot be made"))?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
        .map_err(|_| refused("the parameters cannot be made"))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, CA_COMMON_NAME);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.not_before = now;
    params.not_after = now + Duration::days(CA_LIFETIME_DAYS);
    let cert = params
        .self_signed(&key)
        .map_err(|_| refused("the certificate cannot be made"))?;
    Ok((pkcs8_v1_pem(&key)?, cert.pem()))
}

/// Makes a new CA in `dir`. Refused when either file already exists, so a restart cannot silently
/// replace a CA that is in use. The key is written first: a key without a certificate is refused by
/// the next start, a certificate without its key is useless.
pub fn create_ca(dir: &Path, now: OffsetDateTime) -> Result<(), PgError> {
    let (key_pem, cert_pem) = generate_ca(now)?;
    write_new(&dir.join(CA_KEY_NAME), key_pem.as_bytes(), 0o600)?;
    write_new(&dir.join(CA_CERT_NAME), cert_pem.as_bytes(), 0o644)?;
    Ok(())
}

/// The CA on the Agent's memory mount, for a database. Returns the CA certificate, which the database's
/// own mount receives for `ssl_ca_file`. The CA key is stored under its own key, so the database's
/// container never has it (BR12). After a restart that lost the mount, neither file is there and a new
/// CA is made (BR14). One file without the other is refused: that is not a state the Agent makes.
pub fn ensure_ca_on_mount(
    store: &SecretStore,
    ca_key: &str,
    now: OffsetDateTime,
) -> Result<String, PgError> {
    let dir = store.dir_for(ca_key);
    let key_there = dir.join(CA_KEY_NAME).is_file();
    let cert_there = dir.join(CA_CERT_NAME).is_file();
    let expired = key_there
        && cert_there
        && std::fs::read_to_string(dir.join(CA_CERT_NAME))
            .map(|pem| ca_expired(&pem, now))
            .unwrap_or(true);
    if expired {
        // BR18: an expired CA is not served; it is made again, and the database takes the new one at start.
        store.erase(ca_key).map_err(PgError::Engine)?;
    }
    match (key_there && !expired, cert_there && !expired) {
        (true, true) => std::fs::read_to_string(dir.join(CA_CERT_NAME))
            .map_err(|_| refused("the certificate cannot be read")),
        (false, false) => {
            let (key_pem, cert_pem) = generate_ca(now)?;
            store
                .materialize(
                    ca_key,
                    &[
                        SecretFile {
                            name: CA_KEY_NAME.to_string(),
                            value: key_pem.into_bytes(),
                        },
                        SecretFile {
                            name: CA_CERT_NAME.to_string(),
                            value: cert_pem.clone().into_bytes(),
                        },
                    ],
                )
                .map_err(|_| refused("the memory mount cannot hold it"))?;
            Ok(cert_pem)
        }
        _ => Err(refused(
            "one of the CA files is missing: nothing is started",
        )),
    }
}

/// Whether the CA certificate has passed its end of validity (BR18).
fn ca_expired(pem: &str, now: OffsetDateTime) -> bool {
    let Ok(certs) = rustls_pemfile::certs(&mut pem.as_bytes()).collect::<Result<Vec<_>, _>>()
    else {
        return true;
    };
    let Some(der) = certs.first() else {
        return true;
    };
    match x509_parser::parse_x509_certificate(der.as_ref()) {
        Ok((_, cert)) => cert.validity().not_after.timestamp() <= now.unix_timestamp(),
        Err(_) => true,
    }
}

/// Issues the backup job's client certificate under the CA in `dir`. Returns the certificate and its
/// key as PEM. The key is for the job alone and goes into the job's tmpfs mount, never onto disk.
pub fn issue_job_leaf(dir: &Path, now: OffsetDateTime) -> Result<(String, String), PgError> {
    let ca_key_pem = std::fs::read_to_string(dir.join(CA_KEY_NAME))
        .map_err(|_| refused("the key is missing"))?;
    let ca_cert_pem = std::fs::read_to_string(dir.join(CA_CERT_NAME))
        .map_err(|_| refused("the certificate is missing"))?;
    issue_job_leaf_pem(&ca_key_pem, &ca_cert_pem, now)
}

/// The job's certificate under a CA given as PEM (the form the memory mount holds).
pub fn issue_job_leaf_pem(
    ca_key_pem: &str,
    ca_cert_pem: &str,
    now: OffsetDateTime,
) -> Result<(String, String), PgError> {
    let ca_key =
        rcgen::KeyPair::from_pem(ca_key_pem).map_err(|_| refused("the key does not load"))?;
    // The issuer is rebuilt from the CA certificate on disk: the same name, constraints, usages and
    // validity, signed by the CA's own key. The leaf takes its issuer name from these.
    let (_, ca_pem) = x509_parser::pem::parse_x509_pem(ca_cert_pem.as_bytes())
        .map_err(|_| refused("the certificate is not PEM"))?;
    let (_, ca_cert) = x509_parser::parse_x509_certificate(&ca_pem.contents)
        .map_err(|_| refused("the certificate does not parse"))?;
    let not_before = OffsetDateTime::from_unix_timestamp(ca_cert.validity().not_before.timestamp())
        .map_err(|_| refused("the certificate's start is out of range"))?;
    let not_after = OffsetDateTime::from_unix_timestamp(ca_cert.validity().not_after.timestamp())
        .map_err(|_| refused("the certificate's end is out of range"))?;
    let mut issuer_params = rcgen::CertificateParams::new(Vec::<String>::new())
        .map_err(|_| refused("the parameters cannot be made"))?;
    issuer_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, CA_COMMON_NAME);
    issuer_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    issuer_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    issuer_params.not_before = not_before;
    issuer_params.not_after = not_after;
    let issuer = issuer_params
        .self_signed(&ca_key)
        .map_err(|_| refused("the issuer cannot be rebuilt"))?;
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|_| refused("the job key cannot be made"))?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
        .map_err(|_| refused("the parameters cannot be made"))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, BACKUP_ROLE);
    params.is_ca = rcgen::IsCa::NoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = now - Duration::minutes(1);
    params.not_after = now + Duration::minutes(JOB_LEAF_MINUTES);
    let cert = params
        .signed_by(&leaf_key, &issuer, &ca_key)
        .map_err(|_| refused("the job certificate cannot be signed"))?;
    Ok((cert.pem(), pkcs8_v1_pem(&leaf_key)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("pgdb-ca-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    #[test]
    fn the_ca_is_made_once_and_its_key_is_private() {
        let d = dir();
        let now = OffsetDateTime::now_utc();
        create_ca(&d, now).expect("first CA");
        assert!(
            create_ca(&d, now).is_err(),
            "a second CA must not overwrite the first"
        );
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d.join(CA_KEY_NAME))
            .expect("key")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_job_certificate_is_a_ten_minute_client_leaf_under_the_ca() {
        let d = dir();
        let now = OffsetDateTime::now_utc();
        create_ca(&d, now).expect("CA");
        let (leaf_pem, key_pem) = issue_job_leaf(&d, now).expect("leaf");
        let (_, pem) = x509_parser::pem::parse_x509_pem(leaf_pem.as_bytes()).expect("pem");
        let (_, leaf) = x509_parser::parse_x509_certificate(&pem.contents).expect("x509");
        let (_, ca_pem) = x509_parser::pem::parse_x509_pem(
            std::fs::read(d.join(CA_CERT_NAME))
                .expect("ca cert")
                .as_slice(),
        )
        .expect("ca pem");
        let (_, ca) = x509_parser::parse_x509_certificate(&ca_pem.contents).expect("ca x509");
        assert_eq!(
            leaf.issuer(),
            ca.subject(),
            "the leaf names the CA as its issuer"
        );
        let span = leaf.validity().not_after.timestamp() - leaf.validity().not_before.timestamp();
        assert!(
            (10 * 60..=11 * 60).contains(&span),
            "ten minutes plus the clock margin, got {span}s"
        );
        let eku = leaf
            .extended_key_usage()
            .expect("eku")
            .expect("present")
            .value;
        assert!(eku.client_auth && !eku.server_auth);
        assert!(key_pem.contains("PRIVATE KEY"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_ca_has_path_length_zero_and_two_years_at_most() {
        let d = dir();
        let now = OffsetDateTime::now_utc();
        create_ca(&d, now).expect("CA");
        let (_, ca_pem) = x509_parser::pem::parse_x509_pem(
            std::fs::read(d.join(CA_CERT_NAME))
                .expect("ca cert")
                .as_slice(),
        )
        .expect("pem");
        let (_, ca) = x509_parser::parse_x509_certificate(&ca_pem.contents).expect("x509");
        let bc = ca.basic_constraints().expect("bc").expect("present").value;
        assert!(bc.ca);
        assert_eq!(bc.path_len_constraint, Some(0));
        let span = ca.validity().not_after.timestamp() - ca.validity().not_before.timestamp();
        assert!(span <= (CA_LIFETIME_DAYS + 1) * 86_400);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The store key of a database's CA. Its own key: the database's own mount never holds the CA key.
pub fn database_ca_secret_key(workload: Uuid) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("openinfra-database-ca:{workload}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    format!("pgdb-{}", Uuid::from_bytes(bytes))
}

/// The backup job's secrets: its client certificate and key, and the tenant's server certificate as
/// its trust root (BR11). The CA key is not among them, and the job's directory is a memory mount that
/// the caller erases when the job ends. Returns the store key for that erase.
pub fn materialize_job_secrets(
    store: &SecretStore,
    database_key: &str,
    ca_key: &str,
    now: OffsetDateTime,
) -> Result<String, PgError> {
    let ca_dir = store.dir_for(ca_key);
    let ca_key_pem = std::fs::read_to_string(ca_dir.join(CA_KEY_NAME))
        .map_err(|_| refused("the CA key is missing"))?;
    let ca_cert_pem = std::fs::read_to_string(ca_dir.join(CA_CERT_NAME))
        .map_err(|_| refused("the CA certificate is missing"))?;
    let (job_cert, job_key) = issue_job_leaf_pem(&ca_key_pem, &ca_cert_pem, now)?;
    let server_cert = std::fs::read(store.dir_for(database_key).join(crate::SERVER_CERT_NAME))
        .map_err(|_| refused("the tenant's server certificate is missing"))?;
    let job = format!("pgdb-{}", Uuid::new_v4());
    store
        .materialize(
            &job,
            &[
                SecretFile {
                    name: crate::backup::JOB_CERT_NAME.to_string(),
                    value: job_cert.into_bytes(),
                },
                SecretFile {
                    name: crate::backup::JOB_KEY_NAME.to_string(),
                    value: job_key.into_bytes(),
                },
                SecretFile {
                    name: crate::SERVER_CERT_NAME.to_string(),
                    value: server_cert,
                },
            ],
        )
        .map_err(|_| refused("the job's memory mount cannot hold it"))?;
    Ok(job)
}

#[cfg(test)]
mod mount_tests {
    use super::*;

    fn store() -> SecretStore {
        let base =
            std::path::PathBuf::from("/dev/shm").join(format!("pgdb-ca-mount-{}", Uuid::new_v4()));
        SecretStore::new(base)
    }

    #[test]
    fn a_restart_that_lost_the_ca_makes_a_new_one_and_a_partial_one_is_refused() {
        let store = store();
        let ca = database_ca_secret_key(Uuid::new_v4());
        let now = OffsetDateTime::now_utc();
        let first = ensure_ca_on_mount(&store, &ca, now).expect("first CA");
        assert_eq!(
            ensure_ca_on_mount(&store, &ca, now).expect("same CA"),
            first
        );
        // The memory mount is gone after a restart: neither file is there, so a new CA is made.
        let _ = std::fs::remove_dir_all(store.dir_for(&ca));
        let second = ensure_ca_on_mount(&store, &ca, now).expect("new CA");
        assert_ne!(second, first);
        // One file without the other is refused.
        std::fs::remove_file(store.dir_for(&ca).join(CA_CERT_NAME)).expect("remove");
        assert!(ensure_ca_on_mount(&store, &ca, now).is_err());
        let _ = std::fs::remove_dir_all(store.dir_for(&ca));
    }

    #[test]
    fn the_job_gets_its_certificate_and_the_server_certificate_but_never_the_ca_key() {
        let store = store();
        let workload = Uuid::new_v4();
        let db = crate::database_secret_key(workload);
        let ca = database_ca_secret_key(workload);
        let now = OffsetDateTime::now_utc();
        ensure_ca_on_mount(&store, &ca, now).expect("CA");
        store
            .materialize(
                &db,
                &[SecretFile {
                    name: crate::SERVER_CERT_NAME.to_string(),
                    value: b"tenant cert".to_vec(),
                }],
            )
            .expect("database mount");
        let job = materialize_job_secrets(&store, &db, &ca, now).expect("job");
        let dir = store.dir_for(&job);
        assert!(dir.join(crate::backup::JOB_CERT_NAME).is_file());
        assert!(dir.join(crate::backup::JOB_KEY_NAME).is_file());
        assert_eq!(
            std::fs::read(dir.join(crate::SERVER_CERT_NAME)).expect("server"),
            b"tenant cert"
        );
        assert!(
            !dir.join(CA_KEY_NAME).exists(),
            "the job never holds the CA key"
        );
        // The database's own mount never holds the CA key either.
        assert!(!store.dir_for(&db).join(CA_KEY_NAME).exists());
        let _ = std::fs::remove_dir_all(store.dir_for(&job));
        let _ = std::fs::remove_dir_all(store.dir_for(&ca));
        let _ = std::fs::remove_dir_all(store.dir_for(&db));
    }
}

/// BR14, the restart: before a database starts, its CA is on the Agent's mount, and the database's own
/// mount holds the current CA certificate for `ssl_ca_file`. A restart that lost the CA makes a new one,
/// and the database's mount gets it. A database whose own mount is gone is refused: its password and
/// server files come from the tenant's sealed envelope, which the Agent does not hold again.
pub fn prepare_start(
    store: &SecretStore,
    copy: &crate::CopyStore,
    binding: &crate::CopyBinding,
    workload: Uuid,
    now: OffsetDateTime,
) -> Result<(), PgError> {
    let db = crate::database_secret_key(workload);
    let ca_cert = ensure_ca_on_mount(store, &database_ca_secret_key(workload), now)?;
    if !store.dir_for(&db).is_dir() {
        // After a reboot the memory mount is empty: it is restored from the encrypted copy (DP16 section 6),
        // with the same password and files, and the current CA certificate as a new file. A copy that does
        // not open is refused; nothing is started.
        let files = copy.read_copy(&workload.to_string(), binding)?;
        let mut secrets: Vec<SecretFile> = files
            .into_iter()
            .filter(|(name, _)| name != crate::rules::DATABASE_CA_NAME)
            .map(|(name, value)| SecretFile { name, value })
            .collect();
        secrets.push(SecretFile {
            name: crate::rules::DATABASE_CA_NAME.to_string(),
            value: ca_cert.clone().into_bytes(),
        });
        store.materialize(&db, &secrets).map_err(PgError::Engine)?;
    } else {
        // The mount is there: its CA certificate is replaced through the store's rotate, which is the
        // only write the store allows onto its read-only files (BR14), and only when the CA changed.
        let current =
            std::fs::read_to_string(store.dir_for(&db).join(crate::rules::DATABASE_CA_NAME)).ok();
        if current.as_deref() != Some(ca_cert.as_str()) {
            store
                .rotate(&db, crate::rules::DATABASE_CA_NAME, ca_cert.as_bytes())
                .map_err(PgError::Engine)?;
        }
    }
    crate::check_start_files(&store.dir_for(&db))
}

#[cfg(test)]
mod restart_tests {
    use super::*;
    use crate::CopyBinding;

    fn binding(lease: &str) -> CopyBinding {
        CopyBinding {
            lease_id: lease.into(),
            genesis: [9u8; 32],
            volume_name: "openinfra-pg-data".into(),
        }
    }

    fn database_files() -> Vec<(String, Vec<u8>)> {
        vec![
            (crate::PASSWORD_SECRET_NAME.to_string(), b"pw".to_vec()),
            (crate::HBA_FILE_NAME.to_string(), b"hba".to_vec()),
            (crate::SERVER_CERT_NAME.to_string(), b"cert".to_vec()),
            (crate::SERVER_KEY_NAME.to_string(), b"key".to_vec()),
            (crate::SCRAM_VERIFIER_NAME.to_string(), b"verifier".to_vec()),
        ]
    }

    #[test]
    fn a_reboot_restores_the_mount_from_the_copy_with_the_same_password_and_refuses_another_lease()
    {
        let base = std::path::PathBuf::from("/dev/shm")
            .join(format!("pgdb-ca-restart-{}", Uuid::new_v4()));
        let copy_base = std::env::temp_dir().join(format!("pgdb-ca-copies-{}", Uuid::new_v4()));
        let store = SecretStore::new(base.clone());
        let copies = crate::CopyStore::new(copy_base.clone());
        let workload = Uuid::new_v4();
        let db = crate::database_secret_key(workload);
        let now = OffsetDateTime::now_utc();
        copies
            .write_copy(
                &workload.to_string(),
                &binding("lease-1"),
                &database_files(),
            )
            .expect("copy");
        // A reboot empties the memory mount: only the encrypted copy is left.
        assert!(!store.dir_for(&db).exists());
        prepare_start(&store, &copies, &binding("lease-1"), workload, now).expect("restart");
        let dir = store.dir_for(&db);
        assert_eq!(
            std::fs::read(dir.join(crate::PASSWORD_SECRET_NAME)).unwrap(),
            b"pw"
        );
        let ca = std::fs::read_to_string(dir.join(crate::rules::DATABASE_CA_NAME)).unwrap();
        assert!(ca.contains("BEGIN CERTIFICATE"));
        // Another lease's binding is refused and nothing is written to the mount.
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(prepare_start(&store, &copies, &binding("lease-2"), workload, now).is_err());
        assert!(!dir.exists());
        // With the copy erased (the volume went), a lost mount is refused too.
        copies.erase(&workload.to_string()).unwrap();
        assert!(prepare_start(&store, &copies, &binding("lease-1"), workload, now).is_err());
        let _ = std::fs::remove_dir_all(base);
        let _ = std::fs::remove_dir_all(copy_base);
    }
}

#[cfg(test)]
mod key_and_expiry_tests {
    use super::*;

    #[test]
    fn the_ca_key_is_pkcs8_version_one_and_loads() {
        let (key_pem, _) = generate_ca(OffsetDateTime::now_utc()).expect("ca");
        let body: String = key_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .expect("base64");
        // SEQUENCE { INTEGER 0 (version 1), AlgorithmIdentifier Ed25519, OCTET STRING { OCTET STRING seed } }
        assert_eq!(&der[..5], &[0x30, 0x2e, 0x02, 0x01, 0x00]);
        assert_eq!(der.len(), 48);
        assert!(rcgen::KeyPair::from_pem(&key_pem).is_ok());
    }

    #[test]
    fn an_expired_ca_is_replaced_at_start_and_never_served() {
        let base = std::path::PathBuf::from("/dev/shm")
            .join(format!("pgdb-ca-expired-{}", Uuid::new_v4()));
        let store = SecretStore::new(base.clone());
        let ca_key = database_ca_secret_key(Uuid::new_v4());
        // A CA made three years ago has expired now (its life is at most two years, BR14).
        let old = OffsetDateTime::now_utc() - Duration::days(3 * 365);
        let (key_pem, cert_pem) = generate_ca(old).expect("old ca");
        store
            .materialize(
                &ca_key,
                &[
                    SecretFile {
                        name: CA_KEY_NAME.to_string(),
                        value: key_pem.into_bytes(),
                    },
                    SecretFile {
                        name: CA_CERT_NAME.to_string(),
                        value: cert_pem.clone().into_bytes(),
                    },
                ],
            )
            .expect("mount");
        let served = ensure_ca_on_mount(&store, &ca_key, OffsetDateTime::now_utc()).expect("start");
        assert_ne!(served, cert_pem);
        assert!(!ca_expired(&served, OffsetDateTime::now_utc()));
        let _ = std::fs::remove_dir_all(base);
    }
}
