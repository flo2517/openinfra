//! The database's certificate authority and the job's client certificate (ADR-058 amendment 4).
//!
//! One CA per database, with path length 0. It signs only the backup job's client certificate: the
//! server's certificate is the tenant's own, self-signed, and the job trusts exactly that (BR11). The CA
//! key is a file of its own, made without overwriting (O_EXCL) with mode 0600, and it stays on the
//! Agent's memory mount: the database's container receives only the CA certificate (BR12, BR14).
//! Everything here is Ed25519 (item 6).

use crate::{rules::BACKUP_ROLE, PgError};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use time::{Duration, OffsetDateTime};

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

/// Makes a new CA in `dir` (the Agent's memory mount). Refused when either file already exists, so a
/// restart cannot silently replace a CA that is in use.
pub fn create_ca(dir: &Path, now: OffsetDateTime) -> Result<(), PgError> {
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
    // The key first: a CA certificate without its key would be useless, and a key without a
    // certificate is refused by the next start.
    write_new(
        &dir.join(CA_KEY_NAME),
        key.serialize_pem().as_bytes(),
        0o600,
    )?;
    write_new(&dir.join(CA_CERT_NAME), cert.pem().as_bytes(), 0o644)?;
    Ok(())
}

/// Issues the backup job's client certificate under the CA in `dir`. Returns the certificate and its
/// key as PEM. The key is for the job alone and goes into the job's tmpfs mount, never onto disk.
pub fn issue_job_leaf(dir: &Path, now: OffsetDateTime) -> Result<(String, String), PgError> {
    let ca_key_pem = std::fs::read_to_string(dir.join(CA_KEY_NAME))
        .map_err(|_| refused("the key is missing"))?;
    let ca_cert_pem = std::fs::read_to_string(dir.join(CA_CERT_NAME))
        .map_err(|_| refused("the certificate is missing"))?;
    let ca_key =
        rcgen::KeyPair::from_pem(&ca_key_pem).map_err(|_| refused("the key does not load"))?;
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
    Ok((cert.pem(), leaf_key.serialize_pem()))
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
