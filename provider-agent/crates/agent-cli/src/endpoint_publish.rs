//! The Agent's endpoint-record publisher (ADR-013 amendment §2, §5b, §6): on a
//! timer it signs this Agent's record and PUTs it to each configured mailbox.
//!
//! Off unless `AGENT_ENDPOINT_MAILBOXES` names at least one `http://` mailbox.
//! The record pins the SHA-256 of the serving certificate's SubjectPublicKeyInfo
//! (EP7). It is re-signed the moment that key changes. `signed_at` strictly
//! increases across restarts and clock moves, and the last one is persisted
//! before the record is sent, so a restart cannot reuse it.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::endpoint_publisher::{self as publisher, PublishAction, PublishTarget};
use anyhow::{anyhow, Context, Result};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

/// How often the planner runs. The planner decides whether anything is due.
pub const TICK_SECS: u64 = 30;
/// Per-PUT bound on connect, send and reply.
const PUT_TIMEOUT: Duration = Duration::from_secs(10);

/// What the operator configured, read from the environment.
pub struct Settings {
    pub targets: Vec<PublishTarget>,
    pub ingress_kbps: u64,
    pub egress_kbps: u64,
}

impl Settings {
    /// `Ok(None)` when no mailbox is configured: publication stays off.
    pub fn from_env() -> Result<Option<Self>> {
        let raw = std::env::var("AGENT_ENDPOINT_MAILBOXES").unwrap_or_default();
        let urls: Vec<&str> = raw
            .split(',')
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .collect();
        if urls.is_empty() {
            return Ok(None);
        }
        let targets = urls
            .iter()
            .map(|url| {
                publisher::parse_target(url)
                    .map_err(|error| anyhow!("AGENT_ENDPOINT_MAILBOXES entry {url}: {error}"))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(Self {
            targets,
            ingress_kbps: parse_kbps("AGENT_ENDPOINT_INGRESS_KBPS")?,
            egress_kbps: parse_kbps("AGENT_ENDPOINT_EGRESS_KBPS")?,
        }))
    }
}

fn parse_kbps(name: &str) -> Result<u64> {
    match std::env::var(name) {
        Ok(value) => value
            .parse::<u64>()
            .with_context(|| format!("{name} must be a decimal number of kilobits per second")),
        Err(_) => Ok(0),
    }
}

/// SHA-256 of the SubjectPublicKeyInfo of the serving certificate (EP7). A key
/// change changes the pin; a re-issued certificate for the same key does not.
pub fn tls_key_pin(certificate_pem: &str) -> Result<[u8; 32]> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(certificate_pem.as_bytes())
        .map_err(|error| anyhow!("parse serving certificate PEM: {error}"))?;
    let (_, certificate) = x509_parser::parse_x509_certificate(&pem.contents)
        .map_err(|error| anyhow!("parse serving certificate DER: {error}"))?;
    Ok(Sha256::digest(certificate.tbs_certificate.subject_pki.raw).into())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// The last signed_at this Agent used, or None before the first record.
fn read_last_signed(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Writes the signed_at through a temporary file, so a crash leaves either the
/// old value or the new one, never a torn one.
fn write_last_signed(path: &Path, signed_at: u64) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, signed_at.to_string()).context("write the publisher's signed_at")?;
    fs::rename(&tmp, path).context("replace the publisher's signed_at")
}

/// The record the publisher holds and last sent.
struct Held {
    provider: [u8; 32],
    wire: Vec<u8>,
    signed_at: u64,
    pin: [u8; 32],
    last_sent: Option<u64>,
}

/// Runs the publisher until the process exits. Errors are logged and the next
/// tick retries; nothing here stops the Agent.
pub fn spawn(
    settings: Settings,
    identity_seed: [u8; 32],
    chain_genesis: [u8; 32],
    endpoint: String,
    serving_certificate: PathBuf,
    state_path: PathBuf,
) {
    tokio::spawn(async move {
        let key = SigningKey::from_bytes(&identity_seed);
        let mut held: Option<Held> = None;
        let mut ticker = tokio::time::interval(Duration::from_secs(TICK_SECS));
        info!(
            mailboxes = settings.targets.len(),
            "endpoint publisher started"
        );
        loop {
            ticker.tick().await;
            let now = unix_now();
            let pin = match fs::read_to_string(&serving_certificate)
                .map_err(anyhow::Error::from)
                .and_then(|pem| tls_key_pin(&pem))
            {
                Ok(pin) => pin,
                Err(error) => {
                    warn!(%error, "endpoint publisher: the serving certificate could not be read");
                    continue;
                }
            };
            let action = publisher::next_action(
                held.as_ref().map(|h| h.signed_at),
                held.as_ref().and_then(|h| h.last_sent),
                now,
                held.as_ref().is_some_and(|h| h.pin != pin),
            );
            if action == PublishAction::Wait {
                continue;
            }
            if action == PublishAction::Sign {
                let signed_at = publisher::next_signed_at(now, read_last_signed(&state_path));
                // Persist before any byte is sent: a restart must not reuse it.
                if let Err(error) = write_last_signed(&state_path, signed_at) {
                    warn!(%error, "endpoint publisher: signed_at could not be saved; not publishing");
                    continue;
                }
                match publisher::sign_record(
                    &key,
                    chain_genesis,
                    signed_at,
                    &endpoint,
                    settings.ingress_kbps,
                    settings.egress_kbps,
                    pin,
                ) {
                    Ok((wire, provider)) => {
                        held = Some(Held {
                            provider,
                            wire,
                            signed_at,
                            pin,
                            last_sent: None,
                        })
                    }
                    Err(error) => {
                        warn!(?error, "endpoint publisher: the record could not be signed");
                        continue;
                    }
                }
            }
            let Some(record) = held.as_mut() else {
                continue;
            };
            let mut any_sent = false;
            for target in &settings.targets {
                let target = target.clone();
                let provider = record.provider;
                let wire = record.wire.clone();
                let result = tokio::task::spawn_blocking(move || {
                    publisher::publish(&target, &provider, &wire, PUT_TIMEOUT)
                })
                .await;
                match result {
                    Ok(Ok(())) => any_sent = true,
                    Ok(Err(error)) => {
                        warn!(%error, "endpoint publisher: a mailbox refused or was unreachable")
                    }
                    Err(error) => warn!(%error, "endpoint publisher: the PUT task failed"),
                }
            }
            if any_sent {
                record.last_sent = Some(now);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pin_is_stable_for_one_key_and_differs_between_keys() {
        let first = rcgen::generate_simple_self_signed(vec!["agent.test".into()]).unwrap();
        let again = first.cert.pem();
        let second = rcgen::generate_simple_self_signed(vec!["agent.test".into()]).unwrap();
        assert_eq!(tls_key_pin(&again).unwrap(), tls_key_pin(&again).unwrap());
        assert_ne!(
            tls_key_pin(&again).unwrap(),
            tls_key_pin(&second.cert.pem()).unwrap(),
            "two keys must give two pins"
        );
    }

    #[test]
    fn a_pin_refuses_something_that_is_not_a_certificate() {
        assert!(tls_key_pin("not a certificate").is_err());
    }
}
