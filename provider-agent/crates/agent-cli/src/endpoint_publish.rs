//! The Agent's endpoint-record publisher (ADR-013 amendment §2, §5b, §6): on a
//! timer it signs this Agent's record and PUTs it to each configured mailbox.
//!
//! Off unless `AGENT_ENDPOINT_MAILBOXES` names at least one `http://` mailbox.
//! It runs whenever the chain is reachable, with or without a Control Plane (PB1).
//! The record pins the SHA-256 of the SubjectPublicKeyInfo of the certificate
//! the gRPC server was started with (PB2, EP7), so it is the key the server
//! actually presents. A certificate replaced on disk takes effect at the next
//! restart, and the pin follows that restart. `signed_at` strictly increases
//! across restarts and clock moves, and the last one is saved before a record
//! is sent, so a restart cannot reuse it.

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::endpoint_publisher::{self as publisher, MailboxUrl, PublishAction, PublishTarget};
use anyhow::{anyhow, Context, Result};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

/// How often the planner runs. The planner decides whether anything is due.
pub const TICK_SECS: u64 = 30;
/// Bound on one PUT exchange, connect to reply (PB4).
const PUT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait before asking the chain for its genesis again.
const GENESIS_RETRY: Duration = Duration::from_secs(30);
/// A record's signed_at may be this far ahead of the clock (the validator's rule).
const MAX_FUTURE_SKEW_SECS: u64 = 60;

/// What the operator configured, read from the environment.
pub struct Settings {
    pub targets: Vec<MailboxUrl>,
    pub ingress_kbps: u64,
    pub egress_kbps: u64,
}

impl Settings {
    /// `Ok(None)` when no mailbox is configured: publication stays off. A
    /// malformed entry is refused at start; a name that does not resolve is not
    /// (PB3, resolved on each attempt).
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
                publisher::parse_mailbox_url(url)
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

/// SHA-256 of the SubjectPublicKeyInfo of a certificate (EP7). A key change
/// changes the pin; a re-issued certificate for the same key does not.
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

/// The last signed_at this Agent used, or None before the first record. An
/// empty or unreadable file counts as none (PB6).
fn read_last_signed(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Saves the signed_at through a temporary file beside it, so a crash leaves the
/// old value or the new one, never a torn one (PB6: the name is `<path>.tmp`).
fn write_last_signed(path: &Path, signed_at: u64) -> Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    fs::write(&tmp, signed_at.to_string()).context("write the publisher's signed_at")?;
    fs::rename(&tmp, path).context("replace the publisher's signed_at")
}

/// The record the publisher holds and last sent.
struct Held {
    provider: [u8; 32],
    wire: Vec<u8>,
    signed_at: u64,
    last_sent: Option<u64>,
}

/// Runs the publisher until the process exits. `genesis` is asked for the chain's
/// genesis hash and retried until it answers: the embedded light client answers
/// only once it has synced (PB1). Errors are logged and the next tick retries.
pub fn spawn<G, Fut>(
    settings: Settings,
    identity_seed: [u8; 32],
    served_pin: [u8; 32],
    endpoint: String,
    state_path: PathBuf,
    genesis: G,
) where
    G: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = Result<[u8; 32]>> + Send,
{
    tokio::spawn(async move {
        let chain_genesis = loop {
            match genesis().await {
                Ok(hash) => break hash,
                Err(error) => {
                    warn!(%error, "endpoint publisher: the chain genesis is not available yet; retrying");
                    tokio::time::sleep(GENESIS_RETRY).await;
                }
            }
        };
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
            let action = publisher::next_action(
                held.as_ref().map(|h| h.signed_at),
                held.as_ref().and_then(|h| h.last_sent),
                now,
                // The served key is fixed for this process (PB2): a change needs a restart.
                false,
            );
            if action == PublishAction::Wait {
                continue;
            }
            if action == PublishAction::Sign {
                let last = read_last_signed(&state_path);
                if last.is_some_and(|saved| saved > now + MAX_FUTURE_SKEW_SECS) {
                    // A clock that was ahead left a saved signed_at no mailbox will
                    // accept yet. Signing again would only extend that. Wait for the
                    // clock (PB5), and say so.
                    error!(
                        saved = last,
                        now,
                        "endpoint publisher: the saved signed_at is ahead of the clock; not signing until it catches up"
                    );
                    continue;
                }
                let signed_at = publisher::next_signed_at(now, last);
                // Save before any byte is sent: a restart must not reuse it.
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
                    served_pin,
                ) {
                    Ok((wire, provider)) => {
                        held = Some(Held {
                            provider,
                            wire,
                            signed_at,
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
            // Each mailbox is resolved now (PB3) and PUT on its own task, in parallel (PB4).
            let mut puts = Vec::new();
            for mailbox in &settings.targets {
                let target: PublishTarget = match publisher::resolve(mailbox) {
                    Ok(target) => target,
                    Err(error) => {
                        warn!(mailbox = %mailbox.host_header, %error, "endpoint publisher: a mailbox does not resolve; trying again next tick");
                        continue;
                    }
                };
                let provider = record.provider;
                let wire = record.wire.clone();
                let host = mailbox.host_header.clone();
                puts.push((
                    host,
                    tokio::task::spawn_blocking(move || {
                        publisher::publish(&target, &provider, &wire, PUT_TIMEOUT)
                    }),
                ));
            }
            let mut any_sent = false;
            for (host, put) in puts {
                match put.await {
                    Ok(Ok(())) => any_sent = true,
                    Ok(Err(error)) => {
                        warn!(mailbox = %host, %error, "endpoint publisher: a mailbox refused or was unreachable")
                    }
                    Err(error) => {
                        warn!(mailbox = %host, %error, "endpoint publisher: the PUT task failed")
                    }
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
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn the_pin_is_the_same_for_the_same_certificate_and_differs_between_keys() {
        let first = rcgen::generate_simple_self_signed(vec!["agent.test".into()]).unwrap();
        let pem = first.cert.pem();
        let second = rcgen::generate_simple_self_signed(vec!["agent.test".into()]).unwrap();
        assert_eq!(tls_key_pin(&pem).unwrap(), tls_key_pin(&pem).unwrap());
        assert_ne!(
            tls_key_pin(&pem).unwrap(),
            tls_key_pin(&second.cert.pem()).unwrap()
        );
    }

    #[test]
    fn a_pin_refuses_something_that_is_not_a_certificate() {
        assert!(tls_key_pin("not a certificate").is_err());
    }

    /// PB1: the publisher runs with no Control Plane and sends its PUT. A fake
    /// mailbox receives it at the right path and body size, and answers 204.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_publisher_sends_its_record_to_a_mailbox_without_a_control_plane() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap();
                request.extend_from_slice(&buf[..n]);
                if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&request[..end]).to_string();
                    let length: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if request.len() >= end + 4 + length {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
            let _ = seen_tx.send(request);
        });

        let state_dir = tempfile::tempdir().unwrap();
        let state_path = state_dir.path().join("endpoint-signed-at");
        let settings = Settings {
            targets: vec![
                publisher::parse_mailbox_url(&format!("http://127.0.0.1:{port}")).unwrap(),
            ],
            ingress_kbps: 1000,
            egress_kbps: 500,
        };
        spawn(
            settings,
            [9u8; 32],
            [7u8; 32],
            "203.0.113.7:7443".to_string(),
            state_path.clone(),
            || async { Ok([0x47u8; 32]) },
        );

        let request =
            tokio::task::spawn_blocking(move || seen_rx.recv_timeout(Duration::from_secs(15)))
                .await
                .unwrap()
                .expect("the mailbox must receive the PUT");
        let text = String::from_utf8_lossy(&request);
        assert!(
            text.starts_with("PUT /endpoint-records/"),
            "got: {}",
            &text[..text.len().min(60)]
        );
        let body = request
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|end| &request[end + 4..])
            .unwrap();
        assert!(
            body.len() > 100 && body.len() <= 1024,
            "the record is {} bytes",
            body.len()
        );
        assert!(
            read_last_signed(&state_path).is_some(),
            "signed_at must be saved before sending"
        );
    }

    #[test]
    fn a_saved_signed_at_is_read_and_an_empty_file_counts_as_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("signed");
        assert_eq!(read_last_signed(&path), None);
        fs::write(&path, "").unwrap();
        assert_eq!(read_last_signed(&path), None);
        write_last_signed(&path, 1_800_000_123).unwrap();
        assert_eq!(read_last_signed(&path), Some(1_800_000_123));
    }
}
