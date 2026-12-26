//! The Agent's endpoint-record publisher (ADR-013 amendment §2, §5b, §6): on a
//! timer it signs this Agent's record and PUTs it to each configured mailbox.
//!
//! The mailboxes are the network's published list, from the chain spec, or
//! `AGENT_ENDPOINT_MAILBOXES` in its place. With neither, publication is off.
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
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::network_mailboxes;
use agent_core::endpoint_publisher::{
    self as publisher, Connection, DeadlineStream, MailboxUrl, PublishAction, TlsConnect,
};
use agent_core::storage_record::StorageRecord;
use anyhow::{anyhow, Context, Result};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

/// How often the planner runs. The planner decides whether anything is due.
pub const TICK_SECS: u64 = 30;
/// Bound on one PUT exchange, connect to reply (PB4).
const PUT_TIMEOUT: Duration = Duration::from_secs(10);
/// How often an Agent that publishes off the network's list says so (RR11).
const OFF_THE_LIST_INTERVAL: Duration = Duration::from_secs(3600);
/// How long to wait before asking the chain for its genesis again.
const GENESIS_RETRY: Duration = Duration::from_secs(30);
/// A record's signed_at may be this far ahead of the clock (the validator's rule).
const MAX_FUTURE_SKEW_SECS: u64 = 60;

/// One mailbox and how to reach it: an `https://` mailbox is verified with its own
/// authorities only (HT2).
pub struct Target {
    pub url: MailboxUrl,
    pub tls: Option<Arc<TlsConnect>>,
}

/// Where and what to publish.
pub struct Settings {
    pub targets: Vec<Target>,
    /// The operator's own list has no mailbox of the network's published list, so
    /// validators find no record of this Agent (RR11).
    pub off_the_published_list: bool,
    pub ingress_kbps: u64,
    pub egress_kbps: u64,
}

impl Settings {
    /// The mailboxes are those of the network's published list, unless
    /// `AGENT_ENDPOINT_MAILBOXES` replaces it (ADR-013 Amendment 2). `Ok(None)` when
    /// there is neither: publication stays off. A malformed entry is refused at
    /// start; a name that does not resolve is not (PB3, resolved on each attempt).
    pub fn load(published: Option<&serde_json::Value>) -> Result<Option<Self>> {
        let raw = std::env::var("AGENT_ENDPOINT_MAILBOXES").unwrap_or_default();
        let ca_files = std::env::var("AGENT_ENDPOINT_MAILBOX_CA_FILE").unwrap_or_default();
        let allow_http = std::env::var("AGENT_ALLOW_HTTP_MAILBOXES").is_ok_and(|on| on == "true");
        let Some((targets, off_the_published_list)) =
            choose_targets(&raw, &ca_files, allow_http, published)?
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            targets,
            off_the_published_list,
            ingress_kbps: parse_kbps("AGENT_ENDPOINT_INGRESS_KBPS")?,
            egress_kbps: parse_kbps("AGENT_ENDPOINT_EGRESS_KBPS")?,
        }))
    }
}

/// The mailboxes to publish to, and whether an own list misses the published one.
fn choose_targets(
    own: &str,
    ca_files: &str,
    allow_http: bool,
    published: Option<&serde_json::Value>,
) -> Result<Option<(Vec<Target>, bool)>> {
    let published = published
        .map(network_mailboxes::parse)
        .transpose()
        .context("the chain spec")?;
    if let Some(list) = &published {
        info!(
            mailboxes = list.entries.len(),
            hash = %list.hash,
            "the chain spec publishes a mailbox list"
        );
    }
    if own.trim().is_empty() {
        return published
            .map(|list| {
                let targets = list
                    .entries
                    .into_iter()
                    .map(|entry| {
                        Ok(Target {
                            tls: Some(tls_connector(entry.ca_pem.as_bytes())?),
                            url: entry.url,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok((targets, false))
            })
            .transpose();
    }
    let targets = own_targets(own, ca_files, allow_http)?;
    let off_the_list = published.is_some_and(|list| {
        warn!("AGENT_ENDPOINT_MAILBOXES replaces the network's published mailbox list");
        !list.entries.iter().any(|entry| {
            targets.iter().any(|target| {
                network_mailboxes::identity(&target.url) == network_mailboxes::identity(&entry.url)
            })
        })
    });
    Ok(Some((targets, off_the_list)))
}

/// An operator's own list: comma-separated URLs, and the CA file of each in the same
/// order. One CA file serves them all.
fn own_targets(urls: &str, ca_files: &str, allow_http: bool) -> Result<Vec<Target>> {
    if allow_http {
        warn!("AGENT_ALLOW_HTTP_MAILBOXES=true: mailboxes may be plain http, for a dev run only");
    }
    let split = |list: &str| -> Vec<String> {
        list.split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    };
    let (urls, files) = (split(urls), split(ca_files));
    anyhow::ensure!(
        files.len() <= 1 || files.len() == urls.len(),
        "AGENT_ENDPOINT_MAILBOX_CA_FILE names {} files for {} mailboxes: give one per mailbox, in the same order",
        files.len(),
        urls.len()
    );
    urls.iter()
        .enumerate()
        .map(|(index, url)| {
            // The entry is named by its place: the text could hold a password (RR9g).
            let url = publisher::parse_mailbox_url(url, allow_http).map_err(|error| {
                anyhow!("AGENT_ENDPOINT_MAILBOXES entry {}: {error}", index + 1)
            })?;
            let tls = if url.tls {
                let path = files.get(index).or(files.first()).context(
                    "AGENT_ENDPOINT_MAILBOX_CA_FILE is required with https:// mailboxes: the PEM certificate that signs each one's",
                )?;
                let bundle = fs::read(path)
                    .with_context(|| format!("read AGENT_ENDPOINT_MAILBOX_CA_FILE {path}"))?;
                Some(tls_connector(&bundle).context("AGENT_ENDPOINT_MAILBOX_CA_FILE")?)
            } else {
                None
            };
            Ok(Target { url, tls })
        })
        .collect()
}

/// The TLS side of an `https://` mailbox: the certificates in `ca_bundle` are the
/// only authorities, with the Agent's one TLS policy (ADR-048: TLS 1.3, X25519,
/// Ed25519 certificates).
pub(crate) fn tls_connector(ca_bundle: &[u8]) -> Result<Arc<TlsConnect>> {
    let roots = crate::mtls::load_root_store(ca_bundle)?;
    anyhow::ensure!(!roots.is_empty(), "the bundle holds no PEM certificate");
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            agent_tls::openinfra_crypto_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    );
    Ok(Arc::new(move |mut stream: DeadlineStream, name: &str| {
        let name = rustls::pki_types::ServerName::try_from(name.to_string())
            .map_err(std::io::Error::other)?;
        let mut connection = rustls::ClientConnection::new(Arc::clone(&config), name)
            .map_err(std::io::Error::other)?;
        while connection.is_handshaking() {
            connection.complete_io(&mut stream)?;
        }
        Ok(Box::new(rustls::StreamOwned::new(connection, stream)) as Box<dyn Connection>)
    }))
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
    // PB8: the leaf is taken with the same parser the listener loads the
    // certificate with (mtls::load_cert_chain), so the pin is of the certificate
    // the listener serves, not of a second reading of the same file.
    let chain = crate::mtls::load_cert_chain(certificate_pem.as_bytes())?;
    let leaf = chain
        .first()
        .ok_or_else(|| anyhow!("the serving certificate PEM holds no certificate"))?;
    let (_, certificate) = x509_parser::parse_x509_certificate(leaf.as_ref())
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

/// Whether a record signed at `signed_at` is `sign_again` seconds old or more.
fn sign_again_due(sign_again: Option<u64>, signed_at: Option<u64>, now: u64) -> bool {
    matches!((sign_again, signed_at), (Some(age), Some(at)) if now.saturating_sub(at) >= age)
}

/// Whether this Agent signed a statement at most `lifetime` seconds ago, by the publisher's saved
/// signed_at: such a statement may still be served.
pub fn signed_within(state_path: &Path, lifetime: u64) -> bool {
    read_last_signed(state_path).is_some_and(|at| unix_now().saturating_sub(at) < lifetime)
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
    path: String,
    wire: Vec<u8>,
    signed_at: u64,
    /// PB7: one entry per mailbox (same order as the targets). One mailbox that
    /// accepted does not hold back the others, and one that refuses is retried.
    mailboxes: Vec<PutState>,
}

/// PB7b: what the publisher knows about one mailbox's copy of the held record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PutState {
    /// When this mailbox last accepted the record (204), if it ever did.
    accepted: Option<u64>,
    /// Refusals or failures since the last accepted PUT.
    failures: u32,
    /// The earliest time the next PUT to this mailbox is due.
    next_try: u64,
}

impl PutState {
    pub(crate) const NEW: PutState = PutState {
        accepted: None,
        failures: 0,
        next_try: 0,
    };
}

/// PB7b: the wait after `failures` consecutive failures: 30 s, 60 s, 120 s, 240 s,
/// then the full resend interval. A failure is retried soon, because a first PUT
/// is often refused while the mailbox's provider list is still being read.
pub(crate) fn retry_after(failures: u32) -> u64 {
    let shift = failures.saturating_sub(1).min(4);
    (30u64 << shift).min(publisher::RESEND_INTERVAL_SECS)
}

/// PB7b: the state after one PUT attempt at `now`. Only an accepted PUT gives the
/// full resend interval; a failure waits `retry_after`.
pub(crate) fn after_put(state: PutState, now: u64, accepted: bool) -> PutState {
    if accepted {
        PutState {
            accepted: Some(now),
            failures: 0,
            next_try: now + publisher::RESEND_INTERVAL_SECS,
        }
    } else {
        let failures = state.failures.saturating_add(1);
        PutState {
            accepted: state.accepted,
            failures,
            next_try: now + retry_after(failures),
        }
    }
}

/// Runs the publisher until the process exits. `genesis` is asked for the chain's
/// The chain's genesis hash, asked for until it answers (PB1): the embedded light
/// client answers only once it has synced. Each failure is logged and retried after
/// `retry`.
async fn await_genesis<G, Fut>(genesis: G, retry: Duration) -> [u8; 32]
where
    G: Fn() -> Fut,
    Fut: Future<Output = Result<[u8; 32]>>,
{
    loop {
        match genesis().await {
            Ok(hash) => return hash,
            Err(error) => {
                warn!(%error, "endpoint publisher: the chain genesis is not available yet; retrying");
                tokio::time::sleep(retry).await;
            }
        }
    }
}

/// Runs the publisher until the process exits. `genesis` is asked for the chain's
/// genesis hash and retried until it answers (see `await_genesis`). Errors are
/// logged and the next tick retries.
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
    if settings.off_the_published_list {
        tokio::spawn(async {
            let mut ticker = tokio::time::interval(OFF_THE_LIST_INTERVAL);
            loop {
                ticker.tick().await;
                error!("endpoint publisher: none of AGENT_ENDPOINT_MAILBOXES is on the network's published list: validators that follow the list find no record of this Agent and score it failed. Add a mailbox of the list, or unset AGENT_ENDPOINT_MAILBOXES");
            }
        });
    }
    let key = SigningKey::from_bytes(&identity_seed);
    let (ingress_kbps, egress_kbps) = (settings.ingress_kbps, settings.egress_kbps);
    let sign = move |chain_genesis, signed_at| {
        let (wire, provider) = publisher::sign_record(
            &key,
            chain_genesis,
            signed_at,
            &endpoint,
            ingress_kbps,
            egress_kbps,
            served_pin,
        )?;
        Ok((format!("/endpoint-records/{}", hex::encode(provider)), wire))
    };
    publish_records(
        "endpoint",
        settings.targets,
        state_path,
        None,
        genesis,
        sign,
    );
}

/// Publishes the storage node record of ADR-068 Amendment 3 to the same
/// mailboxes, as `spawn` does the endpoint record. `account` is the provider's
/// account, which after a key rotation is not the key that signs.
pub fn spawn_storage<G, Fut>(
    settings: Settings,
    identity_seed: [u8; 32],
    account: [u8; 32],
    address: String,
    state_path: PathBuf,
    genesis: G,
) where
    G: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = Result<[u8; 32]>> + Send,
{
    let key = SigningKey::from_bytes(&identity_seed);
    let path = format!("/storage-records/{}", hex::encode(account));
    let sign = move |chain_genesis, signed_at| {
        let record = StorageRecord {
            chain_genesis,
            provider_account: account,
            provider_public_key: key.verifying_key().to_bytes(),
            signed_at,
            address: address.clone(),
        };
        Ok((path.clone(), record.sign(&key)?))
    };
    publish_records("storage", settings.targets, state_path, None, genesis, sign);
}

/// Publishes the signer statement of ADR-052 amendment 2 to the same mailboxes, as `spawn_storage`
/// does the storage record. Only started when the provider enforces image signers: a provider that
/// does not enforce publishes nothing, or takes back a statement that is still valid (`enforces`
/// false). Each statement lives `PUBLISH_LIFETIME_SECS` and is signed again at half of it, so a
/// mailbox always holds one that is in force.
pub fn spawn_signer<G, Fut>(
    settings: Settings,
    composite: agent_core::composite::CompositeKeyPair,
    ed25519: [u8; 32],
    account: [u8; 32],
    enforces: bool,
    state_path: PathBuf,
    genesis: G,
) where
    G: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = Result<[u8; 32]>> + Send,
{
    let path = agent_core::signer_statement::publish_path(&ed25519);
    let sign = move |chain_genesis: [u8; 32], signed_at: u64| {
        let statement = agent_core::signer_statement::Statement {
            genesis: chain_genesis,
            account,
            policy_version: agent_core::signer_statement::POLICY_VERSION,
            // A reader refuses a statement issued after its own time: leave room for clocks that differ.
            issued: signed_at.saturating_sub(MAX_FUTURE_SKEW_SECS),
            expires: signed_at + agent_core::signer_statement::PUBLISH_LIFETIME_SECS,
            enforces,
        };
        let wire = agent_core::signer_statement::sign_statement(&composite, &statement)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        Ok((path.clone(), wire))
    };
    publish_records(
        "signer",
        settings.targets,
        state_path,
        Some(agent_core::signer_statement::PUBLISH_LIFETIME_SECS / 2),
        genesis,
        sign,
    );
}

/// The publisher itself: `sign` gives the path on a mailbox and the signed
/// bytes of a record of this `kind`, for a genesis and a `signed_at`. `sign_again` is for a record
/// that lives less than an endpoint record: how old it may get before a new one is signed.
fn publish_records<G, Fut, S>(
    kind: &'static str,
    targets: Vec<Target>,
    state_path: PathBuf,
    sign_again: Option<u64>,
    genesis: G,
    sign: S,
) where
    G: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = Result<[u8; 32]>> + Send,
    S: Fn([u8; 32], u64) -> Result<(String, Vec<u8>)> + Send + 'static,
{
    tokio::spawn(async move {
        let chain_genesis = await_genesis(genesis, GENESIS_RETRY).await;
        let mut held: Option<Held> = None;
        let mut ticker = tokio::time::interval(Duration::from_secs(TICK_SECS));
        info!(kind, mailboxes = targets.len(), "record publisher started");
        loop {
            ticker.tick().await;
            let now = unix_now();
            let action = publisher::next_action(
                held.as_ref().map(|h| h.signed_at),
                // The oldest PUT over all mailboxes: a mailbox never reached (None)
                // makes the record due, so it is sent again.
                held.as_ref()
                    .and_then(|h| h.mailboxes.iter().map(|m| m.accepted).min().flatten()),
                now,
                // The served key is fixed for this process (PB2): a change needs a restart. A
                // short-lived record is signed again on its own, shorter rule.
                sign_again_due(sign_again, held.as_ref().map(|h| h.signed_at), now),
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
                        kind,
                        saved = last,
                        now,
                        "record publisher: the saved signed_at is ahead of the clock; not signing until it catches up"
                    );
                    continue;
                }
                let signed_at = publisher::next_signed_at(now, last);
                // Save before any byte is sent: a restart must not reuse it.
                if let Err(error) = write_last_signed(&state_path, signed_at) {
                    warn!(kind, %error, "record publisher: signed_at could not be saved; not publishing");
                    continue;
                }
                match sign(chain_genesis, signed_at) {
                    Ok((path, wire)) => {
                        held = Some(Held {
                            path,
                            wire,
                            signed_at,
                            mailboxes: vec![PutState::NEW; targets.len()],
                        })
                    }
                    Err(error) => {
                        warn!(kind, %error, "record publisher: the record could not be signed");
                        continue;
                    }
                }
            }
            let Some(record) = held.as_mut() else {
                continue;
            };
            // PB7: each mailbox that is due gets the record on its own blocking task,
            // in parallel (PB4). The name is resolved inside that task, all its
            // addresses are tried, and the whole attempt is bounded by PUT_TIMEOUT.
            // A mailbox is due when its own last PUT is a resend interval old.
            let mut puts = Vec::new();
            for (index, target) in targets.iter().enumerate() {
                if now < record.mailboxes[index].next_try {
                    continue;
                }
                let mailbox = target.url.clone();
                let path = record.path.clone();
                let wire = record.wire.clone();
                let host = mailbox.host_header.clone();
                let tls = target.tls.clone();
                puts.push((
                    index,
                    host,
                    tokio::task::spawn_blocking(move || {
                        publisher::put_to_mailbox_at(
                            &mailbox,
                            &path,
                            &wire,
                            PUT_TIMEOUT,
                            tls.as_deref(),
                        )
                    }),
                ));
            }
            for (index, host, put) in puts {
                // The bound covers a lookup that hangs, which the blocking task cannot
                // be cancelled from: the loop stops waiting for it and moves on.
                let accepted = match tokio::time::timeout(PUT_TIMEOUT + Duration::from_secs(2), put)
                    .await
                {
                    Ok(Ok(Ok(()))) => true,
                    Ok(Ok(Err(error))) => {
                        warn!(kind, mailbox = %host, %error, "record publisher: a mailbox refused or was unreachable; retrying after a backoff");
                        false
                    }
                    Ok(Err(error)) => {
                        warn!(kind, mailbox = %host, %error, "record publisher: the PUT task failed");
                        false
                    }
                    Err(_) => {
                        warn!(kind, mailbox = %host, "record publisher: a mailbox did not answer in time");
                        false
                    }
                };
                record.mailboxes[index] = after_put(record.mailboxes[index], now, accepted);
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

    /// A fake mailbox: it takes one request, answers 204 and sends the raw
    /// request bytes back through the channel.
    fn fake_mailbox() -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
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
        (port, seen_rx)
    }

    #[test]
    fn a_short_lived_record_is_signed_again_before_it_expires() {
        let life = agent_core::signer_statement::PUBLISH_LIFETIME_SECS;
        let again = Some(life / 2);
        assert!(!sign_again_due(again, None, 5000));
        assert!(!sign_again_due(again, Some(5000), 5000 + life / 2 - 1));
        assert!(sign_again_due(again, Some(5000), 5000 + life / 2));
        assert!(!sign_again_due(None, Some(5000), 5000 + life));
        assert_eq!(
            publisher::next_action(
                Some(5000),
                Some(5000 + life / 2 - 1),
                5000 + life / 2,
                sign_again_due(again, Some(5000), 5000 + life / 2)
            ),
            PublishAction::Sign
        );
    }

    #[test]
    fn only_a_statement_that_may_still_be_served_is_taken_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("signer-signed-at");
        assert!(!signed_within(&path, 1800), "never published");
        write_last_signed(&path, unix_now() - 60).unwrap();
        assert!(signed_within(&path, 1800));
        write_last_signed(&path, unix_now() - 1800).unwrap();
        assert!(!signed_within(&path, 1800), "it has expired");
    }

    /// ADR-049 Amendment 6: after a rotation the identity seed holds the new
    /// key, and the account stays the same. The publisher is given only the
    /// seed and never reads the account, so it signs and PUTs under the new
    /// key. Nothing compares the account with the key, so nothing can skip.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_rotated_key_publishes_its_record_under_the_new_key() {
        let (port, seen_rx) = fake_mailbox();
        let state_dir = tempfile::tempdir().unwrap();
        let state_path = state_dir.path().join("endpoint-signed-at");
        let settings = Settings {
            targets: own_targets(&format!("http://127.0.0.1:{port}"), "", true).unwrap(),
            off_the_published_list: false,
            ingress_kbps: 1000,
            egress_kbps: 500,
        };
        let rotated_seed = [10u8; 32];
        spawn(
            settings,
            rotated_seed,
            [7u8; 32],
            "203.0.113.7:7443".to_string(),
            state_path.clone(),
            || async { Ok([0x47u8; 32]) },
        );

        let request =
            tokio::task::spawn_blocking(move || seen_rx.recv_timeout(Duration::from_secs(15)))
                .await
                .unwrap()
                .expect("the mailbox must receive the PUT for the rotated key");
        let provider = SigningKey::from_bytes(&rotated_seed)
            .verifying_key()
            .to_bytes();
        let hex: String = provider.iter().map(|b| format!("{b:02x}")).collect();
        let text = String::from_utf8_lossy(&request);
        assert!(
            text.starts_with(&format!("PUT /endpoint-records/{hex} ")),
            "the PUT must go under the new key, got: {}",
            &text[..text.len().min(80)]
        );
        let body = request
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|end| &request[end + 4..])
            .unwrap();
        let record =
            agent_core::endpoint_record::EndpointRecord::verify(body, [0x47u8; 32], unix_now())
                .expect("the rotated key's record must verify");
        assert_eq!(record.provider_public_key, provider);
    }

    /// PB1: the publisher runs with no Control Plane and sends its PUT. A fake
    /// mailbox receives it at the right path and body size, and answers 204.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_publisher_sends_its_record_to_a_mailbox_without_a_control_plane() {
        let (port, seen_rx) = fake_mailbox();
        let state_dir = tempfile::tempdir().unwrap();
        let state_path = state_dir.path().join("endpoint-signed-at");
        let settings = Settings {
            targets: own_targets(&format!("http://127.0.0.1:{port}"), "", true).unwrap(),
            off_the_published_list: false,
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
        // PB9: the PUT body is a record a validator would accept: it decodes and
        // verifies against the genesis the publisher was given, it is signed by
        // this provider's key, and it carries the configured endpoint and the pin.
        let record =
            agent_core::endpoint_record::EndpointRecord::verify(body, [0x47u8; 32], unix_now())
                .expect("the mailbox's record must verify");
        let provider = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(record.provider_public_key, provider);
        assert_eq!(record.endpoint, "203.0.113.7:7443");
        assert_eq!(record.key_pin, [7u8; 32]);
        assert_eq!((record.ingress_kbps, record.egress_kbps), (1000, 500));
    }

    /// ADR-068 Amendment 3: the same publisher carries the storage record,
    /// under the account, which is not the signing key after a rotation.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_publisher_sends_the_storage_record_under_the_account() {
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
                let head = request.windows(4).position(|w| w == b"\r\n\r\n");
                let whole = head.is_some_and(|end| {
                    String::from_utf8_lossy(&request[..end])
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .is_some_and(|length| request.len() >= end + 4 + length)
                });
                if whole || n == 0 {
                    break;
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
            let _ = seen_tx.send(request);
        });

        let state_dir = tempfile::tempdir().unwrap();
        let settings = Settings {
            targets: own_targets(&format!("http://127.0.0.1:{port}"), "", true).unwrap(),
            off_the_published_list: false,
            ingress_kbps: 0,
            egress_kbps: 0,
        };
        let account = [0xacu8; 32];
        spawn_storage(
            settings,
            [9u8; 32],
            account,
            "203.0.113.7:50060".to_string(),
            state_dir.path().join("storage-signed-at"),
            || async { Ok([0x47u8; 32]) },
        );
        let request =
            tokio::task::spawn_blocking(move || seen_rx.recv_timeout(Duration::from_secs(15)))
                .await
                .unwrap()
                .expect("the mailbox must receive the PUT");
        let line = format!("PUT /storage-records/{} ", hex::encode(account));
        assert!(request.starts_with(line.as_bytes()));
        let body = request
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|end| &request[end + 4..])
            .unwrap();
        let record = StorageRecord::verify(body, [0x47u8; 32], unix_now())
            .expect("the mailbox's record must verify");
        let key = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(record.provider_public_key, key);
        assert_eq!(record.provider_account, account);
        assert_eq!(record.address, "203.0.113.7:50060");
    }

    fn mailbox_authority() -> (rcgen::Certificate, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        (params.self_signed(&key).unwrap(), key)
    }

    /// Serves one TLS connection with a certificate for `name` and answers 204.
    /// Returns the port and what the client sent, if the handshake completed.
    fn tls_mailbox(
        authority: &(rcgen::Certificate, rcgen::KeyPair),
        name: &str,
    ) -> (u16, std::thread::JoinHandle<std::io::Result<Vec<u8>>>) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let certificate = rcgen::CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&key, &authority.0, &authority.1)
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            agent_tls::openinfra_crypto_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept()?;
            let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, stream);
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            while !seen.ends_with(b"the record") {
                match stream.read(&mut buf)? {
                    0 => break,
                    n => seen.extend_from_slice(&buf[..n]),
                }
            }
            stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")?;
            stream.flush()?;
            Ok(seen)
        });
        (port, server)
    }

    /// RR9f: the record goes to an https mailbox only when the configured
    /// authority signed its certificate, for the configured address.
    #[test]
    fn an_https_mailbox_is_verified_before_the_record_is_sent() {
        let trusted = mailbox_authority();
        let tls = tls_connector(trusted.0.pem().as_bytes()).unwrap();
        let put = |port: u16| {
            let url = format!("https://127.0.0.1:{port}");
            publisher::publish_to_mailbox(
                &publisher::parse_mailbox_url(&url, false).unwrap(),
                &[1; 32],
                b"the record",
                Duration::from_secs(5),
                Some(tls.as_ref()),
            )
        };

        let (port, server) = tls_mailbox(&trusted, "127.0.0.1");
        assert_eq!(put(port), Ok(()));
        assert!(server.join().unwrap().unwrap().ends_with(b"the record"));

        for (authority, name) in [(&mailbox_authority(), "127.0.0.1"), (&trusted, "127.0.0.2")] {
            let (port, server) = tls_mailbox(authority, name);
            assert!(matches!(put(port), Err(publisher::PublishError::Tls(_))));
            assert!(
                server.join().unwrap().is_err(),
                "the record must not be sent"
            );
        }
    }

    /// RR11, HT2: the published list is used by default, each entry with its own
    /// authority; an own list replaces it, and one that misses it is reported.
    #[test]
    fn the_published_list_is_used_unless_the_operator_replaces_it() {
        let (a, b) = (mailbox_authority(), mailbox_authority());
        let (port_a, server_a) = tls_mailbox(&a, "127.0.0.1");
        // The second mailbox shows a certificate signed by the first one's authority.
        let (port_b, server_b) = tls_mailbox(&a, "127.0.0.1");
        let published = serde_json::json!([
            {"url": format!("https://127.0.0.1:{port_a}"), "ca": a.0.pem().replace("\r\n", "\n"), "operator": "A"},
            {"url": format!("https://127.0.0.1:{port_b}"), "ca": b.0.pem().replace("\r\n", "\n"), "operator": "B"},
        ]);
        let choose = |own: &str, list| choose_targets(own, "", true, list);

        let (targets, off) = choose("", Some(&published)).unwrap().unwrap();
        assert!(!off && targets.len() == 2);
        let put = |target: &Target| {
            publisher::publish_to_mailbox(
                &target.url,
                &[1; 32],
                b"the record",
                Duration::from_secs(5),
                target.tls.as_deref(),
            )
        };
        assert_eq!(put(&targets[0]), Ok(()));
        assert!(server_a.join().unwrap().is_ok());
        assert!(matches!(
            put(&targets[1]),
            Err(publisher::PublishError::Tls(_))
        ));
        assert!(server_b.join().unwrap().is_err());

        let shared = format!("http://other.example,http://127.0.0.1:{port_a}");
        let (targets, off) = choose(&shared, Some(&published)).unwrap().unwrap();
        assert!(!off && targets.len() == 2);
        assert!(
            choose("http://other.example", Some(&published))
                .unwrap()
                .unwrap()
                .1
        );
        assert!(!choose("http://other.example", None).unwrap().unwrap().1);
        assert!(choose("", None).unwrap().is_none());
        assert!(choose("", Some(&serde_json::json!([]))).is_err());
    }

    #[test]
    fn an_own_list_takes_one_ca_file_per_mailbox_or_one_for_all() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ca.pem");
        fs::write(&file, mailbox_authority().0.pem()).unwrap();
        let file = file.display();
        let urls = "https://a.example,https://b.example";
        assert!(own_targets(urls, &format!("{file}"), false).is_ok());
        assert!(own_targets(urls, &format!("{file},{file}"), false).is_ok());
        assert!(own_targets(urls, &format!("{file},{file},{file}"), false).is_err());
        assert!(own_targets(urls, "", false).is_err());
    }

    #[test]
    fn a_ca_bundle_with_no_certificate_is_refused() {
        assert!(tls_connector(b"not PEM").is_err());
    }

    /// PB7b: only an accepted PUT gives the full resend interval; a refused one is
    /// retried after 30 s, then 60 s, 120 s, 240 s, and the interval at most.
    #[test]
    fn a_refused_put_is_retried_soon_and_only_an_accepted_one_waits_the_interval() {
        let now = 1_000u64;
        let refused = after_put(PutState::NEW, now, false);
        assert_eq!(refused.next_try, now + 30);
        assert_eq!(refused.accepted, None);
        let again = after_put(refused, now + 30, false);
        assert_eq!(again.next_try, now + 30 + 60);
        let accepted = after_put(again, now + 90, true);
        assert_eq!(
            accepted.next_try,
            now + 90 + publisher::RESEND_INTERVAL_SECS
        );
        assert_eq!(accepted.failures, 0);
        assert_eq!(accepted.accepted, Some(now + 90));
        let waits: Vec<u64> = (1..=6).map(retry_after).collect();
        assert_eq!(
            waits,
            vec![
                30,
                60,
                120,
                240,
                publisher::RESEND_INTERVAL_SECS,
                publisher::RESEND_INTERVAL_SECS
            ]
        );
    }

    /// PB7b: a failure after an accepted PUT keeps the time of that acceptance, so the
    /// Agent's own "every mailbox accepted recently" check still sees it.
    #[test]
    fn a_failure_after_an_accepted_put_keeps_the_acceptance_time() {
        let accepted = after_put(PutState::NEW, 500, true);
        let failed = after_put(accepted, 900, false);
        assert_eq!(failed.accepted, Some(500));
        assert_eq!(failed.failures, 1);
    }

    /// PB9: the genesis is asked for again after each failure, until it answers.
    #[tokio::test]
    async fn the_genesis_is_retried_until_it_answers() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&calls);
        let genesis = move || {
            let counter = std::sync::Arc::clone(&counter);
            async move {
                let call = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if call < 2 {
                    Err(anyhow!("the light client is not synced"))
                } else {
                    Ok([0x47u8; 32])
                }
            }
        };
        assert_eq!(
            await_genesis(genesis, Duration::from_millis(1)).await,
            [0x47u8; 32]
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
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
