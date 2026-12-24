//! ADR-069 Amendment 3: the Agent's side of the signed lease endpoint record.
//!
//! What this module does, and nothing else: sign a record with the provider's present
//! key, keep the last signed_at on disk so it strictly rises (also across restarts and
//! a clock that moved back), and decide when a record must be published again. It
//! does not send anything; the HTTP publish is the caller's job.
//!
//! Rules (Amendment 3, "Who publishes, and when"):
//! - publish at start, on a change of address, at once on a change of signing key,
//!   and when less than a third of the lifetime remains;
//! - the same signed bytes are sent again every 300 s while the record is valid
//!   (re-sending does not sign again);
//! - nothing is signed while the saved signed_at is more than 60 s ahead of the clock.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer, SigningKey};

use std::time::Duration;

use crate::endpoint_publisher::{
    parse_mailbox_url, put_to_mailbox_at, MailboxUrl, PublishError as MailboxPublishError,
    TlsConnect,
};
use crate::lease_endpoint_record::LeaseRecord;

/// A saved signed_at more than this many seconds ahead of the clock blocks signing.
pub const FUTURE_SKEW_SECS: u64 = 60;
/// A held record is sent again at this interval while it is valid.
pub const RESEND_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishError {
    /// The saved signed_at is too far ahead of the clock: signing is refused.
    ClockBehindSaved { saved: u64, now: u64 },
    /// The saved state could not be read or written.
    Store(String),
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PublishError::ClockBehindSaved { saved, now } => write!(
                f,
                "saved signed_at {saved} is more than {FUTURE_SKEW_SECS} s ahead of the clock {now}; not signing"
            ),
            PublishError::Store(e) => write!(f, "lease record state: {e}"),
        }
    }
}

/// The last signed_at used for each lease, kept on disk (LP1: one value per lease,
/// dropped when the lease ends). A value is never shared between leases, so many leases
/// signed in one second do not push each other ahead.
#[derive(Debug, Clone)]
pub struct SignedAtStore {
    path: PathBuf,
    /// LP5: one lock for the whole file. Clones share it, so two leases prepared at
    /// the same time cannot lose each other's value.
    lock: Arc<Mutex<()>>,
}

impl SignedAtStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Arc::new(Mutex::new(())),
        }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn read_all(&self) -> Result<BTreeMap<u64, u64>, PublishError> {
        let store = |e: String| PublishError::Store(format!("{}: {e}", self.path.display()));
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(store(e.to_string())),
        };
        let mut all = BTreeMap::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let mut parts = line.split_whitespace();
            let lease = parts.next().and_then(|v| v.parse::<u64>().ok());
            let value = parts.next().and_then(|v| v.parse::<u64>().ok());
            match (lease, value, parts.next()) {
                (Some(l), Some(v), None) => {
                    all.insert(l, v);
                }
                _ => return Err(store(format!("unreadable line {line:?}"))),
            }
        }
        Ok(all)
    }

    /// Writes the whole map through a temporary file, synced, then renamed over the old one.
    fn write_all(&self, all: &BTreeMap<u64, u64>) -> Result<(), PublishError> {
        let store =
            |e: std::io::Error| PublishError::Store(format!("{}: {e}", self.path.display()));
        let tmp = self.path.with_extension("tmp");
        let mut text = String::new();
        for (lease, value) in all {
            text.push_str(&format!("{lease} {value}\n"));
        }
        let mut f = fs::File::create(&tmp).map_err(store)?;
        f.write_all(text.as_bytes()).map_err(store)?;
        f.sync_all().map_err(store)?;
        drop(f);
        fs::rename(&tmp, &self.path).map_err(store)?;
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }

    /// The saved signed_at of `lease`, or 0 when none is saved. An unreadable file is an
    /// error: the Agent does not start again at 0.
    pub fn load(&self, lease: u64) -> Result<u64, PublishError> {
        let _g = self.guard();
        self.load_unlocked(lease)
    }

    pub fn save(&self, lease: u64, value: u64) -> Result<(), PublishError> {
        let _g = self.guard();
        self.save_unlocked(lease, value)
    }

    /// Every lease with a saved value, as the file holds it (LP10: a restart walks the file).
    pub fn leases(&self) -> Result<Vec<u64>, PublishError> {
        let _g = self.guard();
        Ok(self.read_all()?.keys().copied().collect())
    }

    /// Drops the value of a lease that has ended.
    pub fn forget(&self, lease: u64) -> Result<(), PublishError> {
        let _g = self.guard();
        let mut all = self.read_all()?;
        if all.remove(&lease).is_some() {
            self.write_all(&all)?;
        }
        Ok(())
    }

    fn load_unlocked(&self, lease: u64) -> Result<u64, PublishError> {
        Ok(self.read_all()?.get(&lease).copied().unwrap_or(0))
    }

    fn save_unlocked(&self, lease: u64, value: u64) -> Result<(), PublishError> {
        let mut all = self.read_all()?;
        all.insert(lease, value);
        self.write_all(&all)
    }
}

/// The signed_at for a new record: now, but never at or below the saved value. Refused
/// when the result itself, not only the saved value, would be more than the skew ahead
/// of now (LP1: readers refuse a record that far ahead).
pub fn next_signed_at(saved: u64, now: u64) -> Result<u64, PublishError> {
    // LP6: a saved value at u64::MAX (a damaged file) has no successor: refused, not wrapped.
    let Some(successor) = saved.checked_add(1) else {
        return Err(PublishError::ClockBehindSaved { saved, now });
    };
    let candidate = now.max(successor);
    if candidate > now + FUTURE_SKEW_SECS {
        return Err(PublishError::ClockBehindSaved { saved, now });
    }
    Ok(candidate)
}

/// The one way to make a record that may be sent (LP2): the shape is checked, the
/// signed_at is chosen and saved to disk, and only then is the record signed. A caller
/// cannot sign without saving, and cannot save a value it did not sign.
pub fn prepare_record(
    store: &SignedAtStore,
    mut record: LeaseRecord,
    present_seed: &[u8; 32],
    now: u64,
) -> Result<Vec<u8>, PublishError> {
    if let Some(rule) = record.shape_fault() {
        return Err(PublishError::Store(format!(
            "the record's shape is refused: {rule}"
        )));
    }
    // LP5: the load, the choice and the save happen under one lock, so no other lease
    // can read the file between them.
    let _g = store.guard();
    let saved = store.load_unlocked(record.lease_id)?;
    record.signed_at = next_signed_at(saved, now)?;
    store.save_unlocked(record.lease_id, record.signed_at)?;
    Ok(sign_record(&record, present_seed))
}

/// Signs the record's signed bytes with the provider's present key and returns the wire form
/// (signed bytes followed by the 64-byte signature), which is what the mailboxes store.
fn sign_record(record: &LeaseRecord, present_seed: &[u8; 32]) -> Vec<u8> {
    let signed = record.signed_bytes();
    let signature = SigningKey::from_bytes(present_seed)
        .sign(&signed)
        .to_bytes();
    let mut wire = signed;
    wire.extend_from_slice(&signature);
    wire
}

/// What is currently published: the wire bytes and the fields that decide a republish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    pub wire: Vec<u8>,
    /// The container port the held record carries (zero for version 1).
    pub container_port: u16,
    pub signed_at: u64,
    pub lifetime: u32,
    pub key: [u8; 32],
    pub host_port: String,
    pub port: u16,
    pub key_fingerprint: [u8; 32],
    /// The earliest time the next send is due. A delivered record is sent again after
    /// RESEND_SECS; a refused one waits `retry_wait(failures)` (LP9).
    pub next_try: u64,
    pub failures: u32,
}

/// The wait after `failures` refused sends in a row: 5 s, doubling, capped at RESEND_SECS.
pub fn retry_wait(failures: u32) -> u64 {
    (5u64 << failures.min(10)).min(RESEND_SECS)
}

/// Why a publish is due now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    Start,
    KeyChanged,
    AddressChanged,
    /// The port or the key fingerprint changed (LP8): the gateways must get the new value now.
    RecordChanged,
    LifetimeThird,
    Resend,
}

/// Decides whether a publish is due. `current` is None before the first publish.
/// The order of the checks is the order of urgency; a key change wins over an address change.
pub fn due(current: Option<&Published>, key: [u8; 32], spec: &LeaseSpec, now: u64) -> Option<Due> {
    let Some(p) = current else {
        return Some(Due::Start);
    };
    if p.key != key {
        return Some(Due::KeyChanged);
    }
    if p.host_port != spec.host_port {
        return Some(Due::AddressChanged);
    }
    if p.port != spec.port
        || p.container_port != spec.container_port
        || p.key_fingerprint != spec.key_fingerprint
    {
        return Some(Due::RecordChanged);
    }
    let end = p.signed_at + u64::from(p.lifetime);
    if now + u64::from(p.lifetime) / 3 >= end {
        return Some(Due::LifetimeThird);
    }
    if now >= p.next_try {
        return Some(Due::Resend);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR: &str = include_str!(
        "../../../../control-plane/internal/gateway/testdata/lease-endpoint-record-v1.json"
    );

    fn field(name: &str) -> String {
        let key = format!("\"{name}\": \"");
        let start = VECTOR.find(&key).expect("field") + key.len();
        let end = start + VECTOR[start..].find('"').expect("end");
        VECTOR[start..end].to_string()
    }

    fn num(name: &str) -> u64 {
        let key = format!("\"{name}\": ");
        let start = VECTOR.find(&key).expect("field") + key.len();
        let rest = &VECTOR[start..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end].parse().expect("number")
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn arr32(s: &str) -> [u8; 32] {
        unhex(s).try_into().expect("32 bytes")
    }

    fn vector_record() -> LeaseRecord {
        LeaseRecord {
            genesis: arr32(&field("genesis_hex")),
            lease_id: num("lease_id"),
            provider: arr32(&field("provider_hex")),
            port: num("port") as u16,
            container_port: 0,
            key_fingerprint: arr32(&field("key_fingerprint_hex")),
            signed_at: num("signed_at"),
            lifetime: num("lifetime") as u32,
            host_port: field("host_port"),
        }
    }

    #[test]
    fn signing_the_vector_inputs_reproduces_the_shared_wire_bytes() {
        let wire = sign_record(&vector_record(), &arr32(&field("seed_hex")));
        assert_eq!(
            wire,
            unhex(&field("wire_hex")),
            "the Agent's bytes differ from the shared vector"
        );
    }

    #[test]
    fn the_signed_at_rises_even_when_the_clock_is_behind_the_saved_value() {
        assert_eq!(next_signed_at(0, 1000), Ok(1000));
        assert_eq!(next_signed_at(1000, 1000), Ok(1001));
        assert_eq!(next_signed_at(1000, 990), Ok(1001));
    }

    #[test]
    fn nothing_is_signed_while_the_saved_value_is_more_than_a_minute_ahead() {
        assert_eq!(next_signed_at(1059, 1000), Ok(1060));
        assert_eq!(
            next_signed_at(1061, 1000),
            Err(PublishError::ClockBehindSaved {
                saved: 1061,
                now: 1000
            })
        );
    }

    #[test]
    fn the_saved_value_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("lrp-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("signed_at");
        let store = SignedAtStore::new(&path);
        assert_eq!(store.load(7), Ok(0));
        store.save(7, 1_798_000_123).unwrap();
        store.save(8, 5).unwrap();
        assert_eq!(SignedAtStore::new(&path).load(7), Ok(1_798_000_123));
        store.forget(7).unwrap();
        assert_eq!(SignedAtStore::new(&path).load(7), Ok(0));
        assert_eq!(SignedAtStore::new(&path).load(8), Ok(5));
        let _ = fs::remove_dir_all(&dir);
    }

    fn held(key: [u8; 32], host_port: &str, signed_at: u64, sent_at: u64) -> Published {
        Published {
            container_port: 0,
            wire: vec![],
            signed_at,
            lifetime: 3600,
            key,
            host_port: host_port.to_string(),
            port: 8443,
            key_fingerprint: [0x0f; 32],
            next_try: sent_at + RESEND_SECS,
            failures: 0,
        }
    }

    fn lease_at(host_port: &str) -> LeaseSpec {
        LeaseSpec {
            container_port: 0,
            lease_id: 1,
            provider: [0x40; 32],
            genesis: [0x6e; 32],
            port: 8443,
            key_fingerprint: [0x0f; 32],
            lifetime: 3600,
            host_port: host_port.to_string(),
        }
    }

    #[test]
    fn a_prepared_record_is_saved_before_it_is_signed_and_verifies() {
        let dir = std::env::temp_dir().join(format!("lrp-prep-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store = SignedAtStore::new(dir.join("signed_at"));
        let seed = arr32(&field("seed_hex"));
        let mut record = vector_record();
        let now = record.signed_at;
        record.signed_at = 0;
        let wire = prepare_record(&store, record.clone(), &seed, now).unwrap();
        assert_eq!(store.load(record.lease_id), Ok(now));
        let key = SigningKey::from_bytes(&seed).verifying_key();
        let genesis = record.genesis;
        let provider = record.provider;
        let verified = crate::lease_endpoint_record::verify(
            &wire,
            &genesis,
            &provider,
            record.lease_id,
            &key,
            now,
        );
        assert!(
            verified.is_ok(),
            "the prepared record does not verify: {verified:?}"
        );
        // The next record for the same lease is strictly later.
        let second = prepare_record(&store, record.clone(), &seed, now).unwrap();
        assert_ne!(second, wire);
        assert_eq!(store.load(record.lease_id), Ok(now + 1));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_publish_triggers_follow_the_amendment() {
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let a = "203.0.113.7:8443";
        let p = held(k1, a, 1000, 1000);
        assert_eq!(due(None, k1, &lease_at(a), 1000), Some(Due::Start));
        assert_eq!(due(Some(&p), k1, &lease_at(a), 1100), None);
        assert_eq!(
            due(Some(&p), k1, &lease_at(a), 1000 + 300),
            Some(Due::Resend)
        );
        assert_eq!(
            due(Some(&p), k1, &lease_at("198.51.100.9:8443"), 1100),
            Some(Due::AddressChanged)
        );
        assert_eq!(
            due(Some(&p), k2, &lease_at("198.51.100.9:8443"), 1100),
            Some(Due::KeyChanged)
        );
        // less than a third of the lifetime (1200 s) left: 1000 + 3600 - 1200 = 3400
        assert_eq!(
            due(Some(&p), k1, &lease_at(a), 3400),
            Some(Due::LifetimeThird)
        );
        assert_eq!(due(Some(&p), k1, &lease_at(a), 1299), None);
    }

    #[test]
    fn a_changed_port_or_fingerprint_is_published_at_once() {
        let k = [1u8; 32];
        let a = "203.0.113.7:8443";
        let p = held(k, a, 1000, 1000);
        let mut port = lease_at(a);
        port.port = 9443;
        assert_eq!(due(Some(&p), k, &port, 1100), Some(Due::RecordChanged));
        let mut fp = lease_at(a);
        fp.key_fingerprint = [0x10; 32];
        assert_eq!(due(Some(&p), k, &fp, 1100), Some(Due::RecordChanged));
    }

    #[test]
    fn a_refused_record_waits_a_growing_time() {
        assert_eq!(retry_wait(0), 5);
        assert_eq!(retry_wait(1), 10);
        assert_eq!(retry_wait(3), 40);
        assert_eq!(retry_wait(20), RESEND_SECS);
    }
}

/// The largest wire record a mailbox takes for a lease (the Amendment's bound).
pub const MAX_LEASE_RECORD_BYTES: usize = 512;

/// Parses the configured mailbox URLs. An https URL is the rule. A plain http URL is
/// refused unless `dev` is set and its host is loopback. Empty input means no publish.
pub fn parse_mailboxes(urls: &[String], dev: bool) -> Result<Vec<MailboxUrl>, String> {
    urls.iter()
        .map(|raw| {
            let m = parse_mailbox_url(raw, dev).map_err(|e| format!("mailbox {raw:?}: {e:?}"))?;
            let loopback = matches!(m.host.as_str(), "127.0.0.1" | "::1" | "localhost");
            if !m.tls && !loopback {
                return Err(format!("mailbox {raw:?}: plain http is for loopback only"));
            }
            Ok(m)
        })
        .collect()
}

/// PUTs the lease's wire record to each mailbox at /lease-endpoint-records/{lease_id}.
/// One result per mailbox; a failed mailbox does not stop the others. Off with no mailboxes.
pub fn publish_lease_record(
    mailboxes: &[MailboxUrl],
    lease_id: u64,
    wire: &[u8],
    timeout: Duration,
    tls: Option<&TlsConnect>,
) -> Vec<Result<(), MailboxPublishError>> {
    if wire.len() > MAX_LEASE_RECORD_BYTES {
        return mailboxes
            .iter()
            .map(|_| Err(MailboxPublishError::TooLarge(wire.len())))
            .collect();
    }
    let path = format!("/lease-endpoint-records/{lease_id}");
    mailboxes
        .iter()
        .map(|m| put_to_mailbox_at(m, &path, wire, timeout, tls))
        .collect()
}

#[cfg(test)]
mod publish_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// A loopback mailbox that records the request line and body, then answers 204.
    fn mailbox() -> (String, std::thread::JoinHandle<(String, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = stream.read(&mut buf).unwrap();
                seen.extend_from_slice(&buf[..n]);
                if let Some(at) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&seen[..at]).to_string();
                    let length: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if seen.len() >= at + 4 + length {
                        let line = head.lines().next().unwrap_or("").to_string();
                        stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .unwrap();
                        return (line, seen[at + 4..at + 4 + length].to_vec());
                    }
                }
            }
        });
        (url, handle)
    }

    #[test]
    fn plain_http_is_refused_except_loopback_in_dev() {
        assert!(parse_mailboxes(&["https://mail.example".into()], false).is_ok());
        assert!(parse_mailboxes(&["http://mail.example".into()], true).is_err());
        assert!(parse_mailboxes(&["http://127.0.0.1:7000".into()], false).is_err());
        assert!(parse_mailboxes(&["http://127.0.0.1:7000".into()], true).is_ok());
        assert!(parse_mailboxes(&[], false).unwrap().is_empty());
    }

    #[test]
    fn the_record_is_put_to_the_lease_path_and_acknowledged() {
        let (url, handle) = mailbox();
        let mailboxes = parse_mailboxes(&[url], true).unwrap();
        let wire = vec![7u8; 40];
        let results = publish_lease_record(&mailboxes, 7, &wire, Duration::from_secs(5), None);
        assert_eq!(results, vec![Ok(())]);
        let (line, body) = handle.join().unwrap();
        assert_eq!(line, "PUT /lease-endpoint-records/7 HTTP/1.1");
        assert_eq!(body, wire);
    }

    #[test]
    fn an_oversized_record_is_not_sent() {
        let mailboxes = parse_mailboxes(&["http://127.0.0.1:9".into()], true).unwrap();
        let results = publish_lease_record(
            &mailboxes,
            7,
            &vec![0u8; MAX_LEASE_RECORD_BYTES + 1],
            Duration::from_secs(1),
            None,
        );
        assert!(matches!(results[0], Err(MailboxPublishError::TooLarge(_))));
    }

    #[test]
    fn a_saved_value_at_the_top_of_the_range_is_refused_not_wrapped() {
        assert!(next_signed_at(u64::MAX, 1000).is_err());
    }

    #[test]
    fn two_leases_prepared_at_once_keep_both_values() {
        let dir = std::env::temp_dir().join(format!("lrp-conc-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store = SignedAtStore::new(dir.join("signed_at"));
        let seed = [1u8; 32];
        let make = |lease: u64| LeaseRecord {
            genesis: [0x6e; 32],
            lease_id: lease,
            provider: [0x40; 32],
            port: 8443,
            container_port: 0,
            key_fingerprint: [0x80; 32],
            signed_at: 0,
            lifetime: 3600,
            host_port: "203.0.113.7:8443".into(),
        };
        let handles: Vec<_> = (1..=8u64)
            .map(|lease| {
                let store = store.clone();
                let record = make(lease);
                std::thread::spawn(move || prepare_record(&store, record, &seed, 1_000).unwrap())
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        for lease in 1..=8u64 {
            assert_eq!(store.load(lease), Ok(1_000), "lease {lease} lost its value");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

/// One lease the Agent serves and publishes a record for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseSpec {
    /// The container port C of the lease's accepted declaration; zero publishes version 1.
    pub container_port: u16,
    pub lease_id: u64,
    pub provider: [u8; 32],
    pub genesis: [u8; 32],
    pub port: u16,
    pub key_fingerprint: [u8; 32],
    pub lifetime: u32,
    pub host_port: String,
}

/// What one pass did for one lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// A new record was signed and sent, for the reason given.
    Signed(Due),
    /// The held record was sent again, without signing.
    Resent,
}

/// One send in a pass: the bytes to PUT and the entry to hold afterwards.
struct Job {
    lease: u64,
    published: Published,
}

/// The Agent's publish loop state: the held record per lease, and the saved signed_at.
/// `step` is one pass; the caller runs it on a timer.
pub struct LeaseRecordPublisher {
    store: SignedAtStore,
    held: BTreeMap<u64, Published>,
}

impl LeaseRecordPublisher {
    pub fn new(store: SignedAtStore) -> Self {
        Self {
            store,
            held: BTreeMap::new(),
        }
    }

    pub fn held(&self, lease: u64) -> Option<&Published> {
        self.held.get(&lease)
    }

    /// One pass. Off with no mailboxes, and a no-op when `leases` is None (the caller's
    /// read of the finalized list failed): nothing is signed, sent or forgotten then.
    /// `Some(list)` is the complete list of live leases at a finalized head. A lease
    /// absent from it has ended: its record and its saved signed_at are dropped, including
    /// values left in the file by an earlier run (LP10).
    ///
    /// Each lease gets its own result (LP7): a lease that fails to sign or to forget does
    /// not stop the others. A new record is signed only through `prepare_record`, which
    /// saves before signing. The PUTs of one pass run in parallel, each bounded by
    /// `timeout`, so a pass takes about one timeout, not one per lease and mailbox (LP4).
    /// A record no mailbox accepts is sent again after a growing wait (LP9); the bytes stay
    /// the same.
    pub fn step(
        &mut self,
        now: u64,
        seed: &[u8; 32],
        leases: Option<&[LeaseSpec]>,
        mailboxes: &[MailboxUrl],
        timeout: Duration,
        tls: Option<&TlsConnect>,
    ) -> Vec<(u64, Result<Sent, PublishError>)> {
        let Some(leases) = leases else {
            return Vec::new();
        };
        if mailboxes.is_empty() {
            return Vec::new();
        }
        let key = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let mut out: Vec<(u64, Result<Sent, PublishError>)> = Vec::new();

        let live: Vec<u64> = leases.iter().map(|l| l.lease_id).collect();
        let mut known: Vec<u64> = self.held.keys().copied().collect();
        match self.store.leases() {
            Ok(saved) => known.extend(saved),
            Err(e) => out.push((0, Err(e))),
        }
        known.sort_unstable();
        known.dedup();
        for lease in known.into_iter().filter(|l| !live.contains(l)) {
            self.held.remove(&lease);
            if let Err(e) = self.store.forget(lease) {
                out.push((lease, Err(e)));
            }
        }

        // Decide and sign in order; the sends run afterwards, in parallel.
        let mut jobs: Vec<Job> = Vec::new();
        for spec in leases {
            let current = self.held.get(&spec.lease_id);
            let Some(reason) = due(current, key, spec, now) else {
                continue;
            };
            if reason == Due::Resend {
                let Some(p) = current.cloned() else { continue };
                out.push((spec.lease_id, Ok(Sent::Resent)));
                jobs.push(Job {
                    lease: spec.lease_id,
                    published: p,
                });
                continue;
            }
            let record = LeaseRecord {
                genesis: spec.genesis,
                lease_id: spec.lease_id,
                provider: spec.provider,
                port: spec.port,
                container_port: spec.container_port,
                key_fingerprint: spec.key_fingerprint,
                signed_at: 0,
                lifetime: spec.lifetime,
                host_port: spec.host_port.clone(),
            };
            let signed = prepare_record(&self.store, record, seed, now)
                .and_then(|wire| Ok((wire, self.store.load(spec.lease_id)?)));
            match signed {
                Ok((wire, signed_at)) => {
                    out.push((spec.lease_id, Ok(Sent::Signed(reason))));
                    jobs.push(Job {
                        lease: spec.lease_id,
                        published: Published {
                            wire,
                            container_port: spec.container_port,
                            signed_at,
                            lifetime: spec.lifetime,
                            key,
                            host_port: spec.host_port.clone(),
                            port: spec.port,
                            key_fingerprint: spec.key_fingerprint,
                            next_try: now,
                            failures: 0,
                        },
                    });
                }
                Err(e) => out.push((spec.lease_id, Err(e))),
            }
        }

        let outcomes: Vec<bool> = std::thread::scope(|scope| {
            let handles: Vec<_> = jobs
                .iter()
                .map(|job| {
                    scope.spawn(move || {
                        publish_lease_record(
                            mailboxes,
                            job.lease,
                            &job.published.wire,
                            timeout,
                            tls,
                        )
                        .iter()
                        .any(Result::is_ok)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or(false))
                .collect()
        });

        for (job, delivered) in jobs.into_iter().zip(outcomes) {
            let mut p = job.published;
            if delivered {
                p.next_try = now + RESEND_SECS;
                p.failures = 0;
            } else {
                p.failures = p.failures.saturating_add(1);
                p.next_try = now + retry_wait(p.failures);
            }
            self.held.insert(job.lease, p);
        }
        out
    }
}

#[cfg(test)]
mod loop_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// A loopback mailbox that accepts `n` PUTs, answers 204 and returns the bodies.
    fn mailbox(n: usize) -> (String, std::thread::JoinHandle<Vec<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            for _ in 0..n {
                let (mut stream, _) = listener.accept().unwrap();
                let mut seen = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let read = stream.read(&mut buf).unwrap();
                    seen.extend_from_slice(&buf[..read]);
                    if let Some(at) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&seen[..at]).to_string();
                        let length: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        if seen.len() >= at + 4 + length {
                            bodies.push(seen[at + 4..at + 4 + length].to_vec());
                            break;
                        }
                    }
                }
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .unwrap();
            }
            bodies
        });
        (url, handle)
    }

    fn spec(lease: u64) -> LeaseSpec {
        LeaseSpec {
            container_port: 0,
            lease_id: lease,
            provider: [0x40; 32],
            genesis: [0x6e; 32],
            port: 8443,
            key_fingerprint: [0x80; 32],
            lifetime: 3600,
            host_port: "203.0.113.7:8443".into(),
        }
    }

    fn store(name: &str) -> SignedAtStore {
        let dir = std::env::temp_dir().join(format!("lrpl-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        SignedAtStore::new(dir.join("signed_at"))
    }

    /// The results as plain (lease, action) pairs; a lease error fails the test.
    fn ok(v: Vec<(u64, Result<Sent, PublishError>)>) -> Vec<(u64, Sent)> {
        v.into_iter()
            .map(|(l, r)| (l, r.expect("no lease error")))
            .collect()
    }

    /// A mailbox URL that refuses at once (nothing listens on port 1).
    fn dead_mailbox() -> Vec<MailboxUrl> {
        vec![parse_mailbox_url("http://127.0.0.1:1", true).unwrap()]
    }

    #[test]
    fn with_no_mailboxes_nothing_is_signed() {
        let mut p = LeaseRecordPublisher::new(store("off"));
        let out = p.step(
            1000,
            &[1; 32],
            Some(&[spec(7)]),
            &[],
            Duration::from_secs(1),
            None,
        );
        assert!(out.is_empty());
        assert!(p.held(7).is_none());
    }

    #[test]
    fn an_unreadable_list_changes_nothing() {
        let saved = store("unread");
        saved.save(9, 500).unwrap();
        let mut p = LeaseRecordPublisher::new(saved.clone());
        let out = p.step(
            1000,
            &[1; 32],
            None,
            &dead_mailbox(),
            Duration::from_secs(1),
            None,
        );
        assert!(out.is_empty());
        assert_eq!(
            saved.load(9),
            Ok(500),
            "a failed read must not erase a lease"
        );
    }

    #[test]
    fn a_record_is_signed_once_then_resent_with_the_same_bytes() {
        let (url, server) = mailbox(2);
        let mailboxes = vec![parse_mailbox_url(&url, true).unwrap()];
        let mut p = LeaseRecordPublisher::new(store("resend"));
        let seed = [1u8; 32];
        let now = 1_798_000_000;
        let first = ok(p.step(
            now,
            &seed,
            Some(&[spec(7)]),
            &mailboxes,
            Duration::from_secs(5),
            None,
        ));
        assert_eq!(first, vec![(7, Sent::Signed(Due::Start))]);
        assert!(ok(p.step(
            now + 10,
            &seed,
            Some(&[spec(7)]),
            &mailboxes,
            Duration::from_secs(5),
            None
        ))
        .is_empty());
        let again = ok(p.step(
            now + RESEND_SECS,
            &seed,
            Some(&[spec(7)]),
            &mailboxes,
            Duration::from_secs(5),
            None,
        ));
        assert_eq!(again, vec![(7, Sent::Resent)]);
        let bodies = server.join().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(
            bodies[0], bodies[1],
            "a resend must carry the same signed bytes"
        );
    }

    #[test]
    fn one_failing_lease_does_not_stop_the_others() {
        let (url, server) = mailbox(1);
        let mailboxes = vec![parse_mailbox_url(&url, true).unwrap()];
        let saved = store("isolate");
        // Lease 6 has a saved value far ahead of the clock: its signing is refused.
        saved.save(6, 1_798_001_000).unwrap();
        let mut p = LeaseRecordPublisher::new(saved);
        let out = p.step(
            1_798_000_000,
            &[1; 32],
            Some(&[spec(6), spec(7)]),
            &mailboxes,
            Duration::from_secs(5),
            None,
        );
        assert!(
            out[0].0 == 6 && out[0].1.is_err(),
            "lease 6 reports its own error"
        );
        assert_eq!(
            out[1],
            (7, Ok(Sent::Signed(Due::Start))),
            "lease 7 is still published"
        );
        server.join().unwrap();
    }

    #[test]
    fn a_refused_record_is_retried_after_a_growing_wait() {
        let mailboxes = dead_mailbox();
        let mut p = LeaseRecordPublisher::new(store("backoff"));
        let seed = [1u8; 32];
        let now = 1_798_000_000;
        assert_eq!(
            ok(p.step(
                now,
                &seed,
                Some(&[spec(7)]),
                &mailboxes,
                Duration::from_secs(1),
                None
            )),
            vec![(7, Sent::Signed(Due::Start))]
        );
        assert_eq!(p.held(7).unwrap().failures, 1);
        // Within the wait: no PUT, so the mailbox's rate budget is not spent.
        assert!(ok(p.step(
            now + 1,
            &seed,
            Some(&[spec(7)]),
            &mailboxes,
            Duration::from_secs(1),
            None
        ))
        .is_empty());
        assert_eq!(
            ok(p.step(
                now + 10,
                &seed,
                Some(&[spec(7)]),
                &mailboxes,
                Duration::from_secs(1),
                None
            )),
            vec![(7, Sent::Resent)]
        );
        assert_eq!(p.held(7).unwrap().failures, 2);
    }

    #[test]
    fn a_lease_that_ends_is_forgotten_with_its_saved_signed_at() {
        let (url, server) = mailbox(1);
        let mailboxes = vec![parse_mailbox_url(&url, true).unwrap()];
        let saved = store("ended");
        let mut p = LeaseRecordPublisher::new(saved.clone());
        ok(p.step(
            1000,
            &[1; 32],
            Some(&[spec(7)]),
            &mailboxes,
            Duration::from_secs(5),
            None,
        ));
        assert!(saved.load(7).unwrap() > 0);
        ok(p.step(
            1010,
            &[1; 32],
            Some(&[]),
            &mailboxes,
            Duration::from_secs(5),
            None,
        ));
        assert!(p.held(7).is_none());
        assert_eq!(saved.load(7), Ok(0));
        server.join().unwrap();
    }

    #[test]
    fn a_lease_ended_during_a_restart_is_forgotten_too() {
        let saved = store("walk");
        saved.save(9, 500).unwrap();
        let mut p = LeaseRecordPublisher::new(saved.clone());
        ok(p.step(
            1000,
            &[1; 32],
            Some(&[]),
            &dead_mailbox(),
            Duration::from_secs(1),
            None,
        ));
        assert_eq!(
            saved.load(9),
            Ok(0),
            "a value this run never held is erased too"
        );
    }
}

#[cfg(test)]
mod container_port_tests {
    use super::*;
    use crate::lease_endpoint_record::{DOMAIN, VERSION_2};

    fn spec(container_port: u16) -> LeaseSpec {
        LeaseSpec {
            container_port,
            lease_id: 7,
            provider: [1; 32],
            genesis: [2; 32],
            port: 20443,
            key_fingerprint: [3; 32],
            lifetime: 3600,
            host_port: "203.0.113.7:20443".into(),
        }
    }

    fn held(container_port: u16) -> Published {
        Published {
            container_port,
            wire: Vec::new(),
            signed_at: 1_000,
            lifetime: 3600,
            key: [4; 32],
            host_port: "203.0.113.7:20443".into(),
            port: 20443,
            key_fingerprint: [3; 32],
            next_try: u64::MAX,
            failures: 0,
        }
    }

    #[test]
    fn a_version_one_record_is_replaced_once_a_declared_port_exists() {
        assert_eq!(
            due(Some(&held(0)), [4; 32], &spec(8080), 1_100),
            Some(Due::RecordChanged),
            "the record changes from version 1 to version 2"
        );
        assert_eq!(
            due(Some(&held(8080)), [4; 32], &spec(0), 1_100),
            Some(Due::RecordChanged),
            "after a withdrawal the record goes back to version 1"
        );
        assert_eq!(due(Some(&held(8080)), [4; 32], &spec(8080), 1_100), None);
    }

    #[test]
    fn a_version_two_spec_signs_a_version_two_record() {
        let path = std::env::temp_dir().join(format!("lrp-v2-{}.json", std::process::id()));
        let store = SignedAtStore::new(path.clone());
        let record = LeaseRecord {
            genesis: [2; 32],
            lease_id: 7,
            provider: [1; 32],
            port: 20443,
            container_port: 8080,
            key_fingerprint: [3; 32],
            signed_at: 0,
            lifetime: 3600,
            host_port: "203.0.113.7:20443".into(),
        };
        let wire = prepare_record(&store, record, &[5; 32], 1_000).unwrap();
        assert_eq!(wire[DOMAIN.len()], VERSION_2, "the record is version 2");
        let _ = std::fs::remove_file(&path);
    }
}
