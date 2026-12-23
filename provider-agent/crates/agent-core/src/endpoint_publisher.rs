//! The Agent's side of the endpoint record (ADR-013 amendment §2): it signs its
//! own record and PUTs it to each configured mailbox, dialing an address that
//! was checked once. This crate carries no TLS: the caller of an `https://`
//! mailbox passes the handshake in ([`TlsConnect`]).
//!
//! Off unless mailbox targets are configured. Republished at start, on any
//! change of its endpoint or bandwidth, and whenever less than a third of the
//! record's lifetime remains.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;

use crate::endpoint_record::{EndpointRecord, MAX_LIFETIME_SECS, MAX_RECORD_BYTES};

/// One mailbox to publish to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishTarget {
    pub addr: SocketAddr,
    /// The `Host` header and any path prefix, as the configured URL had them.
    pub host: String,
    pub path_prefix: String,
    /// The name or address the certificate must carry, for an `https://` mailbox.
    pub tls_name: Option<String>,
}

/// A connection whose reads and writes all end by one deadline (PB4), so a peer
/// that drips its bytes cannot hold it open.
pub struct DeadlineStream {
    stream: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn connect(addr: &SocketAddr, deadline: Instant) -> std::io::Result<Self> {
        let stream = TcpStream::connect_timeout(addr, time_left(deadline)?)?;
        Ok(Self { stream, deadline })
    }
}

fn time_left(deadline: Instant) -> std::io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream
            .set_read_timeout(Some(time_left(self.deadline)?))?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream
            .set_write_timeout(Some(time_left(self.deadline)?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

pub trait Connection: Read + Write {}
impl<T: Read + Write> Connection for T {}

/// Completes a TLS handshake with the named mailbox over the connection.
pub type TlsConnect =
    dyn Fn(DeadlineStream, &str) -> std::io::Result<Box<dyn Connection>> + Send + Sync;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublishError {
    #[error("the record is {0} bytes; the bound is {MAX_RECORD_BYTES}")]
    TooLarge(usize),
    #[error("could not reach the mailbox")]
    Unreachable,
    #[error("no TLS connection to the mailbox: {0}")]
    Tls(String),
    #[error("the mailbox answered {0}, not 204")]
    Refused(u16),
    #[error("the mailbox's reply was not HTTP")]
    BadReply,
}

/// Republish once less than a third of the lifetime remains.
pub fn refresh_due(signed_at: u64, now: u64) -> bool {
    now.saturating_sub(signed_at) >= MAX_LIFETIME_SECS - MAX_LIFETIME_SECS / 3
}

/// How often the current record is sent again while it is still valid: a
/// mailbox that lost its memory is refilled within this interval.
pub const RESEND_INTERVAL_SECS: u64 = 300;

/// What the Agent does on a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishAction {
    /// Sign a new record (none yet, or the lifetime runs low), then publish it.
    Sign,
    /// Send the same signed bytes again to every mailbox.
    Resend,
    /// Nothing is due.
    Wait,
}

/// The tick's decision. `signed_at` is the record held (None before the first
/// signing); `last_sent` is when the held bytes were last PUT; `pin_changed`
/// is true when the Agent's TLS key is no longer the one the held record pins.
/// A key change re-signs at once: a single pin cannot cover the old key and
/// the new one, so the record must change the moment the key does.
pub fn next_action(
    signed_at: Option<u64>,
    last_sent: Option<u64>,
    now: u64,
    pin_changed: bool,
) -> PublishAction {
    match signed_at {
        None => PublishAction::Sign,
        Some(_) if pin_changed => PublishAction::Sign,
        Some(signed) if refresh_due(signed, now) => PublishAction::Sign,
        Some(_) => match last_sent {
            Some(sent) if now.saturating_sub(sent) < RESEND_INTERVAL_SECS => PublishAction::Wait,
            _ => PublishAction::Resend,
        },
    }
}

/// The signed_at for a new record. It strictly increases over the last one
/// this Agent signed, including after a restart or a clock that moved back, so
/// the mailbox's newer-signed_at rule always accepts it.
pub fn next_signed_at(now: u64, last_signed: Option<u64>) -> u64 {
    match last_signed {
        Some(last) => now.max(last.saturating_add(1)),
        None => now,
    }
}

/// Builds and signs the record for this Agent. `key` is the provider's
/// identity key; its public half is the record's provider key.
pub fn sign_record(
    key: &SigningKey,
    chain_genesis: [u8; 32],
    signed_at: u64,
    endpoint: &str,
    ingress_kbps: u64,
    egress_kbps: u64,
    key_pin: [u8; 32],
) -> Result<(Vec<u8>, [u8; 32]), PublishError> {
    let record = EndpointRecord {
        chain_genesis,
        provider_public_key: key.verifying_key().to_bytes(),
        signed_at,
        endpoint: endpoint.to_string(),
        ingress_kbps,
        egress_kbps,
        key_pin,
    };
    let wire = record.sign(key).map_err(|_| PublishError::BadReply)?;
    Ok((wire, record.provider_public_key))
}

/// PUTs the wire record to `/endpoint-records/{key_hex}` on the target. The
/// reply must be 204. The connection and both directions are bounded by
/// `timeout`. An `https://` target needs `tls`.
pub fn publish(
    target: &PublishTarget,
    provider_key: &[u8; 32],
    wire: &[u8],
    timeout: Duration,
    tls: Option<&TlsConnect>,
) -> Result<(), PublishError> {
    if wire.len() > MAX_RECORD_BYTES {
        return Err(PublishError::TooLarge(wire.len()));
    }
    let hex: String = provider_key.iter().map(|b| format!("{b:02x}")).collect();
    let path = format!("/endpoint-records/{hex}");
    put_at(target, &path, wire, timeout, tls)
}

/// PUTs `wire` to `path` (the target's prefix is added here) and expects 204. The
/// same bounded exchange as [`publish`]; the caller checks the size and the path.
pub fn put_at(
    target: &PublishTarget,
    path: &str,
    wire: &[u8],
    timeout: Duration,
    tls: Option<&TlsConnect>,
) -> Result<(), PublishError> {
    let path = format!("{}{path}", target.path_prefix.trim_end_matches('/'));
    let head = format!(
        "PUT {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        target.host,
        wire.len()
    );
    // One deadline for the whole exchange (PB4): connect, handshake, send and
    // the reply share `timeout`.
    let plain = DeadlineStream::connect(&target.addr, Instant::now() + timeout)
        .map_err(|_| PublishError::Unreachable)?;
    let mut stream: Box<dyn Connection> = match (&target.tls_name, tls) {
        (None, _) => Box::new(plain),
        (Some(name), Some(connect)) => {
            connect(plain, name).map_err(|error| PublishError::Tls(error.to_string()))?
        }
        (Some(_), None) => return Err(PublishError::Tls("no certificate authority".into())),
    };
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(wire))
        .and_then(|()| stream.flush())
        .map_err(|_| PublishError::Unreachable)?;
    // Read until the status line is complete or the reply is too large: the
    // code needs only the status line, and a mailbox may keep the connection open.
    let mut reply = Vec::new();
    let mut chunk = [0u8; 1024];
    while !reply.contains(&b'\n') && reply.len() < 16 * 1024 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => reply.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(PublishError::Unreachable),
        }
    }
    let status_line = reply
        .split(|b| *b == b'\n')
        .next()
        .ok_or(PublishError::BadReply)?;
    let text = std::str::from_utf8(status_line).map_err(|_| PublishError::BadReply)?;
    let code: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or(PublishError::BadReply)?;
    if code == 204 {
        Ok(())
    } else {
        Err(PublishError::Refused(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn fake_mailbox(answer: &'static str) -> (PublishTarget, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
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
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            stream.write_all(answer.as_bytes()).unwrap();
            seen
        });
        (
            PublishTarget {
                addr,
                host: "mailbox.test".to_string(),
                path_prefix: String::new(),
                tls_name: None,
            },
            handle,
        )
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    #[test]
    fn publish_puts_the_record_under_the_providers_key() {
        let (target, server) = fake_mailbox("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
        let (wire, provider) =
            sign_record(&key(), [0x47; 32], 1_000, "a.example:7443", 1, 1, [0; 32]).unwrap();
        publish(&target, &provider, &wire, Duration::from_secs(5), None).unwrap();
        let seen = server.join().unwrap();
        let text = String::from_utf8_lossy(&seen);
        let hex: String = provider.iter().map(|b| format!("{b:02x}")).collect();
        assert!(text.starts_with(&format!("PUT /endpoint-records/{hex} HTTP/1.1")));
        assert!(seen.ends_with(&wire));
    }

    #[test]
    fn a_reply_other_than_204_is_a_refusal() {
        let (target, server) = fake_mailbox("HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n");
        let (wire, provider) =
            sign_record(&key(), [0x47; 32], 1_000, "a.example:7443", 1, 1, [0; 32]).unwrap();
        assert_eq!(
            publish(&target, &provider, &wire, Duration::from_secs(5), None),
            Err(PublishError::Refused(409))
        );
        server.join().unwrap();
    }

    #[test]
    fn an_unreachable_mailbox_is_reported() {
        let target = PublishTarget {
            addr: "127.0.0.1:1".parse().unwrap(),
            host: "x".into(),
            path_prefix: String::new(),
            tls_name: None,
        };
        let (wire, provider) =
            sign_record(&key(), [0x47; 32], 1_000, "a.example:7443", 1, 1, [0; 32]).unwrap();
        assert_eq!(
            publish(&target, &provider, &wire, Duration::from_millis(300), None),
            Err(PublishError::Unreachable)
        );
    }

    #[test]
    fn the_agent_signs_first_then_resends_on_the_interval_then_resigns_when_low() {
        let signed = 1_000_000;
        assert_eq!(next_action(None, None, signed, false), PublishAction::Sign);
        assert_eq!(
            next_action(Some(signed), None, signed, false),
            PublishAction::Resend
        );
        assert_eq!(
            next_action(Some(signed), Some(signed), signed + 10, false),
            PublishAction::Wait
        );
        assert_eq!(
            next_action(
                Some(signed),
                Some(signed),
                signed + RESEND_INTERVAL_SECS,
                false
            ),
            PublishAction::Resend
        );
        assert_eq!(
            next_action(
                Some(signed),
                Some(signed + 1),
                signed + MAX_LIFETIME_SECS - MAX_LIFETIME_SECS / 3,
                false
            ),
            PublishAction::Sign
        );
    }

    #[test]
    fn a_tls_key_change_resigns_at_once() {
        let signed = 1_000_000;
        assert_eq!(
            next_action(Some(signed), Some(signed), signed + 10, true),
            PublishAction::Sign
        );
    }

    #[test]
    fn signed_at_strictly_increases_across_clock_steps_and_restarts() {
        assert_eq!(next_signed_at(500, None), 500);
        assert_eq!(next_signed_at(600, Some(500)), 600);
        // The clock moved back: the new record is still newer than the last.
        assert_eq!(next_signed_at(400, Some(500)), 501);
        // Two signings in the same second are still strictly ordered.
        assert_eq!(next_signed_at(600, Some(600)), 601);
    }

    #[test]
    fn a_record_is_refreshed_before_a_third_of_its_life_remains() {
        let signed = 1_000_000;
        assert!(!refresh_due(signed, signed + MAX_LIFETIME_SECS / 2));
        assert!(refresh_due(
            signed,
            signed + MAX_LIFETIME_SECS - MAX_LIFETIME_SECS / 3
        ));
    }
}

/// Why a configured mailbox URL is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TargetError {
    #[error("the mailbox URL must start with https://")]
    NotHttps,
    #[error("the mailbox URL is http://, which is accepted only on a dev run")]
    PlainHttp,
    #[error("the mailbox URL must not contain credentials")]
    Credentials,
    #[error("the mailbox URL has no host")]
    NoHost,
    #[error("the mailbox URL's port is not a number")]
    BadPort,
    #[error("the mailbox host does not resolve")]
    Unresolved,
}

/// A configured mailbox as written. Its host and port are checked here; its name
/// is not resolved until it is used (PB3), so a name that no longer resolves
/// cannot stop the Agent from starting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxUrl {
    pub host: String,
    pub port: u16,
    /// The `Host` header as configured: `host` or `host:port`, IPv6 in brackets.
    pub host_header: String,
    /// The path prefix, without a trailing slash.
    pub path_prefix: String,
    /// Whether the mailbox is reached over `https://`.
    pub tls: bool,
}

/// Checks an `https://host[:port][/prefix]` mailbox URL. `http://` is accepted
/// only with `allow_http`, a dev setting (RR9f). IPv6 literals are written in
/// brackets. No error carries the URL, which could hold a password (RR9g).
pub fn parse_mailbox_url(url: &str, allow_http: bool) -> Result<MailboxUrl, TargetError> {
    let (rest, tls) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (rest, true),
        (None, Some(rest)) if allow_http => (rest, false),
        (None, Some(_)) => return Err(TargetError::PlainHttp),
        (None, None) => return Err(TargetError::NotHttps),
    };
    let default_port = if tls { 443 } else { 80 };
    let (authority, path_prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };
    if authority.contains('@') {
        return Err(TargetError::Credentials);
    }
    if authority.is_empty() {
        return Err(TargetError::NoHost);
    }
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']').ok_or(TargetError::NoHost)?;
        let port = match &inner[end + 1..] {
            "" => default_port,
            tail => tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .ok_or(TargetError::BadPort)?,
        };
        (inner[..end].to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (
                host.to_string(),
                port.parse::<u16>().map_err(|_| TargetError::BadPort)?,
            ),
            None => (authority.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return Err(TargetError::NoHost);
    }
    Ok(MailboxUrl {
        host,
        port,
        host_header: authority.to_string(),
        path_prefix,
        tls,
    })
}

/// Resolves a mailbox at the moment it is used. A name that does not resolve is
/// `Unresolved`, and the caller tries again on the next tick (PB3).
pub fn resolve(mailbox: &MailboxUrl) -> Result<PublishTarget, TargetError> {
    let addr = resolve_all(mailbox)?
        .into_iter()
        .next()
        .ok_or(TargetError::Unresolved)?;
    Ok(target_at(mailbox, addr))
}

fn target_at(mailbox: &MailboxUrl, addr: SocketAddr) -> PublishTarget {
    PublishTarget {
        addr,
        host: mailbox.host_header.clone(),
        path_prefix: mailbox.path_prefix.clone(),
        tls_name: mailbox.tls.then(|| mailbox.host.clone()),
    }
}

/// Every address a mailbox name resolves to, in the resolver's order (PB7). The
/// lookup has no timeout of its own, so callers run it on a blocking thread.
pub fn resolve_all(mailbox: &MailboxUrl) -> Result<Vec<SocketAddr>, TargetError> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<SocketAddr> = (mailbox.host.as_str(), mailbox.port)
        .to_socket_addrs()
        .map_err(|_| TargetError::Unresolved)?
        .collect();
    if addrs.is_empty() {
        return Err(TargetError::Unresolved);
    }
    Ok(addrs)
}

/// PUTs a record to a mailbox given by name (PB7): the name is resolved, then each
/// address is tried in turn within one deadline. An address that cannot be reached,
/// or whose certificate is refused,
/// moves on to the next; a mailbox that answers (accepts or refuses) ends the
/// attempt. Meant to run on a blocking thread.
pub fn publish_to_mailbox(
    mailbox: &MailboxUrl,
    provider_key: &[u8; 32],
    wire: &[u8],
    timeout: Duration,
    tls: Option<&TlsConnect>,
) -> Result<(), PublishError> {
    let hex: String = provider_key.iter().map(|b| format!("{b:02x}")).collect();
    put_to_mailbox_at(
        mailbox,
        &format!("/endpoint-records/{hex}"),
        wire,
        timeout,
        tls,
    )
}

/// PUTs `wire` to `path` on the named mailbox: every address of the name is tried in
/// turn within one deadline, as in [`publish_to_mailbox`].
pub fn put_to_mailbox_at(
    mailbox: &MailboxUrl,
    path: &str,
    wire: &[u8],
    timeout: Duration,
    tls: Option<&TlsConnect>,
) -> Result<(), PublishError> {
    let deadline = Instant::now() + timeout;
    let addrs = resolve_all(mailbox).map_err(|_| PublishError::Unreachable)?;
    let mut last = PublishError::Unreachable;
    for addr in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match put_at(&target_at(mailbox, addr), path, wire, left, tls) {
            Ok(()) => return Ok(()),
            Err(error @ (PublishError::Unreachable | PublishError::Tls(_))) => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

#[cfg(test)]
mod target_tests {
    use super::*;

    #[test]
    fn an_http_url_with_a_port_and_prefix_parses() {
        let m = parse_mailbox_url("http://mail.example:7000/mail/", true).unwrap();
        assert_eq!((m.host.as_str(), m.port), ("mail.example", 7000));
        assert_eq!(m.host_header, "mail.example:7000");
        assert_eq!(m.path_prefix, "/mail");
    }

    #[test]
    fn a_url_without_a_port_uses_port_80() {
        let m = parse_mailbox_url("http://mail.example", true).unwrap();
        assert_eq!(m.port, 80);
        assert_eq!(m.path_prefix, "");
    }

    #[test]
    fn an_ipv6_literal_parses_with_its_brackets_in_the_host_header() {
        let m = parse_mailbox_url("http://[::1]:7000/x", true).unwrap();
        assert_eq!((m.host.as_str(), m.port), ("::1", 7000));
        assert_eq!(m.host_header, "[::1]:7000");
        assert_eq!(parse_mailbox_url("http://[::1]", true).unwrap().port, 80);
    }

    #[test]
    fn https_is_the_default_and_http_needs_the_dev_switch() {
        let m = parse_mailbox_url("https://mail.example/x", false).unwrap();
        assert_eq!((m.port, m.tls), (443, true));
        assert_eq!(
            target_at(&m, "192.0.2.1:443".parse().unwrap()).tls_name,
            Some("mail.example".to_string())
        );
        assert_eq!(
            parse_mailbox_url("http://mail.example", false),
            Err(TargetError::PlainHttp)
        );
        assert!(!parse_mailbox_url("http://mail.example", true).unwrap().tls);
        assert_eq!(
            parse_mailbox_url("ftp://mail.example", true),
            Err(TargetError::NotHttps)
        );
        assert_eq!(
            parse_mailbox_url("https://user:secret@mail.example", true),
            Err(TargetError::Credentials)
        );
    }

    /// An https mailbox is never sent the record in the clear.
    #[test]
    fn an_https_mailbox_without_tls_is_not_published_to() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mailbox = parse_mailbox_url(&format!("https://127.0.0.1:{port}"), false).unwrap();
        assert!(matches!(
            publish_to_mailbox(&mailbox, &[1; 32], b"record", Duration::from_secs(5), None),
            Err(PublishError::Tls(_))
        ));
    }

    #[test]
    fn a_missing_host_or_a_bad_port_is_refused() {
        assert_eq!(parse_mailbox_url("http://", true), Err(TargetError::NoHost));
        assert_eq!(
            parse_mailbox_url("http://:7000", true),
            Err(TargetError::NoHost)
        );
        assert_eq!(
            parse_mailbox_url("http://mail.example:port", true),
            Err(TargetError::BadPort)
        );
        assert_eq!(
            parse_mailbox_url("http://[::1]x", true),
            Err(TargetError::BadPort)
        );
    }

    #[test]
    fn an_unresolvable_name_parses_and_fails_only_at_resolution() {
        let m =
            parse_mailbox_url("http://mailbox.invalid:7000", true).expect("the URL is well formed");
        assert_eq!(resolve(&m), Err(TargetError::Unresolved));
    }

    #[test]
    fn a_literal_address_resolves_without_a_lookup() {
        let target = resolve(&parse_mailbox_url("http://127.0.0.1:7000", true).unwrap()).unwrap();
        assert_eq!(target.addr.port(), 7000);
    }
}

/// Why an `advertised_endpoint` cannot be published as the record's endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointFormError(pub String);

impl std::fmt::Display for EndpointFormError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The endpoint the signed record carries: `host:port` (or `[v6]:port`), with no
/// scheme and no path. A configured `https://host:port` (the form every deployed
/// configuration writes) is converted by dropping the scheme and one trailing
/// slash. Anything else that cannot be converted to that form is refused here, at
/// start, so the Agent never signs an address the validator cannot dial (RR1).
pub fn record_endpoint(advertised: &str) -> Result<String, EndpointFormError> {
    let refuse = |why: &str| EndpointFormError(format!("advertised_endpoint {advertised:?} {why}"));
    let rest = match advertised.find("://") {
        Some(_) => advertised
            .strip_prefix("https://")
            .ok_or_else(|| refuse("must be https:// or a bare host:port"))?,
        None => advertised,
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@') || b <= b' ' || b >= 0x7f)
    {
        return Err(refuse("has a path, a user, a query or a space"));
    }
    let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
        let (inner, port) = bracketed
            .split_once("]:")
            .ok_or_else(|| refuse("is not [ipv6]:port"))?;
        // RR1b: the parsed address, in its canonical text (RFC 5952), not the
        // text as written: the validator reads only the canonical form.
        let addr = inner
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| refuse("has no valid IPv6 address"))?;
        (format!("[{addr}]"), port)
    } else {
        let (host, port) = rest.rsplit_once(':').ok_or_else(|| refuse("has no port"))?;
        if let Ok(addr) = host.parse::<std::net::Ipv4Addr>() {
            (addr.to_string(), port)
        } else {
            if !is_dns_name(host) {
                return Err(refuse("has a host that is not a DNS name or an IP address"));
            }
            (host.to_ascii_lowercase(), port)
        }
    };
    match port.parse::<u16>() {
        Ok(p) if p > 0 => {}
        _ => return Err(refuse("has no valid port")),
    }
    let endpoint = format!("{host}:{port}");
    if endpoint.len() > crate::endpoint_record::MAX_ENDPOINT_BYTES {
        return Err(refuse("is too long for a record"));
    }
    Ok(endpoint)
}

/// letter-digit-hyphen labels, no leading or trailing hyphen, and not made only of
/// digits and dots (so `127.1` or `2130706433` are not taken for a name).
fn is_dns_name(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod record_endpoint_tests {
    use super::record_endpoint;

    // The shared vector file; the Go reader reads the same file (RR1).
    #[test]
    fn the_shared_vectors_hold() {
        let text = include_str!("../testdata/advertised_endpoint_vectors.txt");
        let mut checked = 0;
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        {
            let (input, want) = line.split_once(" | ").expect("input | expected");
            match (record_endpoint(input), want) {
                (Ok(got), "REFUSED") => panic!("{input} must be refused, got {got}"),
                (Err(_), "REFUSED") => {}
                (Ok(got), want) => assert_eq!(got, want, "for {input}"),
                (Err(error), want) => panic!("{input} must give {want}, refused: {error}"),
            }
            checked += 1;
        }
        assert!(
            checked >= 15,
            "the vector file must cover the forms, checked {checked}"
        );
    }

    // The record a real configuration produces: the value every deployed
    // configuration writes, converted and signed as the Agent signs it. The Go
    // reader verifies the committed bytes and dials the address they carry (RR1).
    // Regenerate with OPENINFRA_REGENERATE_ENDPOINT_VECTOR=1 after a deliberate change.
    #[test]
    fn a_record_from_a_configured_address_matches_the_committed_bytes() {
        use crate::endpoint_record::EndpointRecord;
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let endpoint = record_endpoint("https://provider-agent:50052").unwrap();
        let record = EndpointRecord {
            chain_genesis: [0x47; 32],
            provider_public_key: key.verifying_key().to_bytes(),
            signed_at: 1_800_000_000 - 10,
            endpoint,
            ingress_kbps: 1_000_000,
            egress_kbps: 500_000,
            key_pin: [0x9c; 32],
        };
        let wire = record.sign(&key).unwrap();
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/endpoint_record_from_config_v1.hex"
        );
        let hex: String = wire.iter().map(|b| format!("{b:02x}")).collect();
        if std::env::var_os("OPENINFRA_REGENERATE_ENDPOINT_VECTOR").is_some() {
            std::fs::write(path, format!("{hex}\n")).unwrap();
        }
        let committed = std::fs::read_to_string(path).expect("the committed vector");
        assert_eq!(
            committed.trim(),
            hex,
            "the record from a configured address changed"
        );
    }
}
