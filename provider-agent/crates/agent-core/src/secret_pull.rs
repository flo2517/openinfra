//! ADR-051 §4 Stage 2, the Agent's pull of a pending SecretUpdate from the
//! mailbox (`GET /secret-updates/{lease_id}/{secret_id_hex}`, ADR-044 Phase B),
//! and one sync round over the Agent's running workloads.
//!
//! Trust. The reply is parsed, bounded and never believed on its own. The Agent
//! then checks what the signature proves: the lease and secret it asked for
//! (in `sync_secret`), the TSI signature, the deadline and the version (in
//! `accept_update`). A hostile or broken mailbox can withhold an update, which
//! leaves the last applied value in place, but it cannot make the Agent apply
//! anything it cannot verify.
//!
//! Bounds. Connect, read and write each have a timeout. The reply is read with
//! a hard cap, and a body larger than the cap, or whose length disagrees with
//! its `Content-Length`, is refused. The client speaks plain HTTP/1.1 over TCP
//! with `Connection: close`, so no keep-alive state carries between updates.
//! Transport security (mTLS to the mailbox) is the deployment's concern and is
//! not implemented in this module.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::secret_rotation::{
    Context, EnvelopeOpener, Failed, SecretMount, SyncOutcome, Update, UpdateSource, VersionStore,
};
use crate::secret_update;

/// The header names the mailbox uses (must match the Go mailbox exactly).
pub const HDR_VERSION: &str = "x-openinfra-secret-version";
pub const HDR_NOT_AFTER: &str = "x-openinfra-secret-not-after";
pub const HDR_TSI_SIGNATURE: &str = "x-openinfra-secret-tsi-signature";

/// Bytes allowed for the response head (status line and headers).
const MAX_HEAD_BYTES: usize = 16 * 1024;

/// Pulls pending updates over plain HTTP from one mailbox.
pub struct HttpUpdateSource {
    pub addr: SocketAddr,
    /// Longest wait for any single read or write.
    pub timeout: Duration,
    /// Longest the whole exchange may take, from connect to the last byte (SU3).
    /// A mailbox that trickles bytes cannot hold the fetch past this.
    pub total_timeout: Duration,
    /// Largest sealed envelope accepted in a reply (ADR-051 bound, 256 KiB).
    pub max_body: usize,
    /// The locator's path prefix ("" for none), kept as the configured URL had it.
    pub path_prefix: String,
    /// The `Host` header: the locator's authority, or `addr` when unset.
    pub host_header: Option<String>,
}

impl HttpUpdateSource {
    pub fn new(addr: SocketAddr, timeout: Duration, max_body: usize) -> Self {
        Self {
            addr,
            timeout,
            total_timeout: timeout,
            max_body,
            path_prefix: String::new(),
            host_header: None,
        }
    }

    /// Dial the mailbox under a locator's path prefix and authority.
    pub fn with_locator(mut self, path_prefix: &str, host_header: &str) -> Self {
        self.path_prefix = path_prefix.trim_end_matches('/').to_string();
        self.host_header = Some(host_header.to_string());
        self
    }

    fn request(&self, lease_id: u64, secret_id: &[u8; 32]) -> Result<Vec<u8>, Failed> {
        let deadline = Instant::now() + self.total_timeout;
        let left = |now: Instant| {
            deadline
                .checked_duration_since(now)
                .filter(|d| !d.is_zero())
        };
        let connect = left(Instant::now()).ok_or(Failed)?.min(self.timeout);
        let mut stream = TcpStream::connect_timeout(&self.addr, connect).map_err(|_| Failed)?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|_| Failed)?;
        let host = self
            .host_header
            .clone()
            .unwrap_or_else(|| self.addr.to_string());
        // SU4: the path and host are written into the request text, so each must
        // be visible ASCII with no space. A value with CR, LF or a space is refused
        // before anything is sent.
        let safe = |t: &str| t.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if !safe(&self.path_prefix) || !safe(&host) {
            return Err(Failed);
        }
        let request = format!(
            "GET {}/secret-updates/{lease_id}/{} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
            self.path_prefix,
            hex::encode(secret_id),
        );
        stream.write_all(request.as_bytes()).map_err(|_| Failed)?;
        // Read at most the head plus the body cap, plus one byte to notice an
        // oversize reply without buffering it. Each read waits no longer than
        // the time left on the whole exchange (SU3).
        let limit = MAX_HEAD_BYTES + self.max_body + 1;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        while raw.len() < limit {
            let remaining = left(Instant::now()).ok_or(Failed)?;
            stream
                .set_read_timeout(Some(remaining.min(self.timeout)))
                .map_err(|_| Failed)?;
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(_) => return Err(Failed),
            }
        }
        raw.truncate(limit);
        Ok(raw)
    }
}

impl UpdateSource for HttpUpdateSource {
    fn fetch(&self, lease_id: u64, secret_id: &[u8; 32]) -> Result<Option<Update>, Failed> {
        let raw = self.request(lease_id, secret_id)?;
        let split = find_head_end(&raw).ok_or(Failed)?;
        let head = std::str::from_utf8(&raw[..split]).map_err(|_| Failed)?;
        let body = &raw[split + 4..];

        let mut lines = head.split("\r\n");
        let status = lines.next().ok_or(Failed)?;
        let code = status.split_whitespace().nth(1).ok_or(Failed)?;
        match code {
            "404" => return Ok(None),
            "200" => {}
            other => {
                tracing::warn!(
                    status = other,
                    "secret sync: the mailbox answered with a status other than 200 or 404"
                );
                return Err(Failed);
            }
        }

        let mut version = None;
        let mut not_after = None;
        let mut tsi = None;
        let mut content_length = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name.as_str() {
                HDR_VERSION => version = value.parse::<u64>().ok(),
                HDR_NOT_AFTER => not_after = value.parse::<u64>().ok(),
                HDR_TSI_SIGNATURE => tsi = hex::decode(value).ok(),
                "content-length" => content_length = value.parse::<usize>().ok(),
                _ => {}
            }
        }
        // The body must be exactly what the head declares, and within bounds.
        if let Some(len) = content_length {
            if len != body.len() {
                return Err(Failed);
            }
        }
        if body.len() > self.max_body {
            return Err(Failed);
        }
        let (Some(version), Some(not_after_block), Some(signature)) = (version, not_after, tsi)
        else {
            return Err(Failed);
        };
        Ok(Some(Update {
            lease_id,
            secret_id: *secret_id,
            version,
            not_after_block,
            envelope: body.to_vec(),
            signature,
        }))
    }
}

/// The end of the response head, searched within its first 16 KiB only (SU2).
/// The body may be any size up to the ADR bound, so only the head is capped.
fn find_head_end(raw: &[u8]) -> Option<usize> {
    let head_scope = &raw[..raw.len().min(MAX_HEAD_BYTES)];
    head_scope.windows(4).position(|w| w == b"\r\n\r\n")
}

/// One running workload's secret to keep in step with the mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncTarget {
    pub lease_id: u64,
    pub secret_name: String,
}

/// Sync every target once. Each target is independent: one failure does not stop
/// the others, and every result is returned in order.
pub fn sync_round(
    ctx: &Context<'_>,
    source: &dyn UpdateSource,
    versions: &dyn VersionStore,
    opener: &dyn EnvelopeOpener,
    mount: &dyn SecretMount,
    targets: &[SyncTarget],
) -> Vec<(SyncTarget, SyncOutcome)> {
    targets
        .iter()
        .map(|t| {
            let outcome = crate::secret_rotation::sync_secret(
                ctx,
                source,
                versions,
                opener,
                mount,
                t.lease_id,
                &t.secret_name,
            );
            (t.clone(), outcome)
        })
        .collect()
}

/// The secret id the mailbox path uses for a name (ADR-051 §4).
pub fn secret_id_for(name: &str) -> [u8; 32] {
    secret_update::secret_id(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::{CompositeKeyPair, ParamSet};
    use crate::secret_rotation::{FileMount, MemoryVersions};
    use std::fs;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::thread;

    const GENESIS: [u8; 32] = [0x11; 32];
    const LEASE: u64 = 7;

    struct PassOpener;
    impl EnvelopeOpener for PassOpener {
        fn open(&self, _info: &[u8], envelope: &[u8]) -> Result<Vec<u8>, Failed> {
            Ok(envelope.to_vec())
        }
    }

    fn tsi() -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x42u8; 64]).unwrap()
    }

    /// The signed update the mailbox would serve for (lease, name, version).
    fn served_update(
        k: &CompositeKeyPair,
        lease: u64,
        name: &str,
        version: u64,
        body: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let sid = secret_update::secret_id(name);
        let d = secret_update::signing_digest(&GENESIS, lease, &sid, version, 1000, body);
        let sig = k.sign(secret_update::COMPOSITE_CONTEXT, &d).unwrap();
        (body.to_vec(), sig)
    }

    fn response(status: &str, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\n");
        for (k, v) in headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    /// A real local HTTP server on 127.0.0.1. `responder` gets the request path
    /// and returns the full reply. It serves `count` requests and then stops.
    fn serve<F>(count: usize, responder: F) -> SocketAddr
    where
        F: Fn(&str) -> Vec<u8> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..count {
                let (mut stream, _) = listener.accept().unwrap();
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).to_string();
                let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                let _ = stream.write_all(&responder(&path));
            }
        });
        addr
    }

    fn secret_path(lease: u64, name: &str) -> String {
        format!(
            "/secret-updates/{lease}/{}",
            hex::encode(secret_update::secret_id(name))
        )
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("oi-pull-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn ctx<'a>(pk: &'a [u8]) -> Context<'a> {
        Context {
            genesis: GENESIS,
            tsi_public_key: pk,
            finalized_head: 900,
        }
    }

    fn update_reply(k: &CompositeKeyPair, version: u64, body: &[u8]) -> Vec<u8> {
        let (env, sig) = served_update(k, LEASE, "db-password", version, body);
        response(
            "200 OK",
            &[
                (HDR_VERSION, version.to_string()),
                (HDR_NOT_AFTER, "1000".to_string()),
                (HDR_TSI_SIGNATURE, hex::encode(&sig)),
            ],
            &env,
        )
    }

    #[test]
    fn a_locator_with_a_line_break_is_refused_before_any_request() {
        // SU4: a path with CR LF would add lines to the request. The source refuses
        // it without connecting, and the request text never carries the break.
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let source = HttpUpdateSource::new(addr, Duration::from_secs(1), 1024).with_locator(
            "/x HTTP/1.1\r\nHost: victim.example\r\n\r\nPOST /admin",
            "h.example",
        );
        assert!(source
            .fetch(LEASE, &secret_update::secret_id("db-password"))
            .is_err());
    }

    #[test]
    fn a_body_over_16_kib_is_fetched_when_the_head_is_short() {
        // SU2: the 16 KiB bound applies to the head only; a 64 KiB envelope (a
        // full secret) must come through, since the ADR bound is 256 KiB.
        let k = tsi();
        let pk = k.public_key();
        let kk = tsi();
        let body = vec![0x5au8; 64 * 1024];
        let served = body.clone();
        let addr = serve(1, move |_| update_reply(&kk, 1, &served));
        let source = HttpUpdateSource::new(addr, Duration::from_secs(5), 256 * 1024);
        let root = tmpdir("big-body");
        let mount = FileMount { root: root.clone() };
        let versions = MemoryVersions::default();
        let outcomes = sync_round(
            &ctx(&pk),
            &source,
            &versions,
            &PassOpener,
            &mount,
            &[SyncTarget {
                lease_id: LEASE,
                secret_name: "db-password".to_string(),
            }],
        );
        assert_eq!(outcomes.len(), 1);
        assert_eq!(fs::read(root.join("7").join("db-password")).unwrap(), body);
    }

    #[test]
    fn a_mailbox_that_trickles_bytes_is_cut_off_at_the_total_deadline() {
        // SU3: one byte every 200 ms never completes a reply; the exchange must end
        // at its total deadline, not after one timeout per byte.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n");
                for _ in 0..100 {
                    std::thread::sleep(Duration::from_millis(200));
                    if stream.write_all(b"X").is_err() {
                        break;
                    }
                }
            }
        });
        let mut source = HttpUpdateSource::new(addr, Duration::from_secs(5), 256 * 1024);
        source.total_timeout = Duration::from_millis(600);
        let started = std::time::Instant::now();
        let r = source.fetch(LEASE, &secret_update::secret_id("db-password"));
        assert!(r.is_err(), "a trickling reply must be refused");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the exchange ran {:?}, past its 600 ms total deadline",
            started.elapsed()
        );
    }

    #[test]
    fn a_pending_update_is_pulled_over_real_http_and_applied() {
        let k = tsi();
        let pk = k.public_key();
        let kk = tsi();
        let addr = serve(1, move |path| {
            assert_eq!(path, secret_path(LEASE, "db-password"));
            update_reply(&kk, 1, b"pulled-over-http")
        });
        let source = HttpUpdateSource::new(addr, Duration::from_secs(5), 256 * 1024);
        let root = tmpdir("apply");
        let mount = FileMount { root: root.clone() };
        let versions = MemoryVersions::default();
        let outcomes = sync_round(
            &ctx(&pk),
            &source,
            &versions,
            &PassOpener,
            &mount,
            &[SyncTarget {
                lease_id: LEASE,
                secret_name: "db-password".into(),
            }],
        );
        assert_eq!(outcomes[0].1, SyncOutcome::Applied(1));
        assert_eq!(
            fs::read(root.join("7").join("db-password")).unwrap(),
            b"pulled-over-http"
        );
    }

    #[test]
    fn nothing_pending_is_a_404_and_keeps_the_value() {
        let k = tsi();
        let pk = k.public_key();
        let addr = serve(1, |_| response("404 Not Found", &[], b"none"));
        let source = HttpUpdateSource::new(addr, Duration::from_secs(5), 256 * 1024);
        assert!(source
            .fetch(LEASE, &secret_update::secret_id("db-password"))
            .unwrap()
            .is_none());
        let _ = (k, pk);
    }

    #[test]
    fn an_oversize_body_is_refused_without_buffering_it_all() {
        let k = tsi();
        let addr = serve(1, move |_| update_reply(&k, 1, &vec![9u8; 64 * 1024]));
        let source = HttpUpdateSource::new(addr, Duration::from_secs(5), 1024);
        assert!(source
            .fetch(LEASE, &secret_update::secret_id("db-password"))
            .is_err());
    }

    #[test]
    fn a_reply_whose_length_disagrees_with_content_length_is_refused() {
        let addr = serve(1, |_| {
            let mut bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n".to_vec();
            bytes.extend_from_slice(b"x-openinfra-secret-version: 1\r\n");
            bytes.extend_from_slice(b"x-openinfra-secret-not-after: 1000\r\n");
            bytes.extend_from_slice(b"x-openinfra-secret-tsi-signature: 00\r\n\r\nshort");
            bytes
        });
        let source = HttpUpdateSource::new(addr, Duration::from_secs(5), 256 * 1024);
        assert!(source
            .fetch(LEASE, &secret_update::secret_id("db-password"))
            .is_err());
    }

    #[test]
    fn a_server_error_keeps_the_last_value() {
        let k = tsi();
        let pk = k.public_key();
        let root = tmpdir("five-hundred");
        let mount = FileMount { root: root.clone() };
        let versions = MemoryVersions::default();
        // Apply v1 first, over a real connection.
        let kk = tsi();
        let addr = serve(1, move |_| update_reply(&kk, 1, b"first"));
        let good = HttpUpdateSource::new(addr, Duration::from_secs(5), 256 * 1024);
        sync_round(
            &ctx(&pk),
            &good,
            &versions,
            &PassOpener,
            &mount,
            &[SyncTarget {
                lease_id: LEASE,
                secret_name: "db-password".into(),
            }],
        );
        // The mailbox then fails: the value stays.
        let bad_addr = serve(1, |_| response("500 Internal Server Error", &[], b"oops"));
        let bad = HttpUpdateSource::new(bad_addr, Duration::from_secs(5), 256 * 1024);
        let out = sync_round(
            &ctx(&pk),
            &bad,
            &versions,
            &PassOpener,
            &mount,
            &[SyncTarget {
                lease_id: LEASE,
                secret_name: "db-password".into(),
            }],
        );
        assert_eq!(out[0].1, SyncOutcome::SourceUnavailable);
        assert_eq!(
            fs::read(root.join("7").join("db-password")).unwrap(),
            b"first"
        );
    }

    #[test]
    fn an_unreachable_mailbox_is_source_unavailable_not_a_panic() {
        let k = tsi();
        let pk = k.public_key();
        // Bind then drop, so nothing listens on this port.
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let source = HttpUpdateSource::new(addr, Duration::from_millis(500), 256 * 1024);
        let root = tmpdir("down");
        let mount = FileMount { root };
        let versions = MemoryVersions::default();
        let out = sync_round(
            &ctx(&pk),
            &source,
            &versions,
            &PassOpener,
            &mount,
            &[SyncTarget {
                lease_id: LEASE,
                secret_name: "db-password".into(),
            }],
        );
        assert_eq!(out[0].1, SyncOutcome::SourceUnavailable);
        let _ = k;
    }

    #[test]
    fn each_target_is_independent_in_a_round() {
        let k = tsi();
        let pk = k.public_key();
        let kk = tsi();
        // Serves an update for db-password only; the other target gets a 404.
        let addr = serve(2, move |path| {
            if path == secret_path(LEASE, "db-password") {
                update_reply(&kk, 1, b"ok")
            } else {
                response("404 Not Found", &[], b"none")
            }
        });
        let source = HttpUpdateSource::new(addr, Duration::from_secs(5), 256 * 1024);
        let root = tmpdir("round");
        let mount = FileMount { root };
        let versions = MemoryVersions::default();
        let out = sync_round(
            &ctx(&pk),
            &source,
            &versions,
            &PassOpener,
            &mount,
            &[
                SyncTarget {
                    lease_id: LEASE,
                    secret_name: "db-password".into(),
                },
                SyncTarget {
                    lease_id: LEASE,
                    secret_name: "api-key".into(),
                },
            ],
        );
        assert_eq!(out[0].1, SyncOutcome::Applied(1));
        assert_eq!(out[1].1, SyncOutcome::NothingPending);
    }
}
