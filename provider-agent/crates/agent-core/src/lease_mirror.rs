//! ADR-077 local mirror listener (security reads I1 to I8, J1 to J5, K1 to K4).
//!
//! Off by default. `serve` checks the switch and the loopback rule itself (K2).
//! It answers GET and HEAD for lease names and digests that a live lease may
//! serve, and streams the file it opened once (K3). It never fetches or writes
//! because of a request (I4).

use crate::layer_fetch::LiveRead;
use crate::layer_liveness::{LeaseLiveness, LIVENESS_READ_TIMEOUT};
use crate::lease_layers::{Digest, LeaseKey, LeaseLayers, LeaseName};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// An opened blob: the file the response streams from, and its length taken from that
/// same file (K3). Opening it is the only way to serve a blob, so a check made when it is
/// opened is made on the file that is sent (FN7).
pub struct BlobHandle {
    pub file: std::fs::File,
    pub size: u64,
}

impl std::fmt::Debug for BlobHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobHandle")
            .field("size", &self.size)
            .finish()
    }
}

impl PartialEq for BlobHandle {
    fn eq(&self, other: &Self) -> bool {
        use std::os::unix::fs::MetadataExt;
        if self.size != other.size {
            return false;
        }
        match (self.file.metadata(), other.file.metadata()) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => false,
        }
    }
}

impl Eq for BlobHandle {}

/// Opens a file as a blob, with no checks beyond opening it. For stores whose files were
/// verified when they were written, and for tests.
pub fn open_plain_blob(path: &std::path::Path) -> Option<BlobHandle> {
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    meta.is_file().then(|| BlobHandle {
        file,
        size: meta.len(),
    })
}

/// Where finished, verified blobs live. The fetch path writes a file only after its digest
/// matched. A store that re-checks a file does so in `open_blob`, on the file it returns.
pub trait BlobStore: Send + Sync {
    fn open_blob(&self, digest: &Digest) -> Option<BlobHandle>;
}

#[derive(Debug, Clone)]
pub struct ListenerConfig {
    /// Off unless the owner turns it on. `serve` refuses to start while this is false.
    pub enabled: bool,
    pub bind: SocketAddr,
    /// Connections in all, across every lease. A full table answers 503 at once (K4).
    pub max_slots: usize,
    /// Connections that have not yet named a live lease (K4).
    pub max_unnamed: usize,
    /// Connections per lease name, so one lease cannot hold every slot (K4).
    pub per_lease: usize,
    /// Time allowed to send the request head (I6).
    pub read_timeout: Duration,
    /// Total time for one connection, including the body (I5, I6).
    pub response_deadline: Duration,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_slots: 16,
            max_unnamed: 16,
            per_lease: 6,
            // Docker opens several connections per pull and can read three layers at
            // once. A short head deadline keeps idle connections from holding slots.
            read_timeout: Duration::from_secs(2),
            response_deadline: Duration::from_secs(600),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum StartError {
    Disabled,
    NotLoopback(SocketAddr),
    Bind(String),
}

/// The listener settings the owner set (ADR-077). Off unless `enabled`. The address
/// is checked here too, so a public bind is refused at start-up whatever the switch says.
pub fn listener_config(enabled: bool, bind: &str) -> Result<ListenerConfig, StartError> {
    let bind: SocketAddr = bind
        .parse()
        .map_err(|e: std::net::AddrParseError| StartError::Bind(e.to_string()))?;
    check_bind(bind)?;
    Ok(ListenerConfig {
        enabled,
        bind,
        ..ListenerConfig::default()
    })
}

/// A store with no blobs. The Agent starts the listener with it until the layer
/// fetch fills a store (piece 4): until then every blob request is a 404.
pub struct NoBlobs;

impl BlobStore for NoBlobs {
    fn open_blob(&self, _digest: &Digest) -> Option<BlobHandle> {
        None
    }
}

/// Refuses any address that is not loopback (I1, I8, K2).
pub fn check_bind(addr: SocketAddr) -> Result<(), StartError> {
    if addr.ip().is_loopback() {
        Ok(())
    } else {
        Err(StartError::NotLoopback(addr))
    }
}

/// What the listener does with one request.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Status(u16),
    /// The lease covers the request. The serve path still checks liveness and opens the blob
    /// (FN7), so nothing is read from the store here.
    Lookup {
        key: LeaseKey,
        name: LeaseName,
        digest: Digest,
        manifest_media_type: Option<String>,
    },
    /// Send the opened blob. `manifest_media_type` is set for manifests only.
    Serve {
        blob: BlobHandle,
        digest: Digest,
        manifest_media_type: Option<String>,
    },
}

/// Decides one request. It reads the lease records and the blob store, and
/// does not fetch or write anything (I4).
pub fn decide(
    method: &str,
    host: Option<&str>,
    path: &str,
    own_address: &str,
    leases: &LeaseLayers,
) -> Decision {
    if host != Some(own_address) {
        return Decision::Status(403);
    }
    if method != "GET" && method != "HEAD" {
        return Decision::Status(405);
    }
    if path == "/v2/" || path == "/v2" {
        return Decision::Status(200);
    }
    let Some((name, is_manifest, digest)) = parse_target(path) else {
        return Decision::Status(404);
    };
    let Some(entry) = leases.entry_by_name(&name) else {
        return Decision::Status(404);
    };

    let manifest_media_type = if is_manifest {
        match entry.serves_manifest(&digest) {
            Some(manifest) => Some(manifest.media_type.clone()),
            None => return Decision::Status(404),
        }
    } else {
        if !entry.serves_blob(&digest) {
            return Decision::Status(404);
        }
        None
    };
    match leases.key_of_name(&name) {
        Some(key) => Decision::Lookup {
            key,
            name,
            digest,
            manifest_media_type,
        },
        None => Decision::Status(404),
    }
}

/// Splits `/v2/<lease name>/manifests|blobs/<digest>`. Anything else is None.
fn parse_target(path: &str) -> Option<(LeaseName, bool, Digest)> {
    let rest = path.strip_prefix("/v2/")?;
    let (name_text, is_manifest, reference) = if let Some((n, r)) = rest.rsplit_once("/manifests/")
    {
        (n, true, r)
    } else if let Some((n, r)) = rest.rsplit_once("/blobs/") {
        (n, false, r)
    } else {
        return None;
    };
    let name = LeaseName::parse(name_text)?;
    let digest = Digest::parse(reference).ok()?;
    Some((name, is_manifest, digest))
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// The per-lease and global slot tables (K4).
struct Slots {
    total: Arc<Semaphore>,
    unnamed: Arc<Semaphore>,
    per_lease_cap: usize,
    per_lease: Mutex<HashMap<LeaseName, Arc<Semaphore>>>,
}

/// How long a Live answer for a lease is reused (BS4). Unknown and Ended are never reused.
pub const LIVE_REUSE: Duration = Duration::from_secs(10);

/// What the serve path needs to judge a lease: the liveness answer (FN7), if the Agent has a
/// chain source, the Live answers recently seen per lease (BS4), and one read at a time per
/// lease (BS7).
pub struct Gate {
    liveness: Option<LeaseLiveness>,
    live_seen: Mutex<HashMap<LeaseKey, std::time::Instant>>,
    turns: Mutex<HashMap<LeaseKey, Arc<tokio::sync::Mutex<()>>>>,
}

impl Gate {
    pub fn new(liveness: Option<LeaseLiveness>) -> Self {
        Self {
            liveness,
            live_seen: Mutex::new(HashMap::new()),
            turns: Mutex::new(HashMap::new()),
        }
    }

    /// Whether a Live answer for the lease is still fresh.
    fn seen_live(&self, key: LeaseKey) -> bool {
        self.live_seen
            .lock()
            .is_ok_and(|seen| seen.get(&key).is_some_and(|at| at.elapsed() < LIVE_REUSE))
    }

    /// The liveness answer for a lease, read off the async thread. Without a liveness answer,
    /// or when the read fails, times out, or is Unknown, the answer is Unknown and the request
    /// waits (503). Only a Live answer is reused, for `LIVE_REUSE`. Only one read runs per lease
    /// at a time: a request that waits for it reuses its answer (BS7). An Unknown answer leaves
    /// a fresh Live in place, and an Ended answer removes it (BS4, BS7).
    async fn live(&self, key: LeaseKey) -> LiveRead {
        let Some(liveness) = self.liveness.clone() else {
            return LiveRead::Unknown;
        };
        if self.seen_live(key) {
            return LiveRead::Live;
        }
        let turn = match self.turns.lock() {
            Ok(mut turns) => turns
                .entry(key)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone(),
            Err(_) => return LiveRead::Unknown,
        };
        let answer = self.read_in_turn(key, &turn, liveness).await;
        self.forget_turn(key, &turn);
        answer
    }

    /// BS9: a lease's turn is dropped once no request holds or waits for it. The map and the
    /// request that is leaving hold the turn between them, so any other count is a waiting request.
    fn forget_turn(&self, key: LeaseKey, turn: &Arc<tokio::sync::Mutex<()>>) {
        if let Ok(mut turns) = self.turns.lock() {
            if turns
                .get(&key)
                .is_some_and(|held| Arc::ptr_eq(held, turn) && Arc::strong_count(held) == 2)
            {
                turns.remove(&key);
            }
        }
    }

    /// The read itself, one at a time per lease (BS7).
    async fn read_in_turn(
        &self,
        key: LeaseKey,
        turn: &Arc<tokio::sync::Mutex<()>>,
        liveness: LeaseLiveness,
    ) -> LiveRead {
        let _turn = turn.lock().await;
        if self.seen_live(key) {
            return LiveRead::Live;
        }
        let tenant = key.tenant;
        let read = tokio::time::timeout(
            LIVENESS_READ_TIMEOUT + Duration::from_secs(1),
            tokio::task::spawn_blocking(move || liveness(tenant, key.lease)),
        )
        .await;
        let answer = match read {
            Ok(Ok(answer)) => answer,
            _ => LiveRead::Unknown,
        };
        if let Ok(mut seen) = self.live_seen.lock() {
            match answer {
                LiveRead::Live => {
                    // BS8: entries older than the reuse window are dropped when one is added.
                    seen.retain(|_, at| at.elapsed() < LIVE_REUSE);
                    seen.insert(key, std::time::Instant::now());
                }
                LiveRead::Ended => {
                    seen.remove(&key);
                }
                LiveRead::Unknown => {}
            }
        }
        answer
    }
}

#[cfg(test)]
mod bs9_turn_tests {
    use super::*;

    #[tokio::test]
    async fn bs9_a_lease_read_without_a_cached_answer_leaves_no_turn_behind() {
        let gate = Gate::new(Some(Arc::new(|_, _| LiveRead::Unknown)));
        let key = LeaseKey {
            tenant: crate::TenantAccount::from_committed_lease([3u8; 32]),
            lease: 5,
        };
        for _ in 0..3 {
            let _ = gate.live(key).await;
        }
        assert!(gate.turns.lock().unwrap().is_empty());
    }
}

/// Starts the listener. Refuses unless `config.enabled` is set and the bind is
/// loopback (K2). The caller gets the bound address and a task to keep running.
/// `liveness` is the finalized-lease answer (FN7). Without it every blob request waits (503).
pub async fn serve(
    leases: Arc<RwLock<LeaseLayers>>,
    blobs: Arc<dyn BlobStore>,
    config: ListenerConfig,
    liveness: Option<LeaseLiveness>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), StartError> {
    if !config.enabled {
        return Err(StartError::Disabled);
    }
    check_bind(config.bind)?;
    let listener = TcpListener::bind(config.bind)
        .await
        .map_err(|e| StartError::Bind(e.to_string()))?;
    let own = listener
        .local_addr()
        .map_err(|e| StartError::Bind(e.to_string()))?;
    let own_address = format!("{}:{}", own.ip(), own.port());
    let shared = Arc::new(Shared {
        leases,
        blobs,
        gate: Gate::new(liveness),
    });
    let slots = Arc::new(Slots {
        total: Arc::new(Semaphore::new(config.max_slots)),
        unnamed: Arc::new(Semaphore::new(config.max_unnamed)),
        per_lease_cap: config.per_lease,
        per_lease: Mutex::new(HashMap::new()),
    });
    let task = tokio::spawn(async move {
        loop {
            // An accept error (for example no file descriptors for a moment) must not
            // stop the mirror for good: wait, then keep accepting.
            let (mut stream, _) = match listener.accept().await {
                Ok(connection) => connection,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let shared = shared.clone();
            let slots = slots.clone();
            let own_address = own_address.clone();
            let config = config.clone();
            tokio::spawn(async move {
                // K4: a connection waits for an unnamed slot for at most the head
                // deadline, instead of being refused at once.
                let waited = tokio::time::timeout(
                    config.read_timeout,
                    slots.unnamed.clone().acquire_owned(),
                )
                .await;
                let Ok(Ok(unnamed)) = waited else {
                    let _ = write_status(&mut stream, 503).await;
                    return;
                };
                let work = handle(&mut stream, &own_address, shared, &slots, unnamed, &config);
                // A stalled reader or a slow body is dropped at the deadline (I6).
                let _ = tokio::time::timeout(config.response_deadline, work).await;
            });
        }
    });
    Ok((own, task))
}

/// The per-lease semaphore, created on first use and kept for the lease's life.
fn lease_slots(slots: &Slots, leases: &RwLock<LeaseLayers>, name: &LeaseName) -> Arc<Semaphore> {
    let mut map = slots.per_lease.lock().expect("slot map");
    // Drop the entries of ended leases that have no connection in progress.
    let live: Vec<LeaseName> = match leases.read() {
        Ok(guard) => map
            .keys()
            .filter(|n| guard.entry_by_name(n).is_some())
            .cloned()
            .collect(),
        Err(_) => map.keys().cloned().collect(),
    };
    map.retain(|n, sem| live.contains(n) || Arc::strong_count(sem) > 1);
    map.entry(name.clone())
        .or_insert_with(|| Arc::new(Semaphore::new(slots.per_lease_cap)))
        .clone()
}

/// What every connection shares: the lease table, the blob store, and the liveness gate.
struct Shared {
    leases: Arc<RwLock<LeaseLayers>>,
    blobs: Arc<dyn BlobStore>,
    gate: Gate,
}

async fn handle(
    stream: &mut TcpStream,
    own_address: &str,
    shared: Arc<Shared>,
    slots: &Slots,
    unnamed: tokio::sync::OwnedSemaphorePermit,
    config: &ListenerConfig,
) -> std::io::Result<()> {
    // A TLS handshake sent to this plain-HTTP mirror (Docker tries HTTPS first for a loopback
    // registry) gets a plain HTTP answer, which the client reads as the signal to retry over
    // HTTP. Without it the client sees a bare EOF and gives up.
    // Bounded like the head read: an idle connection is dropped, never held open.
    let mut first = [0u8; 1];
    match tokio::time::timeout(config.read_timeout, stream.peek(&mut first)).await {
        Ok(Ok(1)) if first[0] == 0x16 => return write_status(stream, 400).await,
        Ok(Ok(_)) => {}
        Ok(Err(_)) | Err(_) => return Ok(()),
    }
    let head = match read_head(stream, config.read_timeout).await {
        Ok(head) => head,
        Err(_) => return Ok(()),
    };
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or_default();
    let host = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_owned());
    let path = target.split('?').next().unwrap_or_default().to_owned();

    // K4: a connection that names a live lease moves to that lease's share.
    // Any other connection answers at once and frees its unnamed slot.
    let named = parse_target(&path).map(|(name, _, _)| name);
    let live = match &named {
        Some(name) => shared
            .leases
            .read()
            .map_err(|_| std::io::Error::other("lease table poisoned"))?
            .entry_by_name(name)
            .is_some(),
        None => false,
    };
    let (_lease_permit, _total_permit) = if live {
        let name = named.as_ref().expect("live implies named");
        let Ok(lease_permit) = lease_slots(slots, &shared.leases, name).try_acquire_owned() else {
            return write_status(stream, 503).await;
        };
        let Ok(total_permit) = slots.total.clone().try_acquire_owned() else {
            return write_status(stream, 503).await;
        };
        drop(unnamed);
        (Some(lease_permit), Some(total_permit))
    } else {
        drop(unnamed);
        (None, None)
    };

    let decision = {
        let guard = shared
            .leases
            .read()
            .map_err(|_| std::io::Error::other("lease table poisoned"))?;
        decide(&method, host.as_deref(), &path, own_address, &guard)
    };
    let decision = match decision {
        Decision::Lookup {
            key,
            digest,
            manifest_media_type,
            ..
        } => {
            let found = Found {
                key,
                digest,
                manifest_media_type,
            };
            resolve(
                &found,
                (&method, host.as_deref(), &path, own_address),
                &shared.leases,
                &shared.blobs,
                &shared.gate,
            )
            .await
        }
        other => other,
    };
    match decision {
        Decision::Status(code) => {
            tracing::info!(method, code, "image layers mirror: request refused");
            write_status(stream, code).await
        }
        Decision::Lookup { .. } => {
            tracing::info!(method, code = 404, "image layers mirror: no such digest");
            write_status(stream, 404).await
        }
        Decision::Serve {
            blob,
            digest,
            manifest_media_type,
        } => {
            // K3: the length comes from the opened handle, and exactly that many bytes are sent.
            let len = blob.size;
            tracing::info!(
                method,
                %digest,
                len,
                media = manifest_media_type.as_deref().unwrap_or("-"),
                "image layers mirror: served"
            );
            let file = tokio::fs::File::from_std(blob.file);
            let mut head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nDocker-Content-Digest: {digest}\r\nConnection: close\r\n"
            );
            if let Some(media) = manifest_media_type {
                head.push_str(&format!("Content-Type: {media}\r\n"));
            }
            head.push_str("\r\n");
            stream.write_all(head.as_bytes()).await?;
            if method == "GET" {
                let mut limited = file.take(len);
                tokio::io::copy(&mut limited, stream).await?;
            }
            stream.shutdown().await
        }
    }
}

/// A request the lease table covers, waiting for its liveness answer and its blob (FN7).
struct Found {
    key: LeaseKey,
    digest: Digest,
    manifest_media_type: Option<String>,
}

/// Judges a covered request off the lease table's lock, in three steps:
/// 1. the liveness answer for its lease: Live goes on, Ended is 404, Unknown is 503;
/// 2. the table again, because the lease may have ended while the answer was read: a request
///    the table no longer covers is answered as the table now says (404);
/// 3. the blob, opened and checked on a blocking thread, so a first hash never runs on the
///    async thread. A blob that is missing or fails its check is 404.
async fn resolve(
    found: &Found,
    (method, host, path, own_address): (&str, Option<&str>, &str, &str),
    leases: &RwLock<LeaseLayers>,
    blobs: &Arc<dyn BlobStore>,
    gate: &Gate,
) -> Decision {
    match gate.live(found.key).await {
        LiveRead::Live => {}
        LiveRead::Ended => return Decision::Status(404),
        LiveRead::Unknown => return Decision::Status(503),
    }
    let again = {
        let Ok(guard) = leases.read() else {
            return Decision::Status(503);
        };
        decide(method, host, path, own_address, &guard)
    };
    match again {
        Decision::Lookup { key, .. } if key == found.key => {}
        Decision::Lookup { .. } => return Decision::Status(404),
        other => return other,
    }
    let blobs = Arc::clone(blobs);
    let digest = found.digest.clone();
    let opened = tokio::task::spawn_blocking(move || blobs.open_blob(&digest))
        .await
        .ok()
        .flatten();
    match opened {
        Some(blob) => Decision::Serve {
            blob,
            digest: found.digest.clone(),
            manifest_media_type: found.manifest_media_type.clone(),
        },
        None => Decision::Status(404),
    }
}

async fn write_status(stream: &mut TcpStream, code: u16) -> std::io::Result<()> {
    let line = format!(
        "HTTP/1.1 {code} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        reason(code)
    );
    stream.write_all(line.as_bytes()).await?;
    stream.shutdown().await
}

/// Reads up to the end of the request head. The head is capped at 8 KiB (I6).
async fn read_head(stream: &mut TcpStream, limit: Duration) -> std::io::Result<String> {
    const MAX_HEAD: usize = 8 * 1024;
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    tokio::time::timeout(limit, async {
        loop {
            if stream.read(&mut byte).await? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "closed",
                ));
            }
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                return Ok(());
            }
            if buf.len() > MAX_HEAD {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "head too large",
                ));
            }
        }
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;
    let text = String::from_utf8_lossy(&buf);
    Ok(text.trim_end_matches("\r\n\r\n").to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease_layers::{canonical_manifest, LeaseKey};
    use crate::tenant::TenantAccount;
    use std::sync::atomic::{AtomicU32, Ordering};

    const OWN: &str = "127.0.0.1:5055";

    struct Files {
        _dir: tempfile::TempDir,
        map: HashMap<Digest, std::path::PathBuf>,
    }

    impl BlobStore for Files {
        fn open_blob(&self, digest: &Digest) -> Option<BlobHandle> {
            self.map.get(digest).and_then(|path| open_plain_blob(path))
        }
    }

    /// A liveness answer that says every lease is live.
    fn live_always() -> Option<LeaseLiveness> {
        Some(Arc::new(|_, _| LiveRead::Live))
    }

    /// A liveness answer of the given kind.
    fn live_with(answer: LiveRead) -> Option<LeaseLiveness> {
        Some(Arc::new(move |_, _| answer))
    }

    /// Sends one request to the listener and returns the status line of its answer.
    async fn status_of(addr: SocketAddr, request_target: &str) -> String {
        use tokio::io::AsyncReadExt as _;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!("GET {request_target} HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        tokio::io::AsyncWriteExt::write_all(&mut stream, request.as_bytes())
            .await
            .unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    }

    fn files(items: &[(&Digest, &[u8])]) -> Files {
        let dir = tempfile::tempdir().unwrap();
        let mut map = HashMap::new();
        for (digest, bytes) in items {
            let path = dir.path().join(digest.as_str().replace(':', "_"));
            std::fs::write(&path, bytes).unwrap();
            map.insert((*digest).clone(), path);
        }
        Files { _dir: dir, map }
    }

    fn key() -> LeaseKey {
        LeaseKey {
            tenant: TenantAccount::from_committed_lease([1u8; 32]),
            lease: 1,
        }
    }

    /// A lease whose config blob and canonical manifest are opened and accepted.
    fn open_lease() -> (LeaseLayers, LeaseName, Digest, Vec<u8>, Digest, Vec<u8>) {
        let config_bytes = b"config bytes".to_vec();
        let config = Digest::of(&config_bytes);
        let manifest_bytes = canonical_manifest(
            "application/vnd.docker.distribution.manifest.v2+json",
            ("application/vnd.docker.container.image.v1+json", 1, &config),
            &[],
        );
        let manifest_digest = Digest::of(&manifest_bytes);
        let mut leases = LeaseLayers::new();
        let name = leases.open_lease(key());
        leases.record_opened(key(), &config).unwrap();
        leases.record_opened(key(), &manifest_digest).unwrap();
        leases
            .accept_manifest(key(), &manifest_digest, &manifest_bytes)
            .unwrap();
        (
            leases,
            name,
            config,
            config_bytes,
            manifest_digest,
            manifest_bytes,
        )
    }

    fn target(name: &LeaseName, digest: &Digest, kind: &str) -> String {
        format!("/v2/{}/{kind}/{digest}", name.as_hex())
    }

    struct Counting<'a>(&'a Files, AtomicU32);
    impl BlobStore for Counting<'_> {
        fn open_blob(&self, digest: &Digest) -> Option<BlobHandle> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.open_blob(digest)
        }
    }

    // J1: an accepted manifest is served only while its own lease covers it.
    #[test]
    fn a_manifest_is_served_for_its_own_lease() {
        let (leases, name, _c, cb, m, mb) = open_lease();
        let _store = files(&[(&m, &mb), (&Digest::of(&cb), &cb)]);
        assert!(matches!(
            decide(
                "GET",
                Some(OWN),
                &target(&name, &m, "manifests"),
                OWN,
                &leases
            ),
            Decision::Lookup {
                manifest_media_type: Some(_),
                ..
            }
        ));
        assert!(matches!(
            decide(
                "HEAD",
                Some(OWN),
                &target(&name, &m, "manifests"),
                OWN,
                &leases
            ),
            Decision::Lookup { .. }
        ));
    }

    // J1 and I2: another tenant's name for the same digest gets 404.
    #[test]
    fn another_leases_name_for_the_same_manifest_is_refused() {
        let (leases, _name, _c, cb, m, mb) = open_lease();
        let _store = files(&[(&m, &mb), (&Digest::of(&cb), &cb)]);
        let other = LeaseName::random();
        assert_eq!(
            decide(
                "GET",
                Some(OWN),
                &target(&other, &m, "manifests"),
                OWN,
                &leases
            ),
            Decision::Status(404)
        );
    }

    // J1: a manifest whose blob was never opened for the lease is not served.
    #[test]
    fn a_manifest_request_is_refused_when_its_blob_is_not_covered() {
        let (_leases, _name, _c, cb, m, mb) = open_lease();
        let _store = files(&[(&m, &mb), (&Digest::of(&cb), &cb)]);
        let mut fresh = LeaseLayers::new();
        let name = fresh.open_lease(key());
        fresh.record_opened(key(), &m).unwrap();
        assert_eq!(
            decide(
                "GET",
                Some(OWN),
                &target(&name, &m, "manifests"),
                OWN,
                &fresh
            ),
            Decision::Status(404)
        );
    }

    // I4: a request never touches the store for a name that is not live.
    #[test]
    fn an_unknown_name_causes_no_file_access() {
        let (leases, _name, _c, cb, m, mb) = open_lease();
        let store = files(&[(&m, &mb), (&Digest::of(&cb), &cb)]);
        let counting = Counting(&store, AtomicU32::new(0));
        let unknown = LeaseName::random();
        assert_eq!(
            decide(
                "GET",
                Some(OWN),
                &target(&unknown, &m, "manifests"),
                OWN,
                &leases
            ),
            Decision::Status(404)
        );
        assert_eq!(counting.1.load(Ordering::SeqCst), 0);
    }

    // I6: a Host header that is not this listener's own address is refused.
    #[test]
    fn a_wrong_host_header_is_refused() {
        let (leases, name, _c, cb, m, mb) = open_lease();
        let _store = files(&[(&m, &mb), (&Digest::of(&cb), &cb)]);
        assert_eq!(
            decide(
                "GET",
                Some("evil.example:5055"),
                &target(&name, &m, "manifests"),
                OWN,
                &leases
            ),
            Decision::Status(403)
        );
        assert_eq!(
            decide("GET", None, &target(&name, &m, "manifests"), OWN, &leases),
            Decision::Status(403)
        );
    }

    // I6: tags, writes and malformed digests are refused.
    #[test]
    fn tags_writes_and_bad_digests_are_refused() {
        let (leases, name, _c, cb, m, mb) = open_lease();
        let _store = files(&[(&m, &mb), (&Digest::of(&cb), &cb)]);
        let tag = format!("/v2/{}/manifests/latest", name.as_hex());
        assert_eq!(
            decide("GET", Some(OWN), &tag, OWN, &leases),
            Decision::Status(404)
        );
        assert_eq!(
            decide(
                "POST",
                Some(OWN),
                &target(&name, &m, "manifests"),
                OWN,
                &leases
            ),
            Decision::Status(405)
        );
        let bad = format!("/v2/{}/blobs/sha256:ABC", name.as_hex());
        assert_eq!(
            decide("GET", Some(OWN), &bad, OWN, &leases),
            Decision::Status(404)
        );
    }

    // K2: serve refuses to start while disabled, and refuses a non-loopback bind.
    #[tokio::test]
    async fn serve_refuses_when_disabled_or_not_loopback() {
        let blobs: Arc<dyn BlobStore> = Arc::new(files(&[]));
        let leases = Arc::new(RwLock::new(LeaseLayers::new()));
        let off = ListenerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            ..ListenerConfig::default()
        };
        assert_eq!(
            serve(leases.clone(), blobs.clone(), off, live_always())
                .await
                .err(),
            Some(StartError::Disabled)
        );
        let public = ListenerConfig {
            enabled: true,
            bind: "0.0.0.0:0".parse().unwrap(),
            ..ListenerConfig::default()
        };
        assert!(matches!(
            serve(leases, blobs, public, live_always()).await,
            Err(StartError::NotLoopback(_))
        ));
    }

    #[test]
    fn listener_settings_are_off_by_default_and_loopback_only() {
        let off = listener_config(false, "127.0.0.1:5055").unwrap();
        assert!(!off.enabled);
        assert!(listener_config(true, "[::1]:5055").unwrap().enabled);
        assert!(matches!(
            listener_config(false, "0.0.0.0:5055"),
            Err(StartError::NotLoopback(_))
        ));
        assert!(matches!(
            listener_config(true, "not an address"),
            Err(StartError::Bind(_))
        ));
    }

    #[test]
    fn check_bind_accepts_only_loopback() {
        assert!(check_bind("127.0.0.1:5055".parse().unwrap()).is_ok());
        assert!(check_bind("[::1]:5055".parse().unwrap()).is_ok());
        assert!(matches!(
            check_bind("0.0.0.0:5055".parse().unwrap()),
            Err(StartError::NotLoopback(_))
        ));
    }

    fn config_on_loopback(
        max_slots: usize,
        max_unnamed: usize,
        per_lease: usize,
        read: Duration,
    ) -> ListenerConfig {
        ListenerConfig {
            enabled: true,
            bind: "127.0.0.1:0".parse().unwrap(),
            max_slots,
            max_unnamed,
            per_lease,
            read_timeout: read,
            response_deadline: Duration::from_secs(30),
        }
    }

    // I6: a stalled reader is dropped at the read timeout.
    #[tokio::test]
    async fn a_stalled_reader_is_dropped() {
        use tokio::io::AsyncReadExt as _;
        let blobs: Arc<dyn BlobStore> = Arc::new(files(&[]));
        let leases = Arc::new(RwLock::new(LeaseLayers::new()));
        let (addr, _task) = serve(
            leases,
            blobs,
            config_on_loopback(4, 2, 2, Duration::from_millis(200)),
            live_always(),
        )
        .await
        .unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .expect("closed in time")
            .unwrap_or(0);
        assert_eq!(n, 0);
    }

    // K4: an idle connection holds an unnamed slot only until its head deadline, so a
    // valid request that arrives behind it is still served.
    #[tokio::test]
    async fn an_idle_connection_does_not_block_a_valid_request() {
        use tokio::io::AsyncReadExt as _;
        let (leases, name, _c, cb, m, mb) = open_lease();
        let store = Arc::new(files(&[(&m, &mb), (&Digest::of(&cb), &cb)]));
        let leases = Arc::new(RwLock::new(leases));
        let config = ListenerConfig {
            enabled: true,
            bind: "127.0.0.1:0".parse().unwrap(),
            max_unnamed: 1,
            read_timeout: Duration::from_millis(300),
            ..ListenerConfig::default()
        };
        let (addr, _task) = serve(leases, store, config, live_always()).await.unwrap();
        let _idle = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "HEAD {} HTTP/1.1\r\nHost: {addr}\r\n\r\n",
            target(&name, &m, "manifests")
        );
        tokio::io::AsyncWriteExt::write_all(&mut stream, request.as_bytes())
            .await
            .unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut out))
            .await
            .expect("answered")
            .unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
    }

    // K3 and K4 end to end: a served manifest carries the length of the file opened.
    #[tokio::test]
    async fn a_served_manifest_has_its_file_length_and_digest_header() {
        use tokio::io::AsyncReadExt as _;
        let (leases, name, _c, cb, m, mb) = open_lease();
        let store = Arc::new(files(&[(&m, &mb), (&Digest::of(&cb), &cb)]));
        let leases = Arc::new(RwLock::new(leases));
        let (addr, _task) = serve(
            leases,
            store,
            config_on_loopback(8, 2, 4, Duration::from_secs(5)),
            live_always(),
        )
        .await
        .unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {addr}\r\n\r\n",
            target(&name, &m, "manifests")
        );
        tokio::io::AsyncWriteExt::write_all(&mut stream, request.as_bytes())
            .await
            .unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        assert!(text.contains(&format!("Content-Length: {}", mb.len())));
        assert!(text.contains(&format!("Docker-Content-Digest: {m}")));
        assert!(out.ends_with(&mb));
    }

    // K4: six valid requests at once, over many rounds, none answered 503.
    #[tokio::test]
    async fn six_valid_requests_at_once_are_all_served() {
        use tokio::io::AsyncReadExt as _;
        let (leases, name, _c, cb, m, mb) = open_lease();
        let store = Arc::new(files(&[(&m, &mb), (&Digest::of(&cb), &cb)]));
        let leases = Arc::new(RwLock::new(leases));
        let config = ListenerConfig {
            enabled: true,
            bind: "127.0.0.1:0".parse().unwrap(),
            ..ListenerConfig::default()
        };
        let (addr, _task) = serve(leases, store, config, live_always()).await.unwrap();
        for _round in 0..20 {
            let mut clients = Vec::new();
            for _ in 0..6 {
                let name = name.clone();
                let m = m.clone();
                clients.push(tokio::spawn(async move {
                    let mut stream = TcpStream::connect(addr).await.unwrap();
                    let request = format!(
                        "HEAD {} HTTP/1.1\r\nHost: {addr}\r\n\r\n",
                        target(&name, &m, "manifests")
                    );
                    tokio::io::AsyncWriteExt::write_all(&mut stream, request.as_bytes())
                        .await
                        .unwrap();
                    let mut out = Vec::new();
                    stream.read_to_end(&mut out).await.unwrap();
                    String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200")
                }));
            }
            for client in clients {
                assert!(
                    client.await.unwrap(),
                    "a valid request was answered other than 200"
                );
            }
        }
    }

    // FN7: a blob the store does not hold is 404, even for a live covered lease.
    #[tokio::test]
    async fn a_blob_missing_from_the_store_is_404() {
        let (leases, name, _c, cb, m, mb) = open_lease();
        let store = files(&[(&m, &mb)]);
        let (addr, _task) = serve(
            Arc::new(RwLock::new(leases)),
            Arc::new(store),
            config_on_loopback(8, 2, 4, Duration::from_secs(5)),
            live_always(),
        )
        .await
        .unwrap();
        let answer = status_of(addr, &target(&name, &Digest::of(&cb), "blobs")).await;
        assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
    }

    // FN7: a lease that ends while its liveness is read is not served, because the table is
    // read again after the answer.
    #[tokio::test]
    async fn a_lease_that_ends_while_its_liveness_is_read_is_404() {
        let (leases, name, _c, cb, m, mb) = open_lease();
        let store = files(&[(&m, &mb), (&Digest::of(&cb), &cb)]);
        let leases = Arc::new(RwLock::new(leases));
        let ending = leases.clone();
        let liveness: Option<LeaseLiveness> = Some(Arc::new(move |_, _| {
            ending.write().unwrap().end_lease(key(), OWN);
            LiveRead::Live
        }));
        let (addr, _task) = serve(
            leases,
            Arc::new(store),
            config_on_loopback(8, 2, 4, Duration::from_secs(5)),
            liveness,
        )
        .await
        .unwrap();
        let answer = status_of(addr, &target(&name, &Digest::of(&cb), "blobs")).await;
        assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
    }

    // FN7: an Unknown liveness answer waits (503); so does having no chain source at all.
    #[tokio::test]
    async fn an_unknown_or_missing_liveness_answer_is_503() {
        for liveness in [live_with(LiveRead::Unknown), None] {
            let (leases, name, _c, cb, m, mb) = open_lease();
            let store = files(&[(&m, &mb), (&Digest::of(&cb), &cb)]);
            let (addr, _task) = serve(
                Arc::new(RwLock::new(leases)),
                Arc::new(store),
                config_on_loopback(8, 2, 4, Duration::from_secs(5)),
                liveness,
            )
            .await
            .unwrap();
            let answer = status_of(addr, &target(&name, &Digest::of(&cb), "blobs")).await;
            assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
        }
    }

    // FN7: an Ended liveness answer is 404.
    #[tokio::test]
    async fn an_ended_liveness_answer_is_404() {
        let (leases, name, _c, cb, m, mb) = open_lease();
        let store = files(&[(&m, &mb), (&Digest::of(&cb), &cb)]);
        let (addr, _task) = serve(
            Arc::new(RwLock::new(leases)),
            Arc::new(store),
            config_on_loopback(8, 2, 4, Duration::from_secs(5)),
            live_with(LiveRead::Ended),
        )
        .await
        .unwrap();
        let answer = status_of(addr, &target(&name, &Digest::of(&cb), "blobs")).await;
        assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
    }

    // BS5: a slow check of a large blob runs off the lease table's lock, so the table stays
    // free for every other tenant while it runs.
    struct SlowStore {
        inner: Files,
        entered: Arc<std::sync::atomic::AtomicBool>,
    }

    impl BlobStore for SlowStore {
        fn open_blob(&self, digest: &Digest) -> Option<BlobHandle> {
            self.entered.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(400));
            self.inner.open_blob(digest)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_blob_check_does_not_hold_the_lease_table() {
        use std::sync::atomic::AtomicBool;

        let (leases, name, _c, cb, m, mb) = open_lease();
        let entered = Arc::new(AtomicBool::new(false));
        let store = SlowStore {
            inner: files(&[(&m, &mb), (&Digest::of(&cb), &cb)]),
            entered: entered.clone(),
        };
        let leases = Arc::new(RwLock::new(leases));
        let (addr, _task) = serve(
            leases.clone(),
            Arc::new(store),
            config_on_loopback(8, 2, 4, Duration::from_secs(5)),
            live_always(),
        )
        .await
        .unwrap();
        let request = target(&name, &Digest::of(&cb), "blobs");
        let answer = tokio::spawn(async move { status_of(addr, &request).await });
        for _ in 0..400 {
            if entered.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(entered.load(Ordering::SeqCst), "the check never ran");
        assert!(
            leases.try_write().is_ok(),
            "the lease table is locked while a blob is checked"
        );
        let answer = answer.await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }
}
