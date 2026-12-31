//! ADR-077 slice L1 (Agent side): fetch one layer by digest.
//!
//! Each source is untrusted (ADR-052 §2). A layer is accepted only when the
//! bytes hash to the digest it was asked for. The fetch streams into a
//! partial file, checks the size cap while it streams, and removes the partial
//! file on every failure. A source that returns bad bytes does not stop the
//! fetch: the next source is tried.

use crate::lease_layers::{
    parse_manifest, AcceptError, Digest as ImageDigest, LeaseKey, LeaseLayers, MAX_MANIFEST_LAYERS,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// IL52: a registry write lock held longer than this is logged when it is released. A disk that
/// hangs under the lock blocks every reader of the registry, the tasks of the runtime included.
pub const LOCK_HOLD_LOG_AFTER: Duration = Duration::from_secs(5);

/// The registry's write lock, timed (IL52): dropping it logs a hold longer than
/// [`LOCK_HOLD_LOG_AFTER`], with the place that took it.
pub struct TimedWrite<'a> {
    guard: std::sync::RwLockWriteGuard<'a, LeaseLayers>,
    since: Instant,
    place: &'static str,
}

impl std::ops::Deref for TimedWrite<'_> {
    type Target = LeaseLayers;
    fn deref(&self) -> &LeaseLayers {
        &self.guard
    }
}

impl std::ops::DerefMut for TimedWrite<'_> {
    fn deref_mut(&mut self) -> &mut LeaseLayers {
        &mut self.guard
    }
}

impl Drop for TimedWrite<'_> {
    fn drop(&mut self) {
        let held = self.since.elapsed();
        if held > LOCK_HOLD_LOG_AFTER {
            tracing::warn!(
                place = self.place,
                held_ms = held.as_millis() as u64,
                "the layer registry's write lock was held a long time (a slow or hung disk under it)"
            );
        }
    }
}

/// Takes the registry's write lock, timed (IL52). Fails when the lock is poisoned, as `write` does.
pub fn write_timed<'a>(
    registry: &'a RwLock<LeaseLayers>,
    place: &'static str,
) -> Result<TimedWrite<'a>, std::sync::PoisonError<std::sync::RwLockWriteGuard<'a, LeaseLayers>>> {
    let guard = registry.write()?;
    Ok(TimedWrite {
        guard,
        since: Instant::now(),
        place,
    })
}

/// ADR-077 §4 (Q6): the default cap on one image's layers, in bytes.
pub const DEFAULT_LAYER_CAP_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// A place that may hold a layer. The storage client implements it.
///
/// RD3c: a source is used from a helper thread that the fetch can walk away from. A read that
/// stops making progress for longer than [`ImageLimits::read_stall`] is abandoned: the fetch
/// returns, its reservation and partial file go, and the helper thread (which holds only the
/// reader) stays until its read returns. Abandoned helpers are counted per account; while one is
/// unfinished, the account starts no new fetch (see `FetchSlots`).
pub trait LayerSource: Send + Sync {
    /// Opens the stored bytes for `digest`. `Ok(None)` means this source does
    /// not hold the digest.
    fn open(&self, digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>>;
}

/// A layer source, shared so that a read can run on a helper thread.
pub type SourceRef = Arc<dyn LayerSource>;

/// How long a read may make no progress before the fetch abandons it (RD3c).
pub const READ_STALL_LIMIT: Duration = Duration::from_secs(60);
/// How often the fetch thread wakes to check the cancel flag and the deadline while it waits.
const READ_WAKE: Duration = Duration::from_millis(500);

#[derive(Debug, PartialEq, Eq)]
pub enum LayerFetchError {
    /// The digest is not `sha256:<64 lowercase hex>`.
    NotPinned,
    /// No source held the digest.
    NotFound,
    /// The layer grew past the cap. The partial file was removed.
    TooLarge { cap: u64 },
    /// The last source's bytes did not hash to the digest.
    Mismatch,
    /// Reading or writing failed on the last source.
    Io(String),
    /// The time allowed for the fetch ran out. The partial file was removed.
    TimedOut,
    /// A read made no progress for the stall limit and was abandoned (RD3c). Its helper thread
    /// is counted against its account until it returns.
    Stalled,
    /// The lease ended while the layer was downloading (RD3c).
    Cancelled,
}

/// Fetches the layer named by `digest` into `dest_dir`, checking it against
/// `digest` and `cap` while it streams. Returns the final path.
pub fn fetch_layer(
    digest: &str,
    sources: &[SourceRef],
    dest_dir: &Path,
    cap: u64,
) -> Result<PathBuf, LayerFetchError> {
    fetch_layer_within(digest, sources, dest_dir, cap, None)
}

/// As `fetch_layer`, and gives up once `deadline` has passed (and abandons a read that stalls).
pub fn fetch_layer_within(
    digest: &str,
    sources: &[SourceRef],
    dest_dir: &Path,
    cap: u64,
    deadline: Option<Instant>,
) -> Result<PathBuf, LayerFetchError> {
    fetch_layer_bounded(
        digest,
        sources,
        dest_dir,
        cap,
        deadline,
        &AtomicBool::new(false),
        READ_STALL_LIMIT,
        None,
    )
}

/// The reader of one source, on its own thread (RD3c). The fetch thread only receives what it
/// sends; `finished` is set when the thread returns, so an abandoned read can be counted until
/// it does.
struct Helper {
    events: std::sync::mpsc::Receiver<ReadEvent>,
    finished: Arc<AtomicBool>,
}

enum ReadEvent {
    Chunk(Vec<u8>),
    End,
    Failed(String),
    Missing,
}

fn spawn_reader(source: SourceRef, digest: String) -> Helper {
    let (tx, events) = std::sync::mpsc::sync_channel::<ReadEvent>(4);
    let finished = Arc::new(AtomicBool::new(false));
    struct Finished(Arc<AtomicBool>);
    impl Drop for Finished {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let done = Finished(Arc::clone(&finished));
    // If the thread cannot start, the closure (and so `tx`) is dropped: the fetch sees the
    // reader stopped, and `done` marks the helper finished.
    let _ = std::thread::Builder::new()
        .name("layer-read".to_string())
        .spawn(move || {
            let _done = done;
            let mut reader = match source.open(&digest) {
                Ok(Some(reader)) => reader,
                Ok(None) => {
                    let _ = tx.send(ReadEvent::Missing);
                    return;
                }
                Err(error) => {
                    let _ = tx.send(ReadEvent::Failed(error.to_string()));
                    return;
                }
            };
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => {
                        let _ = tx.send(ReadEvent::End);
                        return;
                    }
                    Ok(read) => {
                        // The fetch dropped its end (abandoned or done): stop reading.
                        if tx.send(ReadEvent::Chunk(buffer[..read].to_vec())).is_err() {
                            return;
                        }
                    }
                    Err(error) => {
                        let _ = tx.send(ReadEvent::Failed(error.to_string()));
                        return;
                    }
                }
            }
        });
    Helper { events, finished }
}

/// The fetch of one layer with the RD3c bounds: each source is read on a helper thread, a read
/// that stalls for `stall` is abandoned (`Stalled`), the cancel flag and the deadline are checked
/// at every wake, and the partial file is removed on every failure. `owner` is the lease whose
/// fetch this is, so an abandoned helper is counted against it.
#[allow(clippy::too_many_arguments)]
fn fetch_layer_bounded(
    digest: &str,
    sources: &[SourceRef],
    dest_dir: &Path,
    cap: u64,
    deadline: Option<Instant>,
    cancel: &AtomicBool,
    stall: Duration,
    owner: Option<(&Arc<RwLock<LeaseLayers>>, LeaseKey)>,
) -> Result<PathBuf, LayerFetchError> {
    let hex_part = digest
        .strip_prefix("sha256:")
        .filter(|hex| is_lower_hex_64(hex))
        .ok_or(LayerFetchError::NotPinned)?;
    let final_path = dest_dir.join(hex_part);
    // IL21: a blob an earlier try of this lease brought and verified is kept, and is not read
    // from any source again. IL23: only the lease's own kept set counts; a file another tenant or
    // lease left in the folder is never reused, and a call with no lease never reuses one.
    let kept_here = owner.is_some_and(|(registry, key)| {
        registry.read().is_ok_and(|guard| {
            ImageDigest::parse(digest).is_ok_and(|parsed| guard.holds_kept(key, &parsed))
        })
    });
    if kept_here {
        if let Ok(existing) = hash_file(&final_path) {
            if existing == digest {
                return Ok(final_path);
            }
        }
    }
    // One partial file per fetch (IW3): two fetches of one digest never share a file.
    let partial_path = dest_dir.join(format!(
        ".{hex_part}.{:016x}.partial",
        rand::random::<u64>()
    ));
    let mut last_error = LayerFetchError::NotFound;
    // RH9: a source that answers "not here" in the first pass (a holder that failed once, while
    // another holds the digest) is asked again in a second pass, after the others have had
    // their turn. Without it, a later failure leaves the layer failed although that source
    // would have served it.
    let mut skipped: Vec<usize> = Vec::new();
    let first_pass: Vec<usize> = (0..sources.len()).collect();
    for (pass, indexes) in [first_pass, Vec::new()].into_iter().enumerate() {
        let indexes = if pass == 0 {
            indexes
        } else {
            std::mem::take(&mut skipped)
        };
        for index in indexes {
            let source = &sources[index];
            let helper = spawn_reader(Arc::clone(source), digest.to_string());
            let outcome = stream_from_helper(&helper, &partial_path, cap, deadline, cancel, stall);
            // RD3d: a helper still inside its read when the fetch leaves, whatever the reason
            // (stall, timeout, cancel, size, write error), is counted against the lease's account.
            if !helper.finished.load(Ordering::SeqCst) {
                if let Some((registry, key)) = owner {
                    if let Ok(mut records) = write_timed(registry, "fetch owner ends") {
                        records
                            .fetches()
                            .note_stuck(key, Arc::clone(&helper.finished));
                    }
                }
            }
            match outcome {
                Ok(actual) if actual == digest => {
                    // IW3: the link fails if a final file is already there, so a file in use
                    // is never replaced. An existing file is kept only if its bytes hash to
                    // the digest.
                    let linked = fs::hard_link(&partial_path, &final_path);
                    let _ = fs::remove_file(&partial_path);
                    match linked {
                        Ok(()) => return Ok(final_path),
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            return match hash_file(&final_path) {
                                Ok(existing) if existing == digest => Ok(final_path),
                                _ => Err(LayerFetchError::Io(
                                    "a different file already holds this digest".to_string(),
                                )),
                            };
                        }
                        Err(error) => return Err(LayerFetchError::Io(error.to_string())),
                    }
                }
                Ok(_) => {
                    let _ = fs::remove_file(&partial_path);
                    last_error = LayerFetchError::Mismatch;
                }
                Err(LayerFetchError::NotFound) => {
                    // This source does not hold the digest: the next one is asked.
                    let _ = fs::remove_file(&partial_path);
                    if pass == 0 {
                        skipped.push(index);
                    }
                }
                Err(LayerFetchError::Stalled) => {
                    let _ = fs::remove_file(&partial_path);
                    return Err(LayerFetchError::Stalled);
                }
                Err(error @ (LayerFetchError::TimedOut | LayerFetchError::Cancelled)) => {
                    let _ = fs::remove_file(&partial_path);
                    return Err(error);
                }
                Err(error) => {
                    let _ = fs::remove_file(&partial_path);
                    last_error = error;
                }
            }
        }
    }
    Err(last_error)
}

/// Streams a helper's chunks into `partial_path`, hashing as it goes. Returns the digest of what
/// was written. Fails once the stream passes `cap`, when the deadline passes, when a read stalls
/// for `stall`, or when the cancel flag is set.
fn stream_from_helper(
    helper: &Helper,
    partial_path: &Path,
    cap: u64,
    deadline: Option<Instant>,
    cancel: &AtomicBool,
    stall: Duration,
) -> Result<String, LayerFetchError> {
    let mut file =
        fs::File::create(partial_path).map_err(|error| LayerFetchError::Io(error.to_string()))?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    let mut last_progress = Instant::now();
    let deadline_passed = || deadline.is_some_and(|at| Instant::now() > at);
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(LayerFetchError::Cancelled);
        }
        match helper.events.recv_timeout(READ_WAKE) {
            Ok(ReadEvent::Chunk(chunk)) => {
                last_progress = Instant::now();
                if deadline_passed() {
                    return Err(LayerFetchError::TimedOut);
                }
                written += chunk.len() as u64;
                if written > cap {
                    return Err(LayerFetchError::TooLarge { cap });
                }
                hasher.update(&chunk);
                file.write_all(&chunk)
                    .map_err(|error| LayerFetchError::Io(error.to_string()))?;
            }
            Ok(ReadEvent::End) => break,
            Ok(ReadEvent::Missing) => return Err(LayerFetchError::NotFound),
            Ok(ReadEvent::Failed(error)) => return Err(LayerFetchError::Io(error)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if deadline_passed() {
                    return Err(LayerFetchError::TimedOut);
                }
                if last_progress.elapsed() > stall {
                    return Err(LayerFetchError::Stalled);
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(LayerFetchError::Io("the reader stopped".to_string()))
            }
        }
    }
    file.sync_all()
        .map_err(|error| LayerFetchError::Io(error.to_string()))?;
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn hash_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// Deletes the stored blobs of ended leases that no live lease covers (IW4). The
/// directory holds one file per digest, named by its hex part. Returns how many went.
pub fn remove_unused_blobs(
    dir: &Path,
    candidates: &[ImageDigest],
    in_use: &std::collections::BTreeSet<ImageDigest>,
) -> usize {
    let mut removed = 0;
    for digest in candidates {
        if in_use.contains(digest) {
            continue;
        }
        let hex_part = digest.as_str().trim_start_matches("sha256:");
        match fs::remove_file(dir.join(hex_part)) {
            Ok(()) => removed += 1,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }
    removed
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Why one lease's image could not be fetched and accepted.
#[derive(Debug, PartialEq, Eq)]
pub enum LeaseImageError {
    /// The manifest named by the block could not be fetched or did not hash to its digest.
    Manifest(LayerFetchError),
    /// One blob the manifest names could not be fetched. `digest` names it.
    Blob {
        digest: String,
        error: LayerFetchError,
    },
    /// The manifest was refused (bad shape, a foreign media type, a blob it does not name).
    Accept(AcceptError),
    /// The fetched manifest could not be read back from disk.
    Read(String),
    /// A limit was exceeded. Checked from the manifest before any blob is fetched.
    Limit(&'static str),
    /// The layer disk limit would be exceeded by this download (ID2), with the figures. Permanent:
    /// the download alone is larger than the limit, so it can never fit.
    DiskLimit(String),
    /// The limit would be passed only with other downloads or stored layers (RD1). A retry
    /// later may fit, so it is not a refusal.
    DiskFull(String),
    /// The lease ended while the image was downloading, so nothing is accepted for it.
    LeaseEnded,
}

/// The manifest's own fetch cap. Manifests are small; a larger body is refused.
pub const MANIFEST_CAP_BYTES: u64 = 4 * 1024 * 1024;

/// FN13: the most bytes one image may unpack to, summed over its layers (the config is not a layer).
/// A small compressed layer can unpack to fill the disk when it is pulled, so the unpacked size is
/// bounded as well as the stored one. 10 GiB by default; the provider sets it with
/// OPENINFRA_AGENT_IMAGE_UNPACKED_BYTES. A manifest does not declare the unpacked size, so this cap
/// is the bound the room check counts before a download.
pub const DEFAULT_UNPACKED_CAP_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// The free space the room check (see [`check_unpacked_room`]) must leave above the image: the disk
/// floor of the provider's setting. The caller sets it from the executor's floor; 0 means none.
pub const NO_DISK_FLOOR: u64 = 0;

/// A test thread's own disk of 1 GiB, half of it taken by other data. The real disk is shared:
/// another test that frees or takes a few MiB would change the room.
#[cfg(test)]
struct TestDisk;

#[cfg(test)]
thread_local! {
    static TEST_DISK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
impl TestDisk {
    const TOTAL: u64 = 1024 * 1024 * 1024;

    fn new() -> Self {
        TEST_DISK.set(true);
        Self
    }
}

#[cfg(test)]
impl Drop for TestDisk {
    fn drop(&mut self) {
        TEST_DISK.set(false);
    }
}

/// Free and total bytes of the filesystem holding `path`.
pub fn filesystem_space(path: &Path) -> std::io::Result<(u64, u64)> {
    #[cfg(test)]
    if TEST_DISK.get() {
        let free = (TestDisk::TOTAL / 2).saturating_sub(stored_bytes(path));
        return Ok((free, TestDisk::TOTAL));
    }
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has a NUL byte")
    })?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c_path is a valid NUL-terminated string and stat is a valid out pointer.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let block = stat.f_frsize as u64;
    Ok((
        (stat.f_bavail as u64).saturating_mul(block),
        (stat.f_blocks as u64).saturating_mul(block),
    ))
}

/// The refusal text of a walk that unpacks past the setting's unpacked limit.
pub const UNPACKED_LIMIT_REFUSAL: &str = "the layers unpack to more than the unpacked limit";

/// The folder's room before a download (the layer folder's disk): the free space less the floor and
/// the downloads already reserved must hold this image's compressed bytes. Refused, retryable, when
/// it does not; final when the compressed bytes alone can never fit above the floor of the disk
/// (IL38).
pub fn download_room(
    free: u64,
    total: u64,
    floor: u64,
    downloading: u64,
    compressed: u64,
) -> Result<(), LeaseRoomRefusal> {
    if compressed > total.saturating_sub(floor) {
        return Err(LeaseRoomRefusal::Final(format!(
            "the image's {compressed} compressed bytes are more than the disk keeps above its floor of {floor} (total {total})"
        )));
    }
    let above = free.saturating_sub(floor).saturating_sub(downloading);
    if above < compressed {
        return Err(LeaseRoomRefusal::Later(format!(
            "the disk has {above} bytes above its floor of {floor} after the {downloading} bytes downloads hold; this image needs its {compressed} compressed bytes"
        )));
    }
    Ok(())
}

/// Why a room check refused an image: `Later` may pass once other pulls and downloads end; `Final`
/// can never pass on this disk.
#[derive(Debug, PartialEq, Eq)]
pub enum LeaseRoomRefusal {
    Later(String),
    Final(String),
}

/// IL40 fallback: a room refusal that is only for now says why, when ordinary pulls hold part of the room. Those
/// pulls hold their largest size until they end, so this pull is tried again then; it is never given up for it.
pub fn later_room_reason(reason: String, ordinary_held: u64) -> String {
    if ordinary_held == 0 {
        return reason;
    }
    format!(
        "{reason}; {ordinary_held} of those bytes are ordinary image pulls, which hold their largest size until they end: this image is tried again when they end"
    )
}

/// IL43: the bytes that must be freed so that `need` fits above the floor after `held`. Below the floor
/// the missing part counts too: `floor + held + need - free`, not `need` alone.
pub fn room_shortfall(free: u64, floor: u64, held: u64, need: u64) -> u64 {
    floor
        .saturating_add(held)
        .saturating_add(need)
        .saturating_sub(free)
}

/// The room on Docker's disk for one image after its walk: `need` is its exact unpacked size plus
/// its compressed copy, which Docker keeps while it unpacks. The room is the free space less the
/// floor and less what is held there (downloads and other pulls). Final when `need` is more than
/// the disk keeps above its floor with nothing held (IL38).
pub fn docker_room(
    free: u64,
    total: u64,
    floor: u64,
    held: u64,
    need: u64,
) -> Result<(), LeaseRoomRefusal> {
    if need > total.saturating_sub(floor) {
        return Err(LeaseRoomRefusal::Final(format!(
            "the image needs {need} bytes on Docker's disk, more than the disk keeps above its floor of {floor} (total {total})"
        )));
    }
    let above = free.saturating_sub(floor).saturating_sub(held);
    if above < need {
        return Err(LeaseRoomRefusal::Later(format!(
            "the image needs {need} bytes on Docker's disk; {above} are free above its floor of {floor} after the {held} bytes other pulls and downloads hold"
        )));
    }
    Ok(())
}

/// Bounds for one lease's image (ADR-077). Every value is checked before the blobs are
/// fetched (counts and declared sizes), and the time limit applies while streaming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageLimits {
    /// The most blobs one manifest may declare, the config included.
    pub max_blobs: usize,
    /// The declared size of one blob, in bytes.
    pub blob_bytes: u64,
    /// The declared total of all blobs of one image, in bytes.
    pub image_bytes: u64,
    /// The disk limit for stored layers (ID2): the layer folder plus the downloads in progress
    /// may not pass it. Set from the switch's disk limit.
    pub disk_bytes: u64,
    /// The most bytes the image's layers may unpack to, summed (FN13).
    pub unpacked_bytes: u64,
    /// The free space the image must leave above what it needs: the provider's disk floor.
    pub disk_floor_bytes: u64,
    /// The most tar entries the image's layers may hold, summed over all of them.
    pub max_entries: u64,
    /// Time allowed for the whole fetch of one image.
    pub deadline: Duration,
    /// How long one read may make no progress before it is abandoned (RD3c).
    pub read_stall: Duration,
}

impl Default for ImageLimits {
    fn default() -> Self {
        Self {
            max_blobs: MAX_MANIFEST_LAYERS + 1,
            // A stored object is at most 256 MiB (ADR-068), so a layer cannot be larger.
            blob_bytes: 256 * 1024 * 1024,
            image_bytes: DEFAULT_LAYER_CAP_BYTES,
            disk_bytes: u64::MAX,
            unpacked_bytes: DEFAULT_UNPACKED_CAP_BYTES,
            disk_floor_bytes: NO_DISK_FLOOR,
            max_entries: MAX_TAR_ENTRIES,
            deadline: Duration::from_secs(30 * 60),
            read_stall: READ_STALL_LIMIT,
        }
    }
}

/// Digests one fetch holds as in use, from before its download until it is accepted or
/// abandoned (the race after IW4). If the fetch is not accepted, the blobs it brought and no
/// live lease needs are deleted, in the same write lock that reads the in-use set (IW5, IW7).
struct Reservation {
    registry: Arc<RwLock<LeaseLayers>>,
    dir: PathBuf,
    digests: Vec<ImageDigest>,
    brought: Vec<ImageDigest>,
    accepted: std::cell::Cell<bool>,
    held_bytes: u64,
    /// Bytes this fetch holds on Docker's disk until its pull ends (see `LeaseLayers::reserve_docker`).
    held_docker: u64,
    /// The lease the fetch is for (IL21): a fetch that is not accepted keeps the blobs it brought
    /// for that lease, so the next try does not download them again.
    owner: Option<LeaseKey>,
    /// Set for a retry, so the blobs are kept (IL21). A refusal keeps none.
    keep: bool,
}

impl Reservation {
    fn new(registry: Arc<RwLock<LeaseLayers>>, dir: PathBuf, digests: Vec<ImageDigest>) -> Self {
        if let Ok(mut guard) = write_timed(&registry, "fetch starts") {
            guard.register_fetch(&digests);
        }
        Self {
            registry,
            dir,
            brought: Vec::new(),
            digests,
            accepted: std::cell::Cell::new(false),
            held_bytes: 0,
            held_docker: 0,
            owner: None,
            keep: false,
        }
    }

    /// Whether a fetch that is not accepted keeps its blobs (see `keep`).
    fn keep_on_drop(&mut self, keep: bool) {
        self.keep = keep;
    }

    /// The fetch is for this lease (see `owner`).
    fn for_lease(mut self, owner: Option<LeaseKey>) -> Self {
        self.owner = owner;
        self
    }

    /// Takes over digests that the caller has already registered under the registry's write lock (IL30).
    fn adopt(&mut self, digests: &[ImageDigest]) {
        self.digests.extend_from_slice(digests);
    }

    /// Notes blobs this fetch has downloaded and checked (IL26): only these may be kept or removed
    /// by it, never a digest the manifest merely names.
    fn verified(&mut self, digests: &[ImageDigest]) {
        self.brought.extend_from_slice(digests);
    }

    fn mark_accepted(&self) {
        self.accepted.set(true);
    }

    /// Notes the bytes this fetch reserved, so the drop gives them back.
    fn hold_download(&mut self, bytes: u64) {
        self.held_bytes = bytes;
    }

    /// The bytes this fetch holds on Docker's disk, given back when the reservation drops.
    fn hold_docker(&mut self, bytes: u64) {
        self.held_docker = bytes;
    }

    /// The exact bytes this fetch needs on Docker's disk (held, or held until its pull ends).
    fn docker_need(&self) -> u64 {
        self.held_docker
    }
}

/// IL29: the kept sets to give back so that a download of `needed` bytes fits, oldest first: the
/// shortest prefix after which it fits, or none when no prefix makes it fit (then nothing is given
/// back). The bytes counted are the files of the blobs no live lease or fetch and no other kept set
/// needs.
fn eviction_plan(
    guard: &LeaseLayers,
    owner: Option<LeaseKey>,
    dir: &Path,
    needed: u64,
    stored: u64,
    limit: u64,
) -> Vec<LeaseKey> {
    let idle = guard.idle_kept(owner);
    if idle.is_empty() {
        return Vec::new();
    }
    let freed = freed_by_prefix(guard, &idle, dir);
    for (count, freed) in freed.iter().enumerate() {
        let after = stored.saturating_sub(*freed);
        let fits = after
            .checked_add(guard.downloading_bytes())
            .and_then(|sum| sum.checked_add(needed))
            .is_some_and(|total| total <= limit);
        if fits {
            return idle[..=count].iter().map(|(key, _)| *key).collect();
        }
    }
    Vec::new()
}

/// IL30: the bytes each prefix of `idle` frees, as a running sum, not a sum over the whole prefix for
/// each prefix. A blob counts once: when the last kept set that holds it is chosen, and only when no
/// live lease or fetch counts it. Each blob's file is read once.
fn freed_by_prefix(
    guard: &LeaseLayers,
    idle: &[(LeaseKey, Vec<ImageDigest>)],
    dir: &Path,
) -> Vec<u64> {
    let holders = guard.kept_holders();
    let uncounted = guard.digests_in_use_uncounted();
    let mut chosen_holders: std::collections::BTreeMap<ImageDigest, usize> = Default::default();
    let mut freed = 0u64;
    let mut by_prefix = Vec::with_capacity(idle.len());
    for (_, digests) in idle {
        for digest in digests {
            let count = chosen_holders.entry(digest.clone()).or_insert(0);
            *count += 1;
            let all = holders.get(digest).copied().unwrap_or(0);
            if *count == all && !uncounted.contains(digest) {
                let hex = digest.as_str().trim_start_matches("sha256:");
                freed += fs::metadata(dir.join(hex))
                    .map(|meta| meta.len())
                    .unwrap_or(0);
            }
        }
        by_prefix.push(freed);
    }
    by_prefix
}

/// The bytes the layer folder holds (regular files, partial downloads included). Unreadable
/// entries count as zero: the disk check then errs on the side of admitting, and the
/// per-download reservation still applies.
fn stored_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|entry| entry.metadata().ok())
                .filter(|meta| meta.is_file())
                .map(|meta| meta.len())
                .sum()
        })
        .unwrap_or(0)
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let Ok(mut guard) = write_timed(&self.registry, "fetch ends") else {
            return;
        };
        if self.held_bytes > 0 {
            guard.release_download(self.held_bytes);
        }
        if self.held_docker > 0 {
            guard.release_docker(self.held_docker);
        }
        guard.release_fetch(&self.digests);
        match (self.accepted.get(), self.owner) {
            // Accepted: the lease covers the blobs now. IL41: a lease that ended during the pull
            // covers none of them, so the blobs it brought go now, under this lock.
            (true, Some(key)) => {
                guard.forget_kept(key);
                let in_use = guard.digests_in_use();
                remove_unused_blobs(&self.dir, &self.brought, &in_use);
            }
            (true, None) => {}
            // Not accepted, for a lease: the verified blobs are kept until the lease ends or is
            // refused (IL21).
            // IL27: a lease that has ended keeps nothing; its blobs go below with the rest.
            (false, Some(key)) if self.keep && !guard.ended_since(key.lease, 0) => {
                // IL25: the set this one replaces goes with it, unless another lease needs it.
                let replaced = guard.keep_verified(key, &self.brought);
                let in_use = guard.digests_in_use();
                remove_unused_blobs(&self.dir, &replaced, &in_use);
            }
            (false, _) => {
                let in_use = guard.digests_in_use();
                remove_unused_blobs(&self.dir, &self.brought, &in_use);
            }
        }
    }
}

impl std::fmt::Debug for Reservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reservation")
            .field("digests", &self.digests)
            .finish()
    }
}

/// The result of downloading one image: its manifest bytes and every blob, all on disk and
/// checked. It holds its reservation until it is dropped: accepted, its blobs stay; not
/// accepted, the blobs it brought are deleted unless a live lease needs them.
#[derive(Debug)]
pub struct FetchedImage {
    pub manifest: ImageDigest,
    pub manifest_bytes: Vec<u8>,
    pub blobs: Vec<ImageDigest>,
    reservation: Reservation,
}

/// ADR-077 layers fetch, step 1. Registers the manifest digest as in use, fetches it, checks
/// its bytes against the block's digest before they are parsed, checks the declared counts
/// and sizes against `limits`, then registers every blob as in use and fetches each one
/// (each checked against its own digest and capped at its declared size). The records are
/// locked only for the registrations, never during a download (IW2).
pub fn fetch_image_blobs(
    manifest_digest: &str,
    sources: &[SourceRef],
    dest_dir: &Path,
    limits: ImageLimits,
    registry: &Arc<RwLock<LeaseLayers>>,
) -> Result<FetchedImage, LeaseImageError> {
    fetch_image_blobs_cancellable(
        manifest_digest,
        sources,
        dest_dir,
        limits,
        registry,
        &AtomicBool::new(false),
    )
}

/// [`fetch_image_blobs`] with a cancel flag (ID4): the flag is read before each blob, and a
/// set flag stops the download there with `LeaseEnded`, returning the reserved bytes.
pub fn fetch_image_blobs_cancellable(
    manifest_digest: &str,
    sources: &[SourceRef],
    dest_dir: &Path,
    limits: ImageLimits,
    registry: &Arc<RwLock<LeaseLayers>>,
    cancel: &AtomicBool,
) -> Result<FetchedImage, LeaseImageError> {
    fetch_image_blobs_owned(
        manifest_digest,
        sources,
        dest_dir,
        limits,
        registry,
        cancel,
        None,
    )
}

/// The image fetch for a lease (RD3c): an abandoned read is counted against `owner`.
pub fn fetch_image_blobs_owned(
    manifest_digest: &str,
    sources: &[SourceRef],
    dest_dir: &Path,
    limits: ImageLimits,
    registry: &Arc<RwLock<LeaseLayers>>,
    cancel: &AtomicBool,
    owner: Option<LeaseKey>,
) -> Result<FetchedImage, LeaseImageError> {
    let digest = ImageDigest::parse(manifest_digest_of(manifest_digest))
        .map_err(|_| LeaseImageError::Manifest(LayerFetchError::NotPinned))?;
    let mut reservation =
        Reservation::new(registry.clone(), dest_dir.to_path_buf(), vec![digest]).for_lease(owner);
    match fetch_image_blobs_into(
        manifest_digest,
        sources,
        dest_dir,
        limits,
        registry,
        cancel,
        owner,
        &mut reservation,
    ) {
        Ok((manifest, manifest_bytes, blobs)) => Ok(FetchedImage {
            manifest,
            manifest_bytes,
            blobs,
            reservation,
        }),
        Err(error) => {
            // IL21: a try that can be retried keeps the blobs it verified for the next try; a
            // refusal keeps none.
            reservation.keep_on_drop(is_retry(&error));
            Err(error)
        }
    }
}

/// Whether a failed download is a retry (a node, a source or the disk may come back), not a
/// refusal (IL21).
fn is_retry(error: &LeaseImageError) -> bool {
    matches!(
        error,
        LeaseImageError::Manifest(
            LayerFetchError::TimedOut
                | LayerFetchError::Stalled
                | LayerFetchError::Io(_)
                | LayerFetchError::NotFound
        ) | LeaseImageError::Blob {
            error: LayerFetchError::TimedOut
                | LayerFetchError::Stalled
                | LayerFetchError::Io(_)
                | LayerFetchError::NotFound,
            ..
        } | LeaseImageError::Read(_)
            | LeaseImageError::DiskFull(_)
    )
}

/// The download of one image into `reservation`: the manifest and every blob, checked. Returns the
/// manifest digest, its bytes and the blobs it names.
#[allow(clippy::too_many_arguments)]
fn fetch_image_blobs_into(
    manifest_digest: &str,
    sources: &[SourceRef],
    dest_dir: &Path,
    limits: ImageLimits,
    registry: &Arc<RwLock<LeaseLayers>>,
    cancel: &AtomicBool,
    owner: Option<LeaseKey>,
    reservation: &mut Reservation,
) -> Result<(ImageDigest, Vec<u8>, Vec<ImageDigest>), LeaseImageError> {
    let deadline = Some(Instant::now() + limits.deadline);
    let digest = ImageDigest::parse(manifest_digest_of(manifest_digest))
        .map_err(|_| LeaseImageError::Manifest(LayerFetchError::NotPinned))?;
    let manifest_path = fetch_layer_bounded(
        manifest_digest,
        sources,
        dest_dir,
        MANIFEST_CAP_BYTES,
        deadline,
        cancel,
        limits.read_stall,
        owner.map(|key| (registry, key)),
    )
    .map_err(|error| match error {
        LayerFetchError::Cancelled => LeaseImageError::LeaseEnded,
        other => LeaseImageError::Manifest(other),
    })?;
    let bytes =
        fs::read(&manifest_path).map_err(|error| LeaseImageError::Read(error.to_string()))?;
    let manifest = parse_manifest(&digest, &bytes).map_err(LeaseImageError::Accept)?;
    // IL26: the manifest is verified (its bytes hash to the digest), so it is noted as brought.
    reservation.verified(std::slice::from_ref(&digest));
    if manifest.blobs.len() > limits.max_blobs {
        return Err(LeaseImageError::Limit("too many blobs"));
    }
    if manifest.sizes.iter().any(|size| *size > limits.blob_bytes) {
        return Err(LeaseImageError::Limit(
            "a blob is larger than the blob limit",
        ));
    }
    let total = manifest
        .sizes
        .iter()
        .try_fold(0u64, |sum, size| sum.checked_add(*size));
    if total.is_none_or(|total| total > limits.image_bytes) {
        return Err(LeaseImageError::Limit(
            "the image is larger than the image limit",
        ));
    }
    // ID2: the declared total is reserved before the first byte is downloaded, against what the
    // folder holds and what other downloads hold. Given back when this fetch ends.
    let total = total.unwrap_or(0);
    // IL28: the eviction plan, the give-back and the deletion of what no lease needs happen under
    // the one write lock that reads the in-use set (the rule of IW5 and IW7).
    let limit = limits.disk_bytes;
    let mut guard = write_timed(registry, "lease image reserve")
        .map_err(|_| LeaseImageError::Read("records poisoned".to_string()))?;
    // IL24: only the blobs this lease does not keep yet are reserved: the kept ones are already in
    // the folder, and `stored` counts them. IL30: worked out under this same guard as the eviction and
    // the registration below, so another lease's eviction cannot change it in between.
    let needed: u64 = manifest
        .blobs
        .iter()
        .zip(&manifest.sizes)
        .filter(|(blob, _)| !owner.is_some_and(|key| guard.holds_kept(key, blob)))
        .map(|(_, size)| *size)
        .sum();
    // Room above the disk floor for this image before any byte is downloaded: the free space must
    // hold the downloads already reserved, this image's compressed bytes, its unpacked cap and the
    // floor. The folder's own bytes are already out of the free space.
    let (mut free, total_folder) =
        filesystem_space(dest_dir).map_err(|error| LeaseImageError::Read(error.to_string()))?;
    let downloading = guard.downloading_bytes();
    // IL37: when the room is short, the idle kept sets of other leases are given back first, before
    // the download is refused (the same give-back as the one after the download).
    if let Err(LeaseRoomRefusal::Later(_)) = download_room(
        free,
        total_folder,
        limits.disk_floor_bytes,
        downloading,
        needed,
    ) {
        let shortfall = room_shortfall(free, limits.disk_floor_bytes, downloading, needed);
        let plan = docker_eviction_plan(&guard, owner, dest_dir, shortfall);
        if !plan.is_empty() {
            let given = guard.take_kept(&plan);
            let in_use = guard.digests_in_use();
            remove_unused_blobs(dest_dir, &given, &in_use);
            (free, _) = filesystem_space(dest_dir)
                .map_err(|error| LeaseImageError::Read(error.to_string()))?;
        }
    }
    match download_room(
        free,
        total_folder,
        limits.disk_floor_bytes,
        guard.downloading_bytes(),
        needed,
    ) {
        Ok(()) => {}
        Err(LeaseRoomRefusal::Later(reason)) => return Err(LeaseImageError::DiskFull(reason)),
        Err(LeaseRoomRefusal::Final(reason)) => return Err(LeaseImageError::DiskLimit(reason)),
    }
    let stored = stored_bytes(dest_dir);
    let mut attempt = guard.reserve_download(needed, stored, limit);
    if attempt.is_err() {
        // IL29: give back the oldest idle kept sets only when the download fits after them.
        let plan = eviction_plan(&guard, owner, dest_dir, needed, stored, limit);
        if !plan.is_empty() {
            let given = guard.take_kept(&plan);
            let in_use = guard.digests_in_use();
            remove_unused_blobs(dest_dir, &given, &in_use);
            attempt = guard.reserve_download(needed, stored_bytes(dest_dir), limit);
        }
    }
    let mut every = manifest.blobs.clone();
    every.push(digest.clone());
    let outcome = attempt.map_err(|reason| {
        if total > limits.disk_bytes {
            LeaseImageError::DiskLimit(reason)
        } else {
            LeaseImageError::DiskFull(reason)
        }
    });
    // IL30: the blobs are registered as in use before the guard is given up, so no eviction can
    // take them between the room check and the download.
    if outcome.is_ok() {
        guard.register_fetch(&every);
    }
    drop(guard);
    outcome?;
    reservation.hold_download(needed);
    reservation.adopt(&every);
    for (blob, size) in manifest.blobs.iter().zip(&manifest.sizes) {
        if cancel.load(Ordering::SeqCst) {
            return Err(LeaseImageError::LeaseEnded);
        }
        fetch_layer_bounded(
            blob.as_str(),
            sources,
            dest_dir,
            *size,
            deadline,
            cancel,
            limits.read_stall,
            owner.map(|key| (registry, key)),
        )
        .map_err(|error| LeaseImageError::Blob {
            digest: blob.as_str().to_owned(),
            error,
        })?;
        // IL26: a blob is noted as brought only once it is downloaded and checked.
        reservation.verified(std::slice::from_ref(blob));
    }
    // FN13: the layers' unpacked size is bounded, not only their stored size. The config is the
    // first blob and is not a layer. A refusal drops the reservation, so the blobs go with it.
    let mut unpacked: u64 = 0;
    let mut entries_used: u64 = 0;
    let deadline = Some(Instant::now() + limits.deadline);
    for blob in manifest.blobs.iter().skip(1) {
        let path = dest_dir.join(blob.as_str().trim_start_matches("sha256:"));
        let budget = limits.unpacked_bytes.saturating_sub(unpacked);
        let entries_left = limits.max_entries.saturating_sub(entries_used);
        match unpacked_layer_of(&path, budget, cancel, deadline, entries_left) {
            Ok((size, entries)) => {
                unpacked = unpacked.saturating_add(size);
                entries_used = entries_used.saturating_add(entries);
            }
            // The setting stopped the unpacking: final for this image (the walk is bounded by it).
            Err(CountError::UnpackedLimit) => {
                return Err(LeaseImageError::Limit(UNPACKED_LIMIT_REFUSAL))
            }
            Err(CountError::Refused(reason)) => return Err(LeaseImageError::Limit(reason)),
            Err(CountError::Read(error)) => return Err(LeaseImageError::Read(error)),
            Err(CountError::Cancelled) => return Err(LeaseImageError::LeaseEnded),
            Err(CountError::TimedOut) => {
                return Err(LeaseImageError::Blob {
                    digest: blob.as_str().to_owned(),
                    error: LayerFetchError::TimedOut,
                })
            }
        }
    }
    // IL34/IL35: the exact size is known now. This pull's own downloads are written, so they are
    // out of the free space and no longer held; the room on Docker's disk is then taken and held
    // until the pull has ended.
    let need = unpacked.saturating_add(total);
    let mut guard = write_timed(registry, "lease image release")
        .map_err(|_| LeaseImageError::Read("records poisoned".to_string()))?;
    let written = std::mem::take(&mut reservation.held_bytes);
    guard.release_download(written);
    take_docker_room(&mut guard, owner, dest_dir, need)?;
    guard.reserve_docker(need);
    reservation.hold_docker(need);
    drop(guard);
    Ok((digest, bytes, manifest.blobs))
}

/// Takes the room on Docker's disk for `need` bytes, under the caller's write lock (IL34, IL35, IL37,
/// IL42). Its holds count, the downloads count, and the floor is Docker's own. Idle kept sets on the
/// same disk are given back first when the room is short. Final when `need` can never fit.
fn take_docker_room(
    guard: &mut LeaseLayers,
    owner: Option<LeaseKey>,
    dest_dir: &Path,
    need: u64,
) -> Result<(), LeaseImageError> {
    // IL63: the room is checked on Docker's disk only. Without Docker's root the layers wait; they
    // are never measured on another disk (the layer folder's).
    let Some(docker_dir) = guard.docker_root().map(Path::to_path_buf) else {
        return Err(LeaseImageError::Read(
            "Docker's data root is not read yet; the layers wait until it is".to_string(),
        ));
    };
    let floor = guard.docker_floor();
    let (mut dfree, dtotal) =
        filesystem_space(&docker_dir).map_err(|error| LeaseImageError::Read(error.to_string()))?;
    let held = guard
        .downloading_bytes()
        .saturating_add(guard.docker_held());
    let reason = match docker_room(dfree, dtotal, floor, held, need) {
        Ok(()) => return Ok(()),
        Err(LeaseRoomRefusal::Final(reason)) => return Err(LeaseImageError::DiskLimit(reason)),
        Err(LeaseRoomRefusal::Later(reason)) => {
            later_room_reason(reason, guard.ordinary_docker_held())
        }
    };
    if !same_device(dest_dir, &docker_dir) {
        return Err(LeaseImageError::DiskFull(reason));
    }
    let shortfall = room_shortfall(dfree, floor, held, need);
    let plan = docker_eviction_plan(guard, owner, dest_dir, shortfall);
    if plan.is_empty() {
        return Err(LeaseImageError::DiskFull(reason));
    }
    let given = guard.take_kept(&plan);
    let in_use = guard.digests_in_use();
    remove_unused_blobs(dest_dir, &given, &in_use);
    (dfree, _) =
        filesystem_space(&docker_dir).map_err(|error| LeaseImageError::Read(error.to_string()))?;
    let held = guard
        .downloading_bytes()
        .saturating_add(guard.docker_held());
    match docker_room(dfree, dtotal, floor, held, need) {
        Ok(()) => Ok(()),
        Err(LeaseRoomRefusal::Final(reason)) => Err(LeaseImageError::DiskLimit(reason)),
        Err(LeaseRoomRefusal::Later(reason)) => Err(LeaseImageError::DiskFull(reason)),
    }
}

/// The hold of an image that was accepted by an earlier try (IL34): its next pull takes the room
/// on Docker's disk again, with the exact bytes it needs, before the pull starts.
fn accepted_pull_hold(
    key: LeaseKey,
    dest_dir: &Path,
    registry: &Arc<RwLock<LeaseLayers>>,
) -> Result<crate::function_tie::PullHold, FunctionFetch> {
    let Some(need) = registry
        .read()
        .map_err(|_| FunctionFetch::NotYet)?
        .accepted_need(key)
    else {
        return Ok(crate::function_tie::PullHold::none());
    };
    // Owns nothing but the Docker bytes: accepted, so its drop removes no blob.
    let mut reservation = Reservation::new(registry.clone(), dest_dir.to_path_buf(), Vec::new());
    reservation.accepted.set(true);
    let mut guard = write_timed(registry, "function room").map_err(|_| FunctionFetch::NotYet)?;
    take_docker_room(&mut guard, Some(key), dest_dir, need).map_err(|error| match error {
        LeaseImageError::DiskLimit(reason) => FunctionFetch::Refused(reason),
        _ => FunctionFetch::NotYet,
    })?;
    guard.reserve_docker(need);
    reservation.hold_docker(need);
    drop(guard);
    Ok(crate::function_tie::PullHold::new(reservation))
}

/// Whether two paths are on one disk (one device number).
fn same_device(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev(),
        _ => false,
    }
}

/// The idle kept sets (of other leases) that give back at least `shortfall` bytes on this disk,
/// oldest first. Empty when they cannot give that much.
fn docker_eviction_plan(
    guard: &LeaseLayers,
    owner: Option<LeaseKey>,
    dir: &Path,
    shortfall: u64,
) -> Vec<LeaseKey> {
    if shortfall == 0 {
        return Vec::new();
    }
    let idle = guard.idle_kept(owner);
    let freed = freed_by_prefix(guard, &idle, dir);
    for (count, freed) in freed.iter().enumerate() {
        if *freed >= shortfall {
            return idle[..=count].iter().map(|(key, _)| *key).collect();
        }
    }
    Vec::new()
}

/// Tar entries one layer may hold. A header is 512 bytes, so 200,000 of them are about 100 MiB of
/// bare headers: a bound against inode exhaustion, far above any real layer.
///
/// This is the default for a whole image: the entries of all its layers are counted together, and
/// `ImageLimits::max_entries` sets the limit. A disk can run out of inodes well before it runs out of
/// bytes, so the count is bounded on its own.
const MAX_TAR_ENTRIES: u64 = 100_000;

/// PAX extended headers are read whole, so they are bounded.
const MAX_PAX_BYTES: u64 = 1024 * 1024;

/// GNU long-name headers are read whole, so they are bounded too.
const MAX_LONG_NAME_BYTES: u64 = 64 * 1024;

/// Every entry costs at least one 4 KiB block on disk, whatever its declared size: a file, a
/// directory or a link takes an inode and a block, so a layer of empty entries is not free.
const MIN_ENTRY_BYTES: u64 = 4096;

/// The PAX records a layer may carry: names and times. A record that gives a size, a sparse map or
/// anything else is refused.
const PAX_KEYS: &[&str] = &[
    "path",
    "linkpath",
    "mtime",
    "atime",
    "ctime",
    "uid",
    "gid",
    "uname",
    "gname",
    "comment",
    "hdrcharset",
];

/// Why a layer was not counted. Only `Refused` and `Read` describe the layer or the disk; `Cancelled`
/// and `TimedOut` say the fetch ended first.
#[derive(Debug, PartialEq, Eq)]
enum CountError {
    /// The layer is not on the allow-list.
    Refused(&'static str),
    /// The layers would unpack past the unpacked limit of the setting (FN13, IL39).
    UnpackedLimit,
    /// Reading the layer failed locally. Not a refusal of the layer: a later try may succeed.
    Read(String),
    /// The lease's cancel flag was set while counting.
    Cancelled,
    /// The deadline passed while counting.
    TimedOut,
}

/// FN13: the bytes a stored layer will write to disk, counted only for a layer on the allow-list.
///
/// The allow-list is deliberately small. A layer is either:
/// * one complete gzip stream with nothing after it (one member, no trailing bytes), whose content is
///   a plain tar archive; or
/// * a plain tar archive.
///
/// A plain tar archive starts with a valid header block that does not start like a compressed
/// stream, holds only regular files, directories, links and PAX or GNU long-name headers, and sizes
/// come only from the header of each entry: a PAX `size` record is refused. Only a regular file
/// writes bytes, so the count is the sum of the regular files' sizes. Each one is checked against the
/// budget before its data is read. Directories and links must carry no data. The archive must end
/// with its two zero blocks, and only zero bytes may follow them.
///
/// Reading checks the cancel flag and the deadline on every chunk.
/// The bytes one layer writes and the entries it holds. `max_entries` is what the image has left.
fn unpacked_layer_of(
    path: &Path,
    budget: u64,
    cancel: &AtomicBool,
    deadline: Option<Instant>,
    max_entries: u64,
) -> Result<(u64, u64), CountError> {
    let read_error = |error: std::io::Error| CountError::Read(error.to_string());
    let mut file = fs::File::open(path).map_err(read_error)?;
    let mut head = [0u8; 512];
    let mut got = 0;
    while got < head.len() {
        match file.read(&mut head[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(read_error(error)),
        }
    }
    if got == 0 {
        return Ok((0, 0));
    }
    file.seek(SeekFrom::Start(0)).map_err(read_error)?;
    let mut reader = BufReader::new(file);
    if got >= 3 && head[..3] == [0x1f, 0x8b, 0x08] {
        let written = {
            let mut stream = CountedStream {
                source: Box::new(flate2::bufread::GzDecoder::new(&mut reader)),
                cancel,
                deadline,
                chunk: vec![0u8; 64 * 1024],
            };
            walk_tar(&mut stream, budget, max_entries)?
        };
        // The gzip stream ended. Anything left in the layer after it is refused, so a second member
        // or a trailer is never silently left out of the count.
        if !reader.fill_buf().map_err(read_error)?.is_empty() {
            return Err(CountError::Refused(
                "a layer has data after its gzip stream",
            ));
        }
        Ok(written)
    } else {
        let mut stream = CountedStream {
            source: Box::new(reader),
            cancel,
            deadline,
            chunk: vec![0u8; 64 * 1024],
        };
        walk_tar(&mut stream, budget, max_entries)
    }
}

/// The bytes one layer writes, for the tests.
/// Tests run on the host's own disk, so a fixture sets a small unpacked cap: the room check then
/// does not depend on how much the host has free.
#[cfg(test)]
const TEST_UNPACKED_BYTES: u64 = 1 << 20;

#[cfg(test)]
fn unpacked_bytes_of(
    path: &Path,
    budget: u64,
    cancel: &AtomicBool,
    deadline: Option<Instant>,
    max_entries: u64,
) -> Result<u64, CountError> {
    unpacked_layer_of(path, budget, cancel, deadline, max_entries).map(|(bytes, _)| bytes)
}

/// Reads from the decompressed stream, checking the cancel flag and the deadline before each read.
struct CountedStream<'a> {
    source: Box<dyn Read + 'a>,
    cancel: &'a AtomicBool,
    deadline: Option<Instant>,
    chunk: Vec<u8>,
}

impl CountedStream<'_> {
    fn check(&self) -> Result<(), CountError> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err(CountError::Cancelled);
        }
        if self.deadline.is_some_and(|at| Instant::now() > at) {
            return Err(CountError::TimedOut);
        }
        Ok(())
    }

    /// Fills `buf` from the stream, or as far as the stream goes. Returns the bytes read.
    fn fill(&mut self, buf: &mut [u8]) -> Result<usize, CountError> {
        let mut got = 0;
        while got < buf.len() {
            self.check()?;
            match self.source.read(&mut buf[got..]) {
                Ok(0) => break,
                Ok(read) => got += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                // A malformed compressed stream is a refusal of the layer, not a read failure.
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::InvalidData
                            | std::io::ErrorKind::InvalidInput
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    return Err(CountError::Refused(
                        "a layer's compressed stream is malformed",
                    ))
                }
                Err(error) => return Err(CountError::Read(error.to_string())),
            }
        }
        Ok(got)
    }

    /// Reads and discards exactly `count` bytes. A stream that ends first is refused.
    fn skip(&mut self, mut count: u64) -> Result<(), CountError> {
        while count > 0 {
            let want = count.min(self.chunk.len() as u64) as usize;
            let mut chunk = std::mem::take(&mut self.chunk);
            let got = self.fill(&mut chunk[..want]);
            self.chunk = chunk;
            if got? < want {
                return Err(CountError::Refused("a layer ends inside an entry"));
            }
            count -= want as u64;
        }
        Ok(())
    }

    /// Reads exactly `size` bytes, for a PAX or long-name header's records.
    fn read_exact_bytes(&mut self, size: u64) -> Result<Vec<u8>, CountError> {
        let mut data = vec![0u8; size as usize];
        if self.fill(&mut data)? < data.len() {
            return Err(CountError::Refused("a layer ends inside an entry"));
        }
        Ok(data)
    }
}

/// The first four bytes of a stream the unpacker sniffs as a compression format. A plain tar layer
/// must not start with one, because the unpacker would decompress it instead.
fn starts_with_compression_magic(block: &[u8]) -> bool {
    block.starts_with(&[0x1f, 0x8b])
        || block.starts_with(b"BZh")
        || block.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])
        || block.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
        || block.starts_with(&[0x04, 0x22, 0x4d, 0x18])
        || block.starts_with(b"LZIP")
        // zstd skippable frames: magic 0x184D2A5X, little-endian.
        || (block.len() >= 4 && (0x50..=0x5f).contains(&block[0]) && block[1..4] == [0x2a, 0x4d, 0x18])
}

/// The tar checksum of a header block: the sum of its bytes with the checksum field read as spaces.
fn header_checksum_ok(block: &[u8]) -> bool {
    let Some(stored) = parse_tar_octal(&block[148..156]) else {
        return false;
    };
    let computed: u64 = block
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if (148..156).contains(&index) {
                u64::from(b' ')
            } else {
                u64::from(*byte)
            }
        })
        .sum();
    stored == computed
}

/// A tar numeric field in octal, the form every header written by the common tools uses.
fn parse_tar_octal(field: &[u8]) -> Option<u64> {
    let trimmed: Vec<u8> = field
        .iter()
        .copied()
        .skip_while(|byte| *byte == b' ' || *byte == 0)
        .take_while(|byte| *byte != b' ' && *byte != 0)
        .collect();
    if trimmed.is_empty() {
        return Some(0);
    }
    let text = std::str::from_utf8(&trimmed).ok()?;
    u64::from_str_radix(text, 8).ok()
}

/// The size field of a header: octal, or base-256 when its high bit is set (as the GNU format
/// writes very large sizes). A negative base-256 size is refused.
fn tar_entry_size(block: &[u8]) -> Result<u64, CountError> {
    let field = &block[124..136];
    if field[0] & 0x80 == 0 {
        return parse_tar_octal(field)
            .ok_or(CountError::Refused("a tar header has a malformed size"));
    }
    if field[0] & 0x40 != 0 {
        return Err(CountError::Refused("a tar header has a negative size"));
    }
    let mut value: u64 = 0;
    for byte in &field[4..] {
        value = value
            .checked_mul(256)
            .map_or(u64::MAX, |v| v.saturating_add(u64::from(*byte)));
    }
    Ok(value)
}

/// The name of a header: the bytes before its first NUL.
fn header_name(block: &[u8]) -> &[u8] {
    let name = &block[..100];
    &name[..name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len())]
}

/// The name an entry is written under: a PAX path or a GNU long name when there is one, otherwise the
/// header's name, with its ustar prefix in front. The name is checked against the rules on the
/// name as written, so a prefix or a long name cannot hide a trailing slash.
fn effective_name(block: &[u8], long_name: Option<Vec<u8>>, pax_path: Option<Vec<u8>>) -> Vec<u8> {
    if let Some(path) = pax_path {
        return path;
    }
    if let Some(name) = long_name {
        return name;
    }
    let name = header_name(block).to_vec();
    if &block[257..262] == b"ustar" {
        let prefix = &block[345..500];
        let prefix = &prefix[..prefix
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(prefix.len())];
        if !prefix.is_empty() {
            let mut full = prefix.to_vec();
            full.push(b'/');
            full.extend(name);
            return full;
        }
    }
    name
}

/// The longest path Linux takes. A longer name could not be written.
const MAX_ENTRY_PATH: usize = 4096;

/// The folders of one layer that are counted already, by the hash of their path (a random key for
/// each layer, so a layer cannot choose two paths with the same hash).
#[derive(Default)]
struct CountedFolders {
    hasher: std::collections::hash_map::RandomState,
    seen: std::collections::HashSet<u64>,
}

impl CountedFolders {
    /// Counts the folders that unpacking `name` makes although no entry names them. A folder with an
    /// entry of its own is counted by that entry.
    fn implied_by(&mut self, name: &[u8], is_folder: bool) -> Result<u64, CountError> {
        use std::hash::BuildHasher;
        if name.len() > MAX_ENTRY_PATH {
            return Err(CountError::Refused("a tar entry has too long a path"));
        }
        let mut path = name;
        while let Some(rest) = path
            .strip_prefix(b"./".as_slice())
            .or_else(|| path.strip_prefix(b"/".as_slice()))
        {
            path = rest;
        }
        while let Some(rest) = path.strip_suffix(b"/".as_slice()) {
            path = rest;
        }
        if is_folder {
            self.seen.insert(self.hasher.hash_one(path));
        }
        let mut added = 0;
        while let Some(slash) = path.iter().rposition(|byte| *byte == b'/') {
            path = &path[..slash];
            // Its own parents were counted with it.
            if !self.seen.insert(self.hasher.hash_one(path)) {
                break;
            }
            added += 1;
        }
        Ok(added)
    }
}

/// The zero bytes that round a tar entry up to a whole block.
fn padding(size: u64) -> u64 {
    (512 - size % 512) % 512
}

/// Walks the decompressed stream as a plain tar archive on the allow-list, and returns the bytes it
/// writes: the sum of its regular files' sizes.
fn walk_tar(
    stream: &mut CountedStream<'_>,
    budget: u64,
    max_entries: u64,
) -> Result<(u64, u64), CountError> {
    let mut block = [0u8; 512];
    let mut entries: u64 = 0;
    let mut written: u64 = 0;
    let mut first = true;
    let mut zero_blocks = 0u8;
    // A GNU long name or a PAX path applies to the next real entry only.
    let mut long_name: Option<Vec<u8>> = None;
    let mut pax_path: Option<Vec<u8>> = None;
    let mut folders = CountedFolders::default();
    loop {
        let got = stream.fill(&mut block)?;
        if got == 0 {
            return Err(CountError::Refused(
                "the layer does not end with an end-of-archive marker",
            ));
        }
        if got < block.len() {
            return Err(CountError::Refused("the layer ends inside a tar header"));
        }
        if first {
            first = false;
            if starts_with_compression_magic(&block) {
                return Err(CountError::Refused(
                    "a plain layer starts like a compressed stream",
                ));
            }
        }
        if block.iter().all(|byte| *byte == 0) {
            zero_blocks += 1;
            if zero_blocks == 2 {
                finish_archive(stream)?;
                return Ok((written, entries));
            }
            continue;
        }
        if zero_blocks == 1 {
            return Err(CountError::Refused("a zero block is followed by an entry"));
        }
        if !header_checksum_ok(&block) {
            return Err(CountError::Refused("a tar header checksum is wrong"));
        }
        entries += 1;
        if entries > max_entries {
            return Err(CountError::Refused("the image has too many tar entries"));
        }
        // The size comes from this header only. A PAX size record is refused below.
        let size = tar_entry_size(&block)?;
        // The folders above an entry are made by the unpacking, each with an inode and a block.
        if matches!(block[156], b'0' | b'1' | b'2' | b'5') {
            let name = effective_name(&block, long_name.clone(), pax_path.clone());
            let implied = folders.implied_by(&name, block[156] == b'5')?;
            entries = entries.saturating_add(implied);
            if entries > max_entries {
                return Err(CountError::Refused("the image has too many tar entries"));
            }
            written = written.saturating_add(implied.saturating_mul(MIN_ENTRY_BYTES));
            if written > budget {
                return Err(CountError::UnpackedLimit);
            }
        }
        match block[156] {
            b'0' => {
                let name = effective_name(&block, long_name.take(), pax_path.take());
                if name.ends_with(b"/") {
                    return Err(CountError::Refused(
                        "a regular file is named like a directory",
                    ));
                }
                written = written.saturating_add(size.max(MIN_ENTRY_BYTES));
                if written > budget {
                    return Err(CountError::UnpackedLimit);
                }
                stream.skip(size.saturating_add(padding(size)))?;
            }
            0 => {
                return Err(CountError::Refused(
                    "a layer has an old-format entry, which is refused",
                ))
            }
            b'5' | b'1' | b'2' => {
                if size != 0 {
                    return Err(CountError::Refused("a directory or link carries data"));
                }
                long_name.take();
                pax_path.take();
                written = written.saturating_add(MIN_ENTRY_BYTES);
                if written > budget {
                    return Err(CountError::UnpackedLimit);
                }
            }
            b'x' => {
                if size > MAX_PAX_BYTES {
                    return Err(CountError::Refused("a PAX header is larger than the limit"));
                }
                let data = stream.read_exact_bytes(size)?;
                if let Some(path) = check_pax_records(&data)? {
                    pax_path = Some(path);
                }
                stream.skip(padding(size))?;
            }
            b'g' => {
                if size > MAX_PAX_BYTES {
                    return Err(CountError::Refused("a PAX header is larger than the limit"));
                }
                let data = stream.read_exact_bytes(size)?;
                if check_pax_records(&data)?.is_some() {
                    return Err(CountError::Refused(
                        "a global PAX header names entries, which is refused",
                    ));
                }
                stream.skip(padding(size))?;
            }
            b'L' => {
                if size > MAX_LONG_NAME_BYTES {
                    return Err(CountError::Refused("a long name is larger than the limit"));
                }
                let data = stream.read_exact_bytes(size)?;
                let end = data
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(data.len());
                long_name = Some(data[..end].to_vec());
                stream.skip(padding(size))?;
            }
            b'K' => {
                if size > MAX_LONG_NAME_BYTES {
                    return Err(CountError::Refused("a long name is larger than the limit"));
                }
                stream.skip(size.saturating_add(padding(size)))?;
            }
            b'S' => return Err(CountError::Refused("a layer has a sparse tar entry")),
            _ => {
                return Err(CountError::Refused(
                    "a layer has an entry of an unknown type",
                ))
            }
        }
    }
}

/// After the end-of-archive marker only zero bytes may follow, up to the end of the stream.
fn finish_archive(stream: &mut CountedStream<'_>) -> Result<(), CountError> {
    let mut buf = [0u8; 4096];
    loop {
        let got = stream.fill(&mut buf)?;
        if got == 0 {
            return Ok(());
        }
        if buf[..got].iter().any(|byte| *byte != 0) {
            return Err(CountError::Refused(
                "a layer has data after its end-of-archive marker",
            ));
        }
    }
}

/// Checks the `length key=value` records of a PAX extended header against the allow-list. Returns the
/// `path` record, which names the next entry.
fn check_pax_records(data: &[u8]) -> Result<Option<Vec<u8>>, CountError> {
    let malformed = || CountError::Refused("a PAX header is malformed");
    let mut path = None;
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or_else(malformed)?;
        let length: usize = std::str::from_utf8(&rest[..space])
            .ok()
            .and_then(|text| text.parse().ok())
            .ok_or_else(malformed)?;
        if length <= space + 1 || length > rest.len() {
            return Err(malformed());
        }
        let record = rest[space + 1..length]
            .strip_suffix(b"\n")
            .ok_or_else(malformed)?;
        let text = std::str::from_utf8(record).map_err(|_| malformed())?;
        let (key, value) = text.split_once('=').ok_or_else(malformed)?;
        if key.starts_with("GNU.sparse.") {
            return Err(CountError::Refused("a layer has a sparse tar entry"));
        }
        // Extended attributes are refused on purpose (ADR-057 Amendment 1): a file capability in a
        // tenant's image would be a privilege granted by accident.
        if key.contains(".xattr.") || key.starts_with("SCHILY.xattr") {
            return Err(CountError::Refused(
                "a layer carries extended attributes, which are refused",
            ));
        }
        if !PAX_KEYS.contains(&key) {
            return Err(CountError::Refused("a PAX record is not allowed"));
        }
        if key == "path" {
            path = Some(value.as_bytes().to_vec());
        }
        rest = &rest[length..];
    }
    Ok(path)
}

/// ADR-077 layers fetch, step 2 (the only step that takes the records). Opens the lease's
/// record, marks every fetched blob and the manifest as opened for it, and accepts the
/// manifest. Nothing is served for a manifest that is not accepted here. Call it with the
/// records locked, and drop the lock before the `FetchedImage` is dropped.
pub fn accept_fetched(
    key: LeaseKey,
    fetched: &FetchedImage,
    layers: &mut LeaseLayers,
    lease_live: bool,
) -> Result<(), LeaseImageError> {
    // IW6: a lease that ended while the image was downloading must not get a record again.
    if !lease_live {
        return Err(LeaseImageError::LeaseEnded);
    }
    layers.open_lease(key);
    for blob in &fetched.blobs {
        layers
            .record_opened(key, blob)
            .map_err(LeaseImageError::Accept)?;
    }
    layers
        .record_opened(key, &fetched.manifest)
        .map_err(LeaseImageError::Accept)?;
    layers
        .accept_manifest(key, &fetched.manifest, &fetched.manifest_bytes)
        .map_err(LeaseImageError::Accept)?;
    fetched.reservation.mark_accepted();
    layers.set_accepted_need(key, fetched.reservation.docker_need());
    Ok(())
}

/// What the function path learns from a fetch, in the three cases the serverless thread
/// asked for. Calling it again for the same lease is harmless.
#[derive(Debug, PartialEq, Eq)]
pub enum FunctionFetch {
    /// Not yet: a blob is not in the source, or a transient failure. Try again later.
    NotYet,
    /// The lease ended before the image was accepted. The function is removed.
    LeaseEnded,
    /// Refused for good, with the rule that refused it.
    Refused(String),
    /// An object the fetch needs is on no holder. A retry, counted: after `MAX_MISSING_TRIES`
    /// tries it is refused, naming the object.
    Missing(String),
    /// A node could not be reached. A retry until the bound of time passes (a node may come back),
    /// then a refusal naming the node.
    Unreachable(String),
    /// IL18: a node answered and then stalled, timed out or failed. Counted as an unreachable node
    /// (the same wait and the same outage clock), but it does not end an outage.
    Stalled(String),
}

/// The digest part of a declared image: a function declares `name@sha256:<hex>`, and the layer
/// fetch takes the digest only (ID5). Every path that reads a declared digest uses this, so
/// none refuses the form the others accept (RD6).
pub fn manifest_digest_of(declared: &str) -> &str {
    declared
        .rsplit_once('@')
        .map_or(declared, |(_, digest)| digest)
}

/// What a finalized-lease read says about a lease, right before the accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveRead {
    /// The finalized lease is Created or Active for this tenant.
    Live,
    /// The finalized lease is gone, ended, or belongs to another tenant.
    Ended,
    /// The chain did not answer in time, or errored.
    Unknown,
}

/// Fetches and accepts the image of one function for one lease (ADR-077). `live` is asked
/// right before the accept, under the records' write lock, so a lease that ended during the
/// download gets no record (IW6). An image already accepted for the lease is not fetched
/// again.
pub fn fetch_for_function(
    key: LeaseKey,
    manifest_digest: &str,
    sources: &[SourceRef],
    dest_dir: &Path,
    limits: ImageLimits,
    registry: &Arc<RwLock<LeaseLayers>>,
    read_live: &dyn Fn() -> LiveRead,
) -> Result<crate::function_tie::PullHold, FunctionFetch> {
    fetch_for_function_cancellable(
        key,
        manifest_digest,
        sources,
        dest_dir,
        limits,
        registry,
        read_live,
        &AtomicBool::new(false),
    )
}

/// [`fetch_for_function`] with a cancel flag (ID4), passed to the blob download.
#[allow(clippy::too_many_arguments)]
pub fn fetch_for_function_cancellable(
    key: LeaseKey,
    manifest_digest: &str,
    sources: &[SourceRef],
    dest_dir: &Path,
    limits: ImageLimits,
    registry: &Arc<RwLock<LeaseLayers>>,
    read_live: &dyn Fn() -> LiveRead,
    cancel: &AtomicBool,
) -> Result<crate::function_tie::PullHold, FunctionFetch> {
    let since = registry
        .read()
        .map_err(|_| FunctionFetch::NotYet)?
        .generation();
    let digest = ImageDigest::parse(manifest_digest_of(manifest_digest))
        .map_err(|_| FunctionFetch::Refused("the image is not pinned by digest".to_string()))?;
    if registry
        .read()
        .map_err(|_| FunctionFetch::NotYet)?
        .serves_manifest(key, &digest)
    {
        // IL34: an image an earlier try accepted still needs its room on Docker's disk for its pull.
        return accepted_pull_hold(key, dest_dir, registry);
    }
    // IL19: the lease is read before the first byte too. An unknown read downloads nothing, so
    // the try costs no download; a lease that ended costs none either.
    match read_live() {
        LiveRead::Live => {}
        LiveRead::Ended => return Err(FunctionFetch::LeaseEnded),
        LiveRead::Unknown => {
            tracing::info!(
                lease = key.lease,
                "image layers: the lease read before the download is unknown; trying again"
            );
            return Err(FunctionFetch::NotYet);
        }
    }
    let fetched = fetch_image_blobs_owned(
        manifest_digest,
        sources,
        dest_dir,
        limits,
        registry,
        cancel,
        Some(key),
    )
    .map_err(|error| {
        // A retry is not a refusal, but its cause must not be lost: log it here, where the
        // error still has its detail (the outcome carries no reason).
        let retry = matches!(
            &error,
            LeaseImageError::Manifest(
                LayerFetchError::NotFound
                    | LayerFetchError::TimedOut
                    | LayerFetchError::Stalled
                    | LayerFetchError::Io(_)
            ) | LeaseImageError::Blob {
                error: LayerFetchError::NotFound
                    | LayerFetchError::TimedOut
                    | LayerFetchError::Io(_)
                    | LayerFetchError::Stalled,
                ..
            } | LeaseImageError::Read(_)
                | LeaseImageError::DiskFull(_)
        );
        if retry {
            tracing::info!(
                lease = key.lease,
                cause = ?error,
                "image layers: a fetch try failed; trying again"
            );
        }
        match error {
            LeaseImageError::Manifest(LayerFetchError::NotFound) => FunctionFetch::Missing(
                format!("the image manifest {manifest_digest} is on no storage node"),
            ),
            LeaseImageError::Blob {
                digest,
                error: LayerFetchError::NotFound,
            } => FunctionFetch::Missing(format!("layer {digest} is on no storage node")),
            LeaseImageError::Manifest(LayerFetchError::Io(reason))
                if reason.contains("could not be reached") =>
            {
                FunctionFetch::Unreachable(format!(
                    "the image manifest {manifest_digest}: {reason}"
                ))
            }
            LeaseImageError::Manifest(
                error @ (LayerFetchError::TimedOut
                | LayerFetchError::Stalled
                | LayerFetchError::Io(_)),
            ) => FunctionFetch::Stalled(format!("the image manifest {manifest_digest}: {error:?}")),
            LeaseImageError::Blob {
                digest,
                error: LayerFetchError::Io(reason),
            } if reason.contains("could not be reached") => {
                FunctionFetch::Unreachable(format!("layer {digest}: {reason}"))
            }
            LeaseImageError::Blob { digest, error }
                if matches!(
                    error,
                    LayerFetchError::TimedOut | LayerFetchError::Io(_) | LayerFetchError::Stalled
                ) =>
            {
                FunctionFetch::Stalled(format!("layer {digest}: {error:?}"))
            }
            LeaseImageError::Blob {
                error: LayerFetchError::Cancelled,
                ..
            } => FunctionFetch::LeaseEnded,
            LeaseImageError::Manifest(error) => {
                FunctionFetch::Refused(format!("the manifest was refused: {error:?}"))
            }
            LeaseImageError::Blob { digest, error } => {
                FunctionFetch::Refused(format!("layer {digest} was refused: {error:?}"))
            }
            LeaseImageError::Accept(error) => {
                FunctionFetch::Refused(format!("the manifest was refused: {error:?}"))
            }
            LeaseImageError::Read(_) => FunctionFetch::NotYet,
            LeaseImageError::Limit(rule) => FunctionFetch::Refused(rule.to_string()),
            LeaseImageError::DiskLimit(reason) => FunctionFetch::Refused(reason),
            LeaseImageError::DiskFull(_) => FunctionFetch::NotYet,
            LeaseImageError::LeaseEnded => FunctionFetch::LeaseEnded,
        }
    })?;
    // IW6: the finalized read happens just before the lock, with no lock held. Under the
    // lock only local state is checked: did this lease end since `since`?
    match read_live() {
        LiveRead::Live => {}
        LiveRead::Ended => return Err(FunctionFetch::LeaseEnded),
        LiveRead::Unknown => {
            tracing::info!(
                lease = key.lease,
                "image layers: the finalized lease read is unknown; trying again"
            );
            return Err(FunctionFetch::NotYet);
        }
    }
    let mut guard =
        write_timed(registry, "function ended check").map_err(|_| FunctionFetch::NotYet)?;
    if guard.ended_since(key.lease, since) {
        return Err(FunctionFetch::LeaseEnded);
    }
    accept_fetched(key, &fetched, &mut guard, true).map_err(|error| match error {
        LeaseImageError::LeaseEnded => FunctionFetch::LeaseEnded,
        other => FunctionFetch::Refused(format!("the accept refused: {other:?}")),
    })?;
    // IL34: the fetch's reservation is what the pull reads from and what holds Docker's room: it
    // goes to the caller, and ends when the pull has ended.
    let FetchedImage { reservation, .. } = fetched;
    Ok(crate::function_tie::PullHold::new(reservation))
}

/// Both steps in one call, for callers that do not hold the records.
pub fn fetch_lease_image(
    key: LeaseKey,
    manifest_digest: &str,
    sources: &[SourceRef],
    dest_dir: &Path,
    limits: ImageLimits,
    registry: &Arc<RwLock<LeaseLayers>>,
    lease_live: bool,
) -> Result<(), LeaseImageError> {
    let fetched = fetch_image_blobs_owned(
        manifest_digest,
        sources,
        dest_dir,
        limits,
        registry,
        &AtomicBool::new(false),
        Some(key),
    )?;
    let mut guard = write_timed(registry, "lease image accept")
        .map_err(|_| LeaseImageError::Read("the records are poisoned".to_string()))?;
    accept_fetched(key, &fetched, &mut guard, lease_live)
}

/// A registry whose Docker root is the given folder: the room is checked there, as the Agent does
/// once Docker's root is read at start.
#[cfg(test)]
fn docker_layers(docker_root: &Path) -> LeaseLayers {
    let mut layers = LeaseLayers::new();
    layers.set_docker_root(docker_root.to_path_buf(), 0);
    layers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci_mirror::sha256_digest;
    use std::io::Cursor;

    #[derive(Clone)]
    struct MemSource(Option<Vec<u8>>);

    impl LayerSource for MemSource {
        fn open(&self, _digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>> {
            Ok(self
                .0
                .clone()
                .map(|bytes| Box::new(Cursor::new(bytes)) as Box<dyn Read + Send>))
        }
    }

    fn dir() -> tempfile_dir::TempDir {
        tempfile_dir::TempDir::new()
    }

    /// A minimal temp directory, removed on drop (no extra dependency).
    mod tempfile_dir {
        use std::path::{Path, PathBuf};
        pub struct TempDir(PathBuf);
        impl TempDir {
            pub fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "layer-fetch-{}-{}",
                    std::process::id(),
                    rand_suffix()
                ));
                std::fs::create_dir_all(&path).expect("temp dir");
                Self(path)
            }
            pub fn path(&self) -> &Path {
                &self.0
            }
        }
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        fn rand_suffix() -> u128 {
            use std::time::{SystemTime, UNIX_EPOCH};
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        }
    }

    fn partial_files(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".partial"))
            .count()
    }

    use std::path::Path;

    #[test]
    fn fetches_and_verifies_a_layer() {
        let bytes = b"layer one".to_vec();
        let digest = sha256_digest(&bytes);
        let tmp = dir();
        let source = MemSource(Some(bytes.clone()));
        let path = fetch_layer(
            &digest,
            &[Arc::new(source.clone())],
            tmp.path(),
            DEFAULT_LAYER_CAP_BYTES,
        )
        .expect("fetch");
        assert_eq!(std::fs::read(&path).expect("read"), bytes);
        assert_eq!(partial_files(tmp.path()), 0);
    }

    /// Answers "not here" on its first call and serves the bytes after (a holder that failed once).
    struct FlakyThenGood {
        bytes: Vec<u8>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl LayerSource for FlakyThenGood {
        fn open(&self, _digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>> {
            if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return Ok(None);
            }
            Ok(Some(Box::new(Cursor::new(self.bytes.clone()))))
        }
    }

    struct Broken;

    impl LayerSource for Broken {
        fn open(&self, _digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>> {
            Err(std::io::Error::other("the holder is gone"))
        }
    }

    #[test]
    fn a_skipped_holder_is_asked_again_whatever_the_order() {
        // RH9: the flaky holder says "not here" first; the broken one fails after it. The flaky
        // holder must be asked again and serve the layer, in either order.
        let bytes = b"layer bytes".to_vec();
        let digest = sha256_digest(&bytes);
        let flaky: SourceRef = Arc::new(FlakyThenGood {
            bytes: bytes.clone(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let broken: SourceRef = Arc::new(Broken);
        for order in [
            vec![Arc::clone(&flaky), Arc::clone(&broken)],
            vec![Arc::clone(&broken), Arc::clone(&flaky)],
        ] {
            let tmp = dir();
            let fetched = fetch_layer(&digest, &order, tmp.path(), DEFAULT_LAYER_CAP_BYTES);
            assert!(fetched.is_ok(), "{fetched:?}");
        }
    }

    #[test]
    fn a_bad_source_is_skipped_and_leaves_no_partial_file() {
        let bytes = b"good".to_vec();
        let digest = sha256_digest(&bytes);
        let tmp = dir();
        let bad = MemSource(Some(b"tampered".to_vec()));
        let good = MemSource(Some(bytes.clone()));
        fetch_layer(
            &digest,
            &[Arc::new(bad), Arc::new(good)],
            tmp.path(),
            DEFAULT_LAYER_CAP_BYTES,
        )
        .expect("the good source must win");
        assert_eq!(partial_files(tmp.path()), 0);
    }

    #[test]
    fn only_bad_bytes_fail_with_mismatch_and_nothing_is_kept() {
        let digest = sha256_digest(b"expected");
        let tmp = dir();
        let bad = MemSource(Some(b"other".to_vec()));
        assert_eq!(
            fetch_layer(
                &digest,
                &[Arc::new(bad)],
                tmp.path(),
                DEFAULT_LAYER_CAP_BYTES
            ),
            Err(LayerFetchError::Mismatch)
        );
        assert_eq!(partial_files(tmp.path()), 0);
        assert_eq!(std::fs::read_dir(tmp.path()).expect("dir").count(), 0);
    }

    #[test]
    fn a_layer_over_the_cap_is_refused_and_removed() {
        let bytes = vec![7u8; 1024];
        let digest = sha256_digest(&bytes);
        let tmp = dir();
        let source = MemSource(Some(bytes));
        assert_eq!(
            fetch_layer(&digest, &[Arc::new(source.clone())], tmp.path(), 512),
            Err(LayerFetchError::TooLarge { cap: 512 })
        );
        assert_eq!(std::fs::read_dir(tmp.path()).expect("dir").count(), 0);
    }

    #[test]
    fn no_source_holding_the_digest_is_not_found() {
        let digest = sha256_digest(b"nobody has me");
        let tmp = dir();
        let none = MemSource(None);
        assert_eq!(
            fetch_layer(
                &digest,
                &[Arc::new(none)],
                tmp.path(),
                DEFAULT_LAYER_CAP_BYTES
            ),
            Err(LayerFetchError::NotFound)
        );
    }

    #[test]
    fn a_tag_is_not_a_layer_digest() {
        let tmp = dir();
        let none = MemSource(None);
        assert_eq!(
            fetch_layer(
                "latest",
                &[Arc::new(none)],
                tmp.path(),
                DEFAULT_LAYER_CAP_BYTES
            ),
            Err(LayerFetchError::NotPinned)
        );
    }
}

#[cfg(test)]
mod lease_image_tests {
    use super::*;
    use crate::lease_layers::canonical_manifest;
    use crate::lease_layers::FetchAnswer;
    use std::collections::HashMap;

    struct Store(HashMap<String, Vec<u8>>);

    impl LayerSource for Store {
        fn open(&self, digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>> {
            Ok(self
                .0
                .get(digest)
                .map(|bytes| Box::new(std::io::Cursor::new(bytes.clone())) as Box<dyn Read + Send>))
        }
    }

    pub(super) fn src(store: HashMap<String, Vec<u8>>) -> SourceRef {
        Arc::new(Store(store))
    }

    pub(super) fn limits() -> ImageLimits {
        ImageLimits {
            unpacked_bytes: TEST_UNPACKED_BYTES,
            blob_bytes: 1024,
            image_bytes: 4096,
            ..ImageLimits::default()
        }
    }

    pub(super) fn key() -> LeaseKey {
        LeaseKey {
            tenant: crate::TenantAccount::from_committed_lease([9u8; 32]),
            lease: 7,
        }
    }

    #[test]
    fn il30_the_running_sum_frees_what_each_prefix_really_frees() {
        let dir = tempfile::tempdir().unwrap();
        let digest = |n: u8| {
            ImageDigest::parse(&format!("sha256:{}", format!("{n:02x}").repeat(32))).unwrap()
        };
        for (n, size) in [(1u8, 100usize), (2, 200), (3, 400)] {
            std::fs::write(
                dir.path().join(format!("{n:02x}").repeat(32)),
                vec![0u8; size],
            )
            .unwrap();
        }
        let mut layers = LeaseLayers::new();
        // One kept set per tenant (IL25): three tenants, each keeping its own set.
        let lease = |n: u8| LeaseKey {
            tenant: crate::TenantAccount::from_committed_lease([n; 32]),
            lease: n as u64,
        };
        layers.keep_verified(lease(1), &[digest(1), digest(2)]);
        layers.keep_verified(lease(2), &[digest(2), digest(3)]);
        layers.keep_verified(lease(3), &[digest(3)]);
        let idle = layers.idle_kept(None);
        // [1] frees blob 1 only (blob 2 is still kept by 2); [1, 2] frees 2 as well; [1, 2, 3] frees all.
        assert_eq!(
            freed_by_prefix(&layers, &idle, dir.path()),
            vec![100, 300, 700]
        );
    }

    // A manifest whose config and layer are real bytes, plus the store holding all of it.
    /// An image whose manifest names every layer given, in order.
    pub(super) fn image_with_layers(layers: &[Vec<u8>]) -> (String, HashMap<String, Vec<u8>>) {
        let config_bytes = b"config".to_vec();
        let config = format!("sha256:{}", sha256_hex(&config_bytes));
        let digests: Vec<String> = layers
            .iter()
            .map(|bytes| format!("sha256:{}", sha256_hex(bytes)))
            .collect();
        let parsed: Vec<ImageDigest> = digests
            .iter()
            .map(|digest| ImageDigest::parse(digest).unwrap())
            .collect();
        let layer_refs: Vec<(&str, u64, &ImageDigest)> = layers
            .iter()
            .zip(&parsed)
            .map(|(bytes, digest)| {
                (
                    "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    bytes.len() as u64,
                    digest,
                )
            })
            .collect();
        let manifest = canonical_manifest(
            "application/vnd.docker.distribution.manifest.v2+json",
            (
                "application/vnd.docker.container.image.v1+json",
                config_bytes.len() as u64,
                &ImageDigest::parse(&config).unwrap(),
            ),
            &layer_refs,
        );
        let manifest_digest = format!("sha256:{}", sha256_hex(&manifest));
        let mut store = HashMap::new();
        store.insert(config, config_bytes);
        for (digest, bytes) in digests.iter().zip(layers) {
            store.insert(digest.clone(), bytes.clone());
        }
        store.insert(manifest_digest.clone(), manifest);
        (manifest_digest, store)
    }

    /// The entry limit is for the whole image too: two layers that each hold two entries are refused
    /// together under a limit of three, and accepted under four.
    #[test]
    fn the_entry_limit_is_counted_over_the_whole_image() {
        use super::layer_deploy_tests::{archive, gzip, tar_header_named};
        let dirs = |names: &[&[u8]]| {
            gzip(&archive(
                &names
                    .iter()
                    .map(|name| tar_header_named(name, 0, b'5').to_vec())
                    .collect::<Vec<_>>(),
            ))
        };
        let first = dirs(&[b"a/", b"b/"]);
        let second = dirs(&[b"c/", b"d/"]);
        let limits = |max_entries: u64| ImageLimits {
            unpacked_bytes: TEST_UNPACKED_BYTES,
            max_entries,
            ..limits()
        };
        let (digest, store) = image_with_layers(std::slice::from_ref(&first));
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        assert!(
            fetch_image_blobs(&digest, &[src(store)], dir.path(), limits(3), &registry).is_ok()
        );
        let (digest, store) = image_with_layers(&[first, second]);
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let refused = fetch_image_blobs(&digest, &[src(store)], dir.path(), limits(3), &registry);
        assert!(matches!(refused, Err(LeaseImageError::Limit(_))));
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let (digest, store) = image_with_layers(&[dirs(&[b"a/", b"b/"]), dirs(&[b"c/", b"d/"])]);
        assert!(
            fetch_image_blobs(&digest, &[src(store)], dir.path(), limits(4), &registry).is_ok()
        );
    }

    /// FN13j: the unpacked limit is for the whole image. Two layers that each pass alone are refused
    /// together when their sum is past the limit.
    #[test]
    fn the_unpacked_limit_is_counted_over_the_whole_image() {
        use super::layer_deploy_tests::{archive, gzip, tar_file};
        const MIB: u64 = 1024 * 1024;
        let first = gzip(&archive(&[tar_file(b"a", &vec![1u8; 600 * 1024])]));
        let second = gzip(&archive(&[tar_file(b"b", &vec![2u8; 600 * 1024])]));
        let limits = || ImageLimits {
            unpacked_bytes: MIB,
            blob_bytes: 2 * MIB,
            image_bytes: 4 * MIB,
            ..limits()
        };
        let alone_dir = tempfile::tempdir().unwrap();
        let (alone_digest, alone_store) = image_with_layers(std::slice::from_ref(&first));
        let alone_registry = Arc::new(RwLock::new(docker_layers(alone_dir.path())));
        assert!(fetch_image_blobs(
            &alone_digest,
            &[src(alone_store)],
            alone_dir.path(),
            limits(),
            &alone_registry,
        )
        .is_ok());
        let both_dir = tempfile::tempdir().unwrap();
        let (both_digest, both_store) = image_with_layers(&[first, second]);
        let both_registry = Arc::new(RwLock::new(docker_layers(alone_dir.path())));
        let result = fetch_image_blobs(
            &both_digest,
            &[src(both_store)],
            both_dir.path(),
            limits(),
            &both_registry,
        );
        assert!(matches!(
            result,
            Err(LeaseImageError::Limit(
                "the layers unpack to more than the unpacked limit"
            ))
        ));
    }

    fn image() -> (String, HashMap<String, Vec<u8>>, String) {
        let config_bytes = b"config".to_vec();
        // FN13: a layer must be a stream the unpacked-size count can measure, so the fixture layer is
        // a gzip stream of one empty tar block.
        let layer_bytes = {
            use flate2::write::GzEncoder;
            use flate2::Compression;
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(&[0u8; 1024]).unwrap();
            encoder.finish().unwrap()
        };
        let config = format!("sha256:{}", sha256_hex(&config_bytes));
        let layer = format!("sha256:{}", sha256_hex(&layer_bytes));
        let manifest = canonical_manifest(
            "application/vnd.docker.distribution.manifest.v2+json",
            (
                "application/vnd.docker.container.image.v1+json",
                config_bytes.len() as u64,
                &ImageDigest::parse(&config).unwrap(),
            ),
            &[(
                "application/vnd.docker.image.rootfs.diff.tar.gzip",
                layer_bytes.len() as u64,
                &ImageDigest::parse(&layer).unwrap(),
            )],
        );
        let manifest_digest = format!("sha256:{}", sha256_hex(&manifest));
        let mut store = HashMap::new();
        store.insert(config, config_bytes);
        store.insert(layer.clone(), layer_bytes);
        store.insert(manifest_digest.clone(), manifest.clone());
        (manifest_digest, store, layer)
    }

    pub(super) fn sha256_hex(bytes: &[u8]) -> String {
        crate::oci_mirror::sha256_digest(bytes)
            .trim_start_matches("sha256:")
            .to_string()
    }

    #[test]
    fn an_image_is_accepted_for_its_lease_once_every_blob_is_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let source = src(store);
        let layers = Arc::new(RwLock::new(docker_layers(dir.path())));

        fetch_lease_image(
            key(),
            &manifest_digest,
            std::slice::from_ref(&source),
            dir.path(),
            limits(),
            &layers,
            true,
        )
        .expect("fetch");

        let digest = ImageDigest::parse(&manifest_digest).unwrap();
        let name = layers.write().unwrap().open_lease(key());
        assert!(layers
            .read()
            .unwrap()
            .entry_by_name(&name)
            .unwrap()
            .serves_manifest(&digest)
            .is_some());
    }

    #[test]
    fn a_missing_blob_leaves_the_manifest_unaccepted() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, mut store, layer) = image();
        store.remove(&layer);
        let source = src(store);
        let layers = Arc::new(RwLock::new(LeaseLayers::new()));

        let error = fetch_lease_image(
            key(),
            &manifest_digest,
            std::slice::from_ref(&source),
            dir.path(),
            limits(),
            &layers,
            true,
        )
        .unwrap_err();

        assert!(matches!(error, LeaseImageError::Blob { ref digest, .. } if *digest == layer));
        let digest = ImageDigest::parse(&manifest_digest).unwrap();
        let name = layers.write().unwrap().open_lease(key());
        assert!(layers
            .read()
            .unwrap()
            .entry_by_name(&name)
            .unwrap()
            .serves_manifest(&digest)
            .is_none());
    }

    #[test]
    fn a_manifest_that_does_not_hash_to_the_block_digest_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, mut store, _) = image();
        // The source answers the block's digest with other bytes.
        store.insert(
            manifest_digest.clone(),
            b"{\"not\":\"the manifest\"}".to_vec(),
        );
        let source = src(store);
        let layers = Arc::new(RwLock::new(LeaseLayers::new()));

        let error = fetch_lease_image(
            key(),
            &manifest_digest,
            std::slice::from_ref(&source),
            dir.path(),
            limits(),
            &layers,
            true,
        )
        .unwrap_err();

        assert_eq!(error, LeaseImageError::Manifest(LayerFetchError::Mismatch));
    }

    #[test]
    fn a_manifest_over_the_blob_count_is_refused_before_any_blob_is_fetched() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let source = src(store);
        let layers = Arc::new(RwLock::new(LeaseLayers::new()));
        let tight = ImageLimits {
            unpacked_bytes: TEST_UNPACKED_BYTES,
            max_blobs: 1,
            ..limits()
        };
        let error = fetch_lease_image(
            key(),
            &manifest_digest,
            std::slice::from_ref(&source),
            dir.path(),
            tight,
            &layers,
            true,
        )
        .unwrap_err();
        assert_eq!(error, LeaseImageError::Limit("too many blobs"));
        // IW5: a refused fetch leaves nothing on disk, not even its manifest.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_declared_size_over_the_image_limit_is_refused_before_any_blob_is_fetched() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let source = src(store);
        let layers = Arc::new(RwLock::new(LeaseLayers::new()));
        let tight = ImageLimits {
            unpacked_bytes: TEST_UNPACKED_BYTES,
            image_bytes: 3,
            ..limits()
        };
        let error = fetch_lease_image(
            key(),
            &manifest_digest,
            std::slice::from_ref(&source),
            dir.path(),
            tight,
            &layers,
            true,
        )
        .unwrap_err();
        assert_eq!(
            error,
            LeaseImageError::Limit("the image is larger than the image limit")
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_blob_larger_than_its_declared_size_is_cut_off_and_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, mut store, layer) = image();
        // The layer's bytes grow after the manifest declared its size.
        store.insert(layer.clone(), vec![b'x'; 200]);
        let source = src(store);
        let layers = Arc::new(RwLock::new(LeaseLayers::new()));
        let error = fetch_lease_image(
            key(),
            &manifest_digest,
            std::slice::from_ref(&source),
            dir.path(),
            limits(),
            &layers,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            LeaseImageError::Blob { ref digest, error: LayerFetchError::TooLarge { .. } } if *digest == layer
        ));
    }

    #[test]
    fn the_time_limit_stops_the_fetch() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let source = src(store);
        let layers = Arc::new(RwLock::new(LeaseLayers::new()));
        let no_time = ImageLimits {
            unpacked_bytes: TEST_UNPACKED_BYTES,
            deadline: Duration::ZERO,
            ..limits()
        };
        let error = fetch_lease_image(
            key(),
            &manifest_digest,
            std::slice::from_ref(&source),
            dir.path(),
            no_time,
            &layers,
            true,
        )
        .unwrap_err();
        assert_eq!(error, LeaseImageError::Manifest(LayerFetchError::TimedOut));
        assert!(std::fs::read_dir(dir.path()).unwrap().count() <= 1);
    }

    #[test]
    fn only_unused_blobs_are_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let used = ImageDigest::of(b"used");
        let unused = ImageDigest::of(b"unused");
        for d in [&used, &unused] {
            std::fs::write(
                dir.path().join(d.as_str().trim_start_matches("sha256:")),
                b"x",
            )
            .unwrap();
        }
        let in_use: std::collections::BTreeSet<ImageDigest> = [used.clone()].into_iter().collect();
        let removed = remove_unused_blobs(dir.path(), &[used.clone(), unused.clone()], &in_use);
        assert_eq!(removed, 1);
        assert!(dir
            .path()
            .join(used.as_str().trim_start_matches("sha256:"))
            .exists());
        assert!(!dir
            .path()
            .join(unused.as_str().trim_start_matches("sha256:"))
            .exists());
    }

    #[test]
    fn a_file_already_in_place_is_never_replaced_by_other_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"the layer".to_vec();
        let digest = crate::oci_mirror::sha256_digest(&bytes);
        let final_path = dir.path().join(digest.trim_start_matches("sha256:"));
        std::fs::write(&final_path, b"someone else's file").unwrap();
        let source = src(HashMap::from([(digest.clone(), bytes)]));
        let error =
            fetch_layer(&digest, std::slice::from_ref(&source), dir.path(), 1024).unwrap_err();
        assert!(matches!(error, LayerFetchError::Io(_)));
        assert_eq!(std::fs::read(&final_path).unwrap(), b"someone else's file");
        // No partial file is left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_file_already_in_place_with_the_right_bytes_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"the layer".to_vec();
        let digest = crate::oci_mirror::sha256_digest(&bytes);
        let final_path = dir.path().join(digest.trim_start_matches("sha256:"));
        std::fs::write(&final_path, &bytes).unwrap();
        let source = src(HashMap::from([(digest.clone(), bytes)]));
        let path = fetch_layer(&digest, std::slice::from_ref(&source), dir.path(), 1024).unwrap();
        assert_eq!(path, final_path);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    // The lease end the race tests run: end lease `lease` and delete what no live lease
    // or fetch in progress needs, the same two steps the executor takes.
    fn end_lease_and_clean(registry: &Arc<RwLock<LeaseLayers>>, dir: &Path, lease: u64) {
        let ended = registry
            .write()
            .unwrap()
            .end_lease_number(lease, "127.0.0.1:5055");
        let in_use = registry.read().unwrap().digests_in_use();
        remove_unused_blobs(dir, &ended.blobs, &in_use);
    }

    fn blob_files(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .map(|e| !e.file_name().to_string_lossy().starts_with('.'))
                    .unwrap_or(false)
            })
            .count()
    }

    #[test]
    fn a_lease_ending_between_a_fetch_and_its_accept_keeps_the_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let source = src(store);
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        // Lease A (7) holds the image.
        fetch_lease_image(
            key(),
            &manifest_digest,
            std::slice::from_ref(&source),
            dir.path(),
            limits(),
            &registry,
            true,
        )
        .expect("lease A");
        let before = blob_files(dir.path());
        // Lease B (8) downloads the same image, and before it is accepted lease A ends.
        let other = LeaseKey { lease: 8, ..key() };
        let fetched = fetch_image_blobs(
            &manifest_digest,
            std::slice::from_ref(&source),
            dir.path(),
            limits(),
            &registry,
        )
        .expect("lease B fetch");
        end_lease_and_clean(&registry, dir.path(), 7);
        assert_eq!(blob_files(dir.path()), before, "a blob B needs was deleted");
        accept_fetched(other, &fetched, &mut registry.write().unwrap(), true).expect("accept");
        drop(fetched);
        let digest = ImageDigest::parse(&manifest_digest).unwrap();
        let name = registry.write().unwrap().open_lease(other);
        assert!(registry
            .read()
            .unwrap()
            .entry_by_name(&name)
            .unwrap()
            .serves_manifest(&digest)
            .is_some());
    }

    /// A source that ends lease 7 in the middle of the other lease's download: when the
    /// trigger digest is opened, lease 7 ends and the cleanup runs.
    struct EndsLeaseMidFetch {
        inner: Store,
        registry: Arc<RwLock<LeaseLayers>>,
        dir: std::path::PathBuf,
        trigger: String,
    }

    impl LayerSource for EndsLeaseMidFetch {
        fn open(&self, digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>> {
            if digest == self.trigger {
                end_lease_and_clean(&self.registry, &self.dir, 7);
            }
            self.inner.open(digest)
        }
    }

    #[test]
    fn a_lease_ending_in_the_middle_of_another_leases_fetch_keeps_the_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, layer) = image();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        fetch_lease_image(
            key(),
            &manifest_digest,
            &[src(store.clone())],
            dir.path(),
            limits(),
            &registry,
            true,
        )
        .expect("lease A");
        let before = blob_files(dir.path());
        let hooked = EndsLeaseMidFetch {
            inner: Store(store),
            registry: registry.clone(),
            dir: dir.path().to_path_buf(),
            trigger: layer,
        };
        let other = LeaseKey { lease: 8, ..key() };
        fetch_lease_image(
            other,
            &manifest_digest,
            &[Arc::new(hooked)],
            dir.path(),
            limits(),
            &registry,
            true,
        )
        .expect("lease B");
        assert_eq!(
            blob_files(dir.path()),
            before,
            "a blob of lease B was deleted mid-fetch"
        );
        let digest = ImageDigest::parse(&manifest_digest).unwrap();
        let name = registry.write().unwrap().open_lease(other);
        assert!(registry
            .read()
            .unwrap()
            .entry_by_name(&name)
            .unwrap()
            .serves_manifest(&digest)
            .is_some());
    }

    #[test]
    fn a_download_that_fits_only_once_others_finish_is_not_yet_and_one_larger_than_the_limit_is_refused(
    ) {
        // RD1: the limit counts stored layers and other downloads. Over it only because of them
        // is a "try again"; a download that cannot fit even alone is a refusal for good.
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let adapter_for = |disk_bytes: u64| LayerFunctionFetch {
            sources: fixed_sources(vec![src(store.clone())]),
            dest_dir: dir.path().to_path_buf(),
            limits: ImageLimits {
                unpacked_bytes: TEST_UNPACKED_BYTES,
                disk_bytes,
                ..limits()
            },
            registry: registry.clone(),
            live: Arc::new(|_, _| LiveRead::Live),
        };
        let tenant = key().tenant;
        // Another download holds the whole limit: this one is not yet.
        registry
            .write()
            .unwrap()
            .reserve_download(999_999, 0, u64::MAX)
            .unwrap();
        let busy = adapter_for(1_000_000);
        let other_downloads = crate::function_tie::FunctionImageFetch::fetch_for_function(
            &busy,
            tenant,
            key().lease,
            &manifest_digest,
        );
        assert!(
            matches!(
                other_downloads,
                Err(crate::function_tie::FunctionFetchError::NotYet(_))
            ),
            "{other_downloads:?}"
        );
        // A limit below the image's own size can never be met: refused for good.
        let never = adapter_for(1);
        let alone = crate::function_tie::FunctionImageFetch::fetch_for_function(
            &never,
            tenant,
            key().lease,
            &manifest_digest,
        );
        assert!(
            matches!(
                alone,
                Err(crate::function_tie::FunctionFetchError::Refused(_))
            ),
            "{alone:?}"
        );
    }

    #[test]
    fn a_failed_fetch_gives_its_digests_back() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, mut store, layer) = image();
        store.remove(&layer);
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        assert!(fetch_image_blobs(
            &manifest_digest,
            &[src(store)],
            dir.path(),
            limits(),
            &registry
        )
        .is_err());
        assert!(registry.read().unwrap().digests_in_use().is_empty());
    }

    /// RD3c: a blob whose read yields a few bytes and then never returns until `release` is set.
    struct HangingBlob {
        inner: Store,
        hang: String,
        release: Arc<std::sync::atomic::AtomicBool>,
    }

    struct StallingReader {
        prefix: std::io::Cursor<Vec<u8>>,
        release: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Read for StallingReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.prefix.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            while !self.release.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(0)
        }
    }

    impl LayerSource for HangingBlob {
        fn open(&self, digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>> {
            if digest != self.hang {
                return self.inner.open(digest);
            }
            let bytes = self.inner.0.get(digest).cloned().unwrap_or_default();
            let prefix = bytes[..bytes.len().min(4)].to_vec();
            Ok(Some(Box::new(StallingReader {
                prefix: std::io::Cursor::new(prefix),
                release: self.release.clone(),
            })))
        }
    }

    fn partial_files(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .map(|e| e.file_name().to_string_lossy().ends_with(".partial"))
                    .unwrap_or(false)
            })
            .count()
    }

    #[test]
    fn a_read_left_by_a_timeout_is_counted_against_its_account() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, layer) = image();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let release = Arc::new(AtomicBool::new(false));
        let source: SourceRef = Arc::new(HangingBlob {
            inner: Store(store),
            hang: layer,
            release: release.clone(),
        });
        // The image deadline passes while the read hangs, long before the stall limit.
        let mut limits = limits();
        limits.deadline = Duration::from_millis(300);
        limits.read_stall = Duration::from_secs(30);
        let cancel = AtomicBool::new(false);
        let result = fetch_image_blobs_owned(
            &manifest_digest,
            &[source],
            dir.path(),
            limits,
            &registry,
            &cancel,
            Some(key()),
        );
        assert!(
            matches!(
                result,
                Err(LeaseImageError::Blob {
                    error: LayerFetchError::TimedOut,
                    ..
                })
            ),
            "{result:?}"
        );
        let answer = registry
            .write()
            .unwrap()
            .fetches()
            .ask(key(), Instant::now());
        assert!(matches!(answer, FetchAnswer::Retry), "{answer:?}");
        release.store(true, Ordering::SeqCst);
    }

    #[test]
    fn a_read_that_never_returns_is_abandoned_in_time_and_its_account_waits_for_it() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, layer) = image();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let release = Arc::new(AtomicBool::new(false));
        let source: SourceRef = Arc::new(HangingBlob {
            inner: Store(store),
            hang: layer,
            release: release.clone(),
        });
        let mut limits = limits();
        limits.read_stall = Duration::from_millis(200);
        let cancel = AtomicBool::new(false);
        let started_at = Instant::now();
        let result = fetch_image_blobs_owned(
            &manifest_digest,
            &[source],
            dir.path(),
            limits,
            &registry,
            &cancel,
            Some(key()),
        );
        let took = started_at.elapsed();
        assert!(
            matches!(
                result,
                Err(LeaseImageError::Blob {
                    error: LayerFetchError::Stalled,
                    ..
                })
            ),
            "{result:?}"
        );
        assert!(took < Duration::from_secs(10), "abandoned after {took:?}");
        // The reserved bytes and the partial file come back at once, while the read is stuck.
        assert_eq!(registry.read().unwrap().downloading_bytes(), 0);
        assert_eq!(partial_files(dir.path()), 0);
        // The stuck read counts against its account: the same lease starts nothing new.
        let answer = registry
            .write()
            .unwrap()
            .fetches()
            .ask(key(), Instant::now());
        assert!(
            matches!(answer, crate::lease_layers::FetchAnswer::Retry),
            "{answer:?}"
        );
        // Once the read returns, the account may fetch again.
        release.store(true, Ordering::SeqCst);
        let mut flag = None;
        for _ in 0..200 {
            if let crate::lease_layers::FetchAnswer::Start(token) = registry
                .write()
                .unwrap()
                .fetches()
                .ask(key(), Instant::now())
            {
                flag = Some(token);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let token = flag.expect("the account starts again once the stuck read has returned");
        registry.write().unwrap().fetches().finish(
            key(),
            &token,
            Err(crate::function_tie::FunctionFetchError::NotYet(
                "test".to_string(),
            )),
        );
    }

    #[test]
    fn a_cancelled_download_stops_before_its_next_blob_and_gives_its_bytes_back() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        // ID4: the flag is already set when the download starts (the lease ended): no blob is
        // stored, the answer is the lease's end, and nothing stays reserved.
        let cancel = AtomicBool::new(true);
        let result = fetch_image_blobs_cancellable(
            &manifest_digest,
            &[src(store)],
            dir.path(),
            limits(),
            &registry,
            &cancel,
        );
        assert!(
            matches!(result, Err(LeaseImageError::LeaseEnded)),
            "{result:?}"
        );
        assert_eq!(blob_files(dir.path()), 0);
        assert!(registry.read().unwrap().digests_in_use().is_empty());
        assert_eq!(registry.read().unwrap().downloading_bytes(), 0);
    }

    #[test]
    fn a_fetch_that_is_never_accepted_deletes_its_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let fetched = fetch_image_blobs(
            &manifest_digest,
            &[src(store)],
            dir.path(),
            limits(),
            &registry,
        )
        .unwrap();
        assert!(blob_files(dir.path()) > 0);
        drop(fetched);
        // IW5: nothing is left behind, and the digests are given back.
        assert_eq!(blob_files(dir.path()), 0);
        assert!(registry.read().unwrap().digests_in_use().is_empty());
    }

    #[test]
    fn without_docker_root_read_the_layers_wait_and_are_never_measured_on_the_folder() {
        // IL63: Docker's root not read yet: the fetch waits, and no other disk stands in for it.
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let answer = fetch_image_blobs(
            &manifest_digest,
            &[src(store.clone())],
            dir.path(),
            limits(),
            &registry,
        );
        assert!(
            matches!(&answer, Err(LeaseImageError::Read(reason)) if reason.contains("not read yet")),
            "the layers were measured without Docker's root: {:?}",
            answer.err()
        );
        // Once Docker's root is read, the same fetch goes on.
        registry
            .write()
            .unwrap()
            .set_docker_root(dir.path().to_path_buf(), 0);
        assert!(fetch_image_blobs(
            &manifest_digest,
            &[src(store)],
            dir.path(),
            limits(),
            &registry
        )
        .is_ok());
    }

    #[test]
    fn an_accepted_fetch_keeps_its_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let fetched = fetch_image_blobs(
            &manifest_digest,
            &[src(store)],
            dir.path(),
            limits(),
            &registry,
        )
        .unwrap();
        accept_fetched(key(), &fetched, &mut registry.write().unwrap(), true).unwrap();
        drop(fetched);
        assert!(blob_files(dir.path()) > 0);
    }

    #[test]
    fn a_lease_that_ended_while_downloading_gets_no_record() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let fetched = fetch_image_blobs(
            &manifest_digest,
            &[src(store)],
            dir.path(),
            limits(),
            &registry,
        )
        .unwrap();
        // IW6: the lease is not live any more, so the accept refuses and records nothing.
        assert_eq!(
            accept_fetched(key(), &fetched, &mut registry.write().unwrap(), false),
            Err(LeaseImageError::LeaseEnded)
        );
        let digest = ImageDigest::parse(&manifest_digest).unwrap();
        assert!(!registry.read().unwrap().serves_manifest(key(), &digest));
        drop(fetched);
        assert_eq!(blob_files(dir.path()), 0);
    }

    #[test]
    fn fetch_for_function_is_harmless_to_call_twice_and_checks_the_lease_at_accept() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let source = src(store);
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let always = || LiveRead::Live;
        assert_eq!(
            (fetch_for_function(
                key(),
                &manifest_digest,
                std::slice::from_ref(&source),
                dir.path(),
                limits(),
                &registry,
                &always
            ))
            .map(|_| ()),
            Ok(())
        );
        // The second call finds the image accepted and does nothing more.
        assert_eq!(
            (fetch_for_function(
                key(),
                &manifest_digest,
                std::slice::from_ref(&source),
                dir.path(),
                limits(),
                &registry,
                &always
            ))
            .map(|_| ()),
            Ok(())
        );
        let digest = ImageDigest::parse(&manifest_digest).unwrap();
        assert!(registry.read().unwrap().serves_manifest(key(), &digest));
    }

    /// A factory whose part had a node left out, over one source.
    struct PartialFactory {
        source: SourceRef,
    }

    impl LayerSourceFactory for PartialFactory {
        fn sources_for(
            &self,
            _tenant: crate::TenantAccount,
            _lease: u64,
        ) -> Result<Vec<SourceRef>, SourceError> {
            Ok(vec![self.source.clone()])
        }

        fn left_out(&self, _tenant: crate::TenantAccount, _lease: u64) -> bool {
            true
        }
    }

    /// IL22: a missing object of a lease with a node left out gets the clock of an unreachable
    /// node: no refusal after six tries. Without the fix the sixth try refuses for good.
    #[test]
    fn a_missing_object_with_a_node_left_out_waits_like_an_unreachable_node() {
        use crate::function_tie::FunctionImageFetch;
        let (manifest_digest, mut store, layer) = image();
        store.remove(&layer);
        let dir = tempfile::tempdir().unwrap();
        let fetch = LayerFunctionFetch {
            sources: Arc::new(PartialFactory { source: src(store) }),
            dest_dir: dir.path().to_path_buf(),
            limits: limits(),
            registry: Arc::new(RwLock::new(LeaseLayers::new())),
            live: Arc::new(|_, _| LiveRead::Live),
        };
        let k = key();
        for _ in 0..(crate::lease_layers::MAX_MISSING_TRIES + 4) {
            let result = fetch.fetch_for_function_cancellable(
                k.tenant,
                k.lease,
                &manifest_digest,
                &AtomicBool::new(false),
            );
            assert!(
                matches!(
                    result,
                    Err(crate::function_tie::FunctionFetchError::NotYet(_))
                ),
                "a node left out must not refuse a missing object: {result:?}"
            );
        }
    }

    /// IL17: the function sweep's fetch is unbounded: a blob that is only late is not yet, and
    /// the sweep's own rule decides the end. Without the fix the sixth try refuses for good.
    #[test]
    fn a_function_is_not_refused_for_a_blob_that_is_only_late() {
        let (manifest_digest, mut store, layer) = image();
        store.remove(&layer);
        let dir = tempfile::tempdir().unwrap();
        let fetch = LayerFunctionFetch {
            sources: fixed_sources(vec![src(store)]),
            dest_dir: dir.path().to_path_buf(),
            limits: limits(),
            registry: Arc::new(RwLock::new(LeaseLayers::new())),
            live: Arc::new(|_, _| LiveRead::Live),
        };
        let k = key();
        for _ in 0..(crate::lease_layers::MAX_MISSING_TRIES + 2) {
            let result = crate::function_tie::FunctionImageFetch::fetch_for_function(
                &fetch,
                k.tenant,
                k.lease,
                &manifest_digest,
            );
            assert!(
                matches!(
                    result,
                    Err(crate::function_tie::FunctionFetchError::NotYet(_))
                ),
                "a late blob must not be refused by the function sweep's fetch: {result:?}"
            );
        }
    }

    /// IL18: a node that answers and then stalls counts its tries with the unreachable ones, and
    /// does not end an outage. Without the fix a stall counts nothing.
    #[test]
    fn a_stalled_node_is_counted_and_does_not_end_an_outage() {
        let fetch = LayerFunctionFetch {
            sources: fixed_sources(Vec::new()),
            dest_dir: std::env::temp_dir(),
            limits: limits(),
            registry: Arc::new(RwLock::new(LeaseLayers::new())),
            live: Arc::new(|_, _| LiveRead::Live),
        };
        let k = key();
        let _ = fetch.answer(
            k,
            k.lease,
            FunctionFetch::Unreachable("down".into()),
            true,
            false,
        );
        for _ in 0..3 {
            let answer = fetch.answer(
                k,
                k.lease,
                FunctionFetch::Stalled("slow".into()),
                true,
                false,
            );
            assert!(matches!(
                answer,
                crate::function_tie::FunctionFetchError::NotYet(_)
            ));
        }
        let mut registry = fetch.registry.write().unwrap();
        assert_eq!(
            registry.fetches().unreachable_tries_of(k),
            4,
            "the stalls are counted"
        );
        assert!(
            registry.fetches().outage_started(k),
            "a stall does not end the outage"
        );
    }

    /// A source over a store that counts the reads it serves.
    struct CountingSource {
        store: HashMap<String, Vec<u8>>,
        reads: std::sync::atomic::AtomicUsize,
        /// The digest of every read, in order (IL21: which objects a try asks again).
        asked: std::sync::Mutex<Vec<String>>,
    }

    impl LayerSource for CountingSource {
        fn open(&self, digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.asked.lock().unwrap().push(digest.to_string());
            Ok(self
                .store
                .get(digest)
                .map(|bytes| Box::new(std::io::Cursor::new(bytes.clone())) as Box<dyn Read + Send>))
        }
    }

    /// IL19: the lease is read before the first byte. An unknown read reads nothing from the
    /// sources, so a try costs no download; before the fix the whole image was read and then
    /// deleted, and each try repeated it.
    /// IL21: a try that fails keeps the blobs it verified, so the next try reads from no source the
    /// ones it has: only the missing layer is read again. Without the fix the manifest and the
    /// present layer are read again, and the lease's end gives back what was kept.
    #[test]
    fn a_failed_try_keeps_its_verified_blobs_for_the_next_try() {
        let (manifest_digest, mut store, layer) = image();
        store.remove(&layer);
        let source = Arc::new(CountingSource {
            store,
            reads: std::sync::atomic::AtomicUsize::new(0),
            asked: std::sync::Mutex::new(Vec::new()),
        });
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let cancel = AtomicBool::new(false);
        let source_ref: SourceRef = source.clone();
        let run = || {
            fetch_for_function_cancellable(
                key(),
                &manifest_digest,
                std::slice::from_ref(&source_ref),
                dir.path(),
                limits(),
                &registry,
                &|| LiveRead::Live,
                &cancel,
            )
        };
        let _ = run();
        let first_len = source.asked.lock().unwrap().len();
        let _ = run();
        let later: Vec<String> = source.asked.lock().unwrap()[first_len..].to_vec();
        assert!(
            !later.is_empty() && later.iter().all(|asked| asked == &layer),
            "the second try asked for {later:?}; only the missing layer {layer} may be asked again"
        );
        assert_eq!(
            registry.read().unwrap().kept_leases(),
            1,
            "the verified blobs are kept"
        );
        registry
            .write()
            .unwrap()
            .end_lease_number(key().lease, "mirror");
        assert_eq!(
            registry.read().unwrap().kept_leases(),
            0,
            "the lease's end gives the kept blobs back"
        );
    }

    #[test]
    fn an_unknown_lease_read_before_the_download_reads_no_source() {
        let (manifest_digest, store, _layer) = image();
        let source = Arc::new(CountingSource {
            store,
            reads: std::sync::atomic::AtomicUsize::new(0),
            asked: std::sync::Mutex::new(Vec::new()),
        });
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let cancel = AtomicBool::new(false);
        let source_ref: SourceRef = source.clone();
        let result = fetch_for_function_cancellable(
            key(),
            &manifest_digest,
            &[source_ref],
            dir.path(),
            limits(),
            &registry,
            &|| LiveRead::Unknown,
            &cancel,
        );
        assert!(matches!(result, Err(FunctionFetch::NotYet)), "{result:?}");
        assert_eq!(
            source.reads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a try with an unknown lease read read the sources"
        );
    }

    #[test]
    fn fetch_for_function_says_missing_when_a_blob_is_on_no_holder() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, mut store, layer) = image();
        store.remove(&layer);
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        assert!(matches!(
            fetch_for_function(
                key(),
                &manifest_digest,
                &[src(store)],
                dir.path(),
                limits(),
                &registry,
                &|| LiveRead::Live
            ),
            Err(FunctionFetch::Missing(_))
        ));
    }

    #[test]
    fn fetch_for_function_refuses_bad_bytes_for_good_with_a_reason() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, mut store, _) = image();
        store.insert(manifest_digest.clone(), b"{\"not\":\"it\"}".to_vec());
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let result = fetch_for_function(
            key(),
            &manifest_digest,
            &[src(store)],
            dir.path(),
            limits(),
            &registry,
            &|| LiveRead::Live,
        );
        assert!(
            matches!(result, Err(FunctionFetch::Refused(ref reason)) if reason.contains("manifest"))
        );
    }

    #[test]
    fn a_download_over_the_disk_limit_is_refused_before_any_byte_is_stored() {
        // ID2: the limit is applied. Before the fix the image was fetched whatever the limit.
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let tight = ImageLimits {
            unpacked_bytes: TEST_UNPACKED_BYTES,
            disk_bytes: 10,
            ..limits()
        };
        let result = fetch_for_function(
            key(),
            &manifest_digest,
            &[src(store)],
            dir.path(),
            tight,
            &registry,
            &|| LiveRead::Live,
        );
        assert!(
            matches!(result, Err(FunctionFetch::Refused(ref r)) if r.contains("disk limit")),
            "{result:?}"
        );
        assert_eq!(blob_files(dir.path()), 0);
    }

    #[test]
    fn downloads_in_progress_count_against_the_disk_limit() {
        // ID2: a download already running holds its declared bytes, so a second one that
        // would pass the limit together with it is refused.
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        registry
            .write()
            .unwrap()
            .reserve_download(95, 0, 100)
            .unwrap();
        let limit = ImageLimits {
            unpacked_bytes: TEST_UNPACKED_BYTES,
            disk_bytes: 100,
            ..limits()
        };
        let result = fetch_for_function(
            key(),
            &manifest_digest,
            &[src(store)],
            dir.path(),
            limit,
            &registry,
            &|| LiveRead::Live,
        );
        // RD1: the other download holds the room, so this is a try-again, not a refusal.
        assert!(matches!(result, Err(FunctionFetch::NotYet)), "{result:?}");
        // The download held nothing: the reservation is the other one's alone.
        registry.write().unwrap().release_download(95);
    }

    #[test]
    fn the_adapter_takes_a_declared_name_at_digest_and_fetches_the_image() {
        // ID5: a restored function's declaration is `name@sha256:<hex>`. Before the fix this was
        // refused as "not pinned", for good.
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let adapter = LayerFunctionFetch {
            sources: fixed_sources(vec![src(store)]),
            dest_dir: dir.path().to_path_buf(),
            limits: limits(),
            registry: registry.clone(),
            live: Arc::new(|_, _| LiveRead::Live),
        };
        let tenant = key().tenant;
        let declared = format!("registry.example/fn@{manifest_digest}");
        assert_eq!(
            (crate::function_tie::FunctionImageFetch::fetch_for_function(
                &adapter,
                tenant,
                key().lease,
                &declared
            ))
            .map(|_| ()),
            Ok(())
        );
    }

    #[test]
    fn prepare_takes_a_declared_name_at_digest_the_same_way_the_fetch_does() {
        // RD6: the delivery path reads a declared `name@sha256:<hex>` the same way the fetch
        // does. Before the fix, the whole image was downloaded and then refused as unpinned.
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let deploy = LayerDeploy {
            fetch: LayerFunctionFetch {
                sources: fixed_sources(vec![src(store)]),
                dest_dir: dir.path().to_path_buf(),
                limits: limits(),
                registry: Arc::new(RwLock::new(docker_layers(dir.path()))),
                live: Arc::new(|_, _| LiveRead::Live),
            },
            mirror: "127.0.0.1:5055".to_string(),
        };
        let declared = format!("registry.example/fn@{manifest_digest}");
        let reference = deploy
            .prepare(key().tenant, key().lease, &declared)
            .expect("the declared name is fetched and served");
        assert!(reference.starts_with("127.0.0.1:5055/"), "{reference}");
    }

    #[test]
    fn layer_deploy_starts_from_the_lease_mirror_reference_with_a_fake_source() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let deploy = LayerDeploy {
            fetch: LayerFunctionFetch {
                sources: fixed_sources(vec![src(store)]),
                dest_dir: dir.path().to_path_buf(),
                limits: limits(),
                registry: registry.clone(),
                live: Arc::new(|_, _| LiveRead::Live),
            },
            mirror: "127.0.0.1:5055".to_string(),
        };
        let reference = deploy
            .prepare(key().tenant, key().lease, &manifest_digest)
            .expect("the fake image is fetched and accepted for this lease");
        let digest = ImageDigest::parse(&manifest_digest).unwrap();
        let name = registry
            .read()
            .unwrap()
            .serving_reference(key(), &digest, "127.0.0.1:5055")
            .unwrap();
        assert_eq!(reference, name);
        assert!(reference.starts_with("127.0.0.1:5055/"));
        assert!(reference.ends_with(&format!("@{manifest_digest}")));
        // A second prepare for the same lease is harmless and names the same reference.
        assert_eq!(
            deploy.prepare(key().tenant, key().lease, &manifest_digest),
            Ok(reference)
        );
    }

    #[test]
    fn fetch_for_function_gives_no_record_when_the_lease_ends_between_the_read_and_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let inner = registry.clone();
        // The read answers Live, and the sweep ends the lease right after it: the lock is
        // taken only afterwards, so the local generation check must refuse the accept.
        let read = move || {
            inner.write().unwrap().end_lease_number(key().lease, "m");
            LiveRead::Live
        };
        assert_eq!(
            fetch_for_function(
                key(),
                &manifest_digest,
                &[src(store)],
                dir.path(),
                limits(),
                &registry,
                &read
            )
            .map(|_| ()),
            Err(FunctionFetch::LeaseEnded)
        );
        let digest = ImageDigest::parse(&manifest_digest).unwrap();
        assert!(!registry.read().unwrap().serves_manifest(key(), &digest));
    }

    #[test]
    fn fetch_for_function_says_not_yet_when_the_chain_does_not_answer() {
        let dir = tempfile::tempdir().unwrap();
        let (manifest_digest, store, _) = image();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        assert_eq!(
            fetch_for_function(
                key(),
                &manifest_digest,
                &[src(store)],
                dir.path(),
                limits(),
                &registry,
                &|| LiveRead::Unknown
            )
            .map(|_| ()),
            Err(FunctionFetch::NotYet)
        );
        let digest = ImageDigest::parse(&manifest_digest).unwrap();
        assert!(!registry.read().unwrap().serves_manifest(key(), &digest));
    }

    #[test]
    fn a_block_digest_that_is_not_pinned_is_refused_before_any_fetch() {
        let dir = tempfile::tempdir().unwrap();
        let source = src(HashMap::new());
        let layers = Arc::new(RwLock::new(LeaseLayers::new()));
        let error = fetch_lease_image(
            key(),
            "sha256:ABC",
            std::slice::from_ref(&source),
            dir.path(),
            limits(),
            &layers,
            true,
        )
        .unwrap_err();
        assert_eq!(error, LeaseImageError::Manifest(LayerFetchError::NotPinned));
    }
}

/// The function path's fetch, as the restart recovery and the function delivery call it
/// (ADR-077). `live` answers the finalized lease state for a tenant and lease number, and is
/// asked again at the accept, so nothing is cached.
pub struct LayerFunctionFetch {
    /// Where the layers of one deployment come from. The factory runs once per fetch (per
    /// deployment), and the sources it returns are dropped when that fetch ends, so one lease's
    /// grant never serves another (ADR-077 I2, wiring).
    pub sources: Arc<dyn LayerSourceFactory>,
    pub dest_dir: std::path::PathBuf,
    pub limits: ImageLimits,
    pub registry: Arc<RwLock<LeaseLayers>>,
    pub live: Arc<dyn Fn(crate::TenantAccount, u64) -> LiveRead + Send + Sync>,
}

/// Why a deployment's sources cannot be built yet, or ever (ADR-077 LY11).
#[derive(Debug, PartialEq, Eq)]
pub enum SourceError {
    /// Not yet: the mailbox did not answer, or the part is not published yet. The function waits.
    Retry(String),
    /// Final: the part is invalid or refused. The function is refused with this reason.
    Refuse(String),
}

/// The sources of one deployment, built for its lease and tenant.
pub trait LayerSourceFactory: Send + Sync {
    /// The sources for this lease, or why none can be built yet or at all. A failure is never
    /// replaced by another source.
    fn sources_for(
        &self,
        tenant: crate::TenantAccount,
        lease: u64,
    ) -> Result<Vec<SourceRef>, SourceError>;

    /// Whether a storage node of this lease's part was left out (IL22): an object missing from
    /// the rest may be on that node, so it waits the clock of an unreachable node. Default: no.
    fn left_out(&self, _tenant: crate::TenantAccount, _lease: u64) -> bool {
        false
    }
}

/// A fixed list of sources, the same for every deployment (the dev folder source).
pub struct FixedSources(pub Vec<SourceRef>);

impl LayerSourceFactory for FixedSources {
    fn sources_for(
        &self,
        _tenant: crate::TenantAccount,
        _lease: u64,
    ) -> Result<Vec<SourceRef>, SourceError> {
        Ok(self.0.clone())
    }
}

/// A factory over a fixed list of sources, as the dev folder source uses it.
pub fn fixed_sources(sources: Vec<SourceRef>) -> Arc<dyn LayerSourceFactory> {
    Arc::new(FixedSources(sources))
}

impl LayerFunctionFetch {
    /// The fetch of one function's image for its lease, with a cancel flag (ID4), on the ordinary
    /// image path: missing and unreachable objects are counted and refused at their bounds.
    pub fn fetch_cancellable(
        &self,
        tenant: crate::TenantAccount,
        lease: u64,
        manifest_digest: &str,
        cancel: &AtomicBool,
    ) -> Result<crate::function_tie::PullHold, crate::function_tie::FunctionFetchError> {
        self.fetch_bounded(tenant, lease, manifest_digest, cancel, true)
    }

    /// The fetch, with its bounds applied (`bounded`), or only reported (`!bounded`). The function
    /// sweep asks unbounded (IL17): a late object is not yet, and the sweep's own rule decides.
    fn fetch_bounded(
        &self,
        tenant: crate::TenantAccount,
        lease: u64,
        manifest_digest: &str,
        cancel: &AtomicBool,
        bounded: bool,
    ) -> Result<crate::function_tie::PullHold, crate::function_tie::FunctionFetchError> {
        use crate::function_tie::FunctionFetchError as E;
        // ID5: the declaration names the image as `name@sha256:<hex>`; the fetch takes the
        // digest part only, so a restored function is fetched, not refused as unpinned.
        let manifest_digest = manifest_digest_of(manifest_digest);
        let key = LeaseKey { tenant, lease };
        // The deployment's own sources, built now and dropped when this fetch ends. A refusal
        // names its reason; nothing falls back to another source.
        let sources = self
            .sources
            .sources_for(tenant, lease)
            .map_err(|error| match error {
                    SourceError::Retry(reason) => {
                    tracing::info!(lease, %reason, "image layers: the sources are not ready; trying again");
                    E::NotYet(reason)
                }
                SourceError::Refuse(reason) => E::Refused(reason),
            })?;
        let live = || (self.live)(tenant, lease);
        let partial = self.sources.left_out(tenant, lease);
        fetch_for_function_cancellable(
            key,
            manifest_digest,
            &sources,
            &self.dest_dir,
            self.limits,
            &self.registry,
            &live,
            cancel,
        )
        .map_err(|outcome| self.answer(key, lease, outcome, bounded, partial))
    }

    /// The answer to one fetch's outcome (IL11, IL16, IL17, IL18).
    fn answer(
        &self,
        key: LeaseKey,
        lease: u64,
        outcome: FunctionFetch,
        bounded: bool,
        partial: bool,
    ) -> crate::function_tie::FunctionFetchError {
        use crate::function_tie::FunctionFetchError as E;
        if !bounded {
            // IL17: nothing is counted or refused here; a late object is not yet.
            return match outcome {
                FunctionFetch::NotYet => E::NotYet("the layer copy is not there yet".to_string()),
                FunctionFetch::LeaseEnded => E::LeaseEnded,
                FunctionFetch::Refused(reason) => E::Refused(reason),
                FunctionFetch::Missing(reason)
                | FunctionFetch::Unreachable(reason)
                | FunctionFetch::Stalled(reason) => E::NotYet(reason),
            };
        }
        // IL22: with a node of the part left out, a missing object may be on that node: it gets
        // the clock of an unreachable node, and so the bound of time.
        let outcome = match outcome {
            FunctionFetch::Missing(reason) if partial => FunctionFetch::Unreachable(format!(
                "a storage node of the part was left out: {reason}"
            )),
            other => other,
        };
        if !matches!(
            outcome,
            FunctionFetch::Unreachable(_) | FunctionFetch::Stalled(_)
        ) {
            // IL16: a try that is not unreachable ends the outage. IL18: a stall does not.
            if let Ok(mut guard) = self.registry.write() {
                guard.fetches().note_reachable(key);
            }
        }
        match outcome {
            FunctionFetch::NotYet => {
                tracing::info!(
                    lease,
                    "image layers: the layer copy is not there yet; trying again"
                );
                E::NotYet("the layer copy is not there yet".to_string())
            }
            FunctionFetch::Unreachable(reason) | FunctionFetch::Stalled(reason) => {
                let since = self
                    .registry
                    .write()
                    .map(|mut guard| {
                        guard.fetches().note_unreachable_try(key);
                        guard
                            .fetches()
                            .note_unreachable(key, std::time::Instant::now())
                    })
                    .unwrap_or_else(|_| std::time::Instant::now());
                match crate::lease_layers::unreachable_outcome(since.elapsed(), reason.clone()) {
                    E::Refused(text) => E::Refused(text),
                    _ => {
                        tracing::info!(
                            lease,
                            elapsed_secs = since.elapsed().as_secs(),
                            %reason,
                            "image layers: a node did not answer or could not be reached; trying again"
                        );
                        E::NotYet(reason)
                    }
                }
            }
            FunctionFetch::Missing(reason) => {
                let tries = self
                    .registry
                    .write()
                    .map(|mut guard| guard.fetches().note_missing(key))
                    .unwrap_or(1);
                if tries >= crate::lease_layers::MAX_MISSING_TRIES {
                    E::Refused(format!(
                        "{reason}: the holders were asked {tries} times and none has it"
                    ))
                } else {
                    tracing::info!(lease, tries, %reason, "image layers: an object is on no holder yet; trying again");
                    E::NotYet(reason)
                }
            }
            FunctionFetch::LeaseEnded => E::LeaseEnded,
            FunctionFetch::Refused(reason) => E::Refused(reason),
        }
    }
}

impl crate::function_tie::FunctionImageFetch for LayerFunctionFetch {
    /// The function sweep's fetch: unbounded (IL17).
    fn fetch_for_function(
        &self,
        tenant: crate::TenantAccount,
        lease: u64,
        manifest_digest: &str,
    ) -> Result<crate::function_tie::PullHold, crate::function_tie::FunctionFetchError> {
        self.fetch_bounded(
            tenant,
            lease,
            manifest_digest,
            &AtomicBool::new(false),
            false,
        )
    }

    /// The ordinary image's fetch: bounded.
    fn fetch_for_function_cancellable(
        &self,
        tenant: crate::TenantAccount,
        lease: u64,
        manifest_digest: &str,
        cancel: &AtomicBool,
    ) -> Result<crate::function_tie::PullHold, crate::function_tie::FunctionFetchError> {
        self.fetch_bounded(tenant, lease, manifest_digest, cancel, true)
    }
}

#[cfg(test)]
mod function_adapter_tests {
    use super::*;
    use crate::function_tie::{FunctionFetchError, FunctionImageFetch};

    /// A factory that refuses, and counts how often it is asked.
    struct RefusingFactory(std::sync::atomic::AtomicUsize);

    impl LayerSourceFactory for RefusingFactory {
        fn sources_for(
            &self,
            _tenant: crate::TenantAccount,
            _lease: u64,
        ) -> Result<Vec<SourceRef>, SourceError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(SourceError::Refuse("the layer part is invalid".to_string()))
        }
    }

    /// A factory that asks to be tried again (LY11).
    struct RetryingFactory;

    impl LayerSourceFactory for RetryingFactory {
        fn sources_for(
            &self,
            _tenant: crate::TenantAccount,
            _lease: u64,
        ) -> Result<Vec<SourceRef>, SourceError> {
            Err(SourceError::Retry("the mailbox did not answer".to_string()))
        }
    }

    #[test]
    fn a_part_not_yet_published_or_a_mailbox_down_is_not_yet_not_a_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let adapter = LayerFunctionFetch {
            sources: Arc::new(RetryingFactory),
            dest_dir: dir.path().to_path_buf(),
            limits: ImageLimits::default(),
            registry: Arc::new(RwLock::new(LeaseLayers::new())),
            live: Arc::new(|_, _| LiveRead::Live),
        };
        let tenant = crate::TenantAccount::from_committed_lease([7u8; 32]);
        let digest = format!("sha256:{}", "c".repeat(64));
        match adapter.fetch_for_function(tenant, 3, &digest) {
            Err(FunctionFetchError::NotYet(reason)) => {
                assert!(reason.contains("mailbox"), "{reason}")
            }
            other => panic!("expected not yet, got {other:?}"),
        }
    }

    #[test]
    fn an_invalid_part_is_a_final_refusal_with_its_reason_and_nothing_else_is_used() {
        // The factory runs once per fetch and its refusal is the deployment's answer: the adapter
        // reports it as a refusal with that reason, and no other source is tried.
        let dir = tempfile::tempdir().unwrap();
        let factory = Arc::new(RefusingFactory(std::sync::atomic::AtomicUsize::new(0)));
        let adapter = LayerFunctionFetch {
            sources: factory.clone(),
            dest_dir: dir.path().to_path_buf(),
            limits: ImageLimits::default(),
            registry: Arc::new(RwLock::new(LeaseLayers::new())),
            live: Arc::new(|_, _| LiveRead::Live),
        };
        let tenant = crate::TenantAccount::from_committed_lease([7u8; 32]);
        let digest = format!("sha256:{}", "c".repeat(64));
        match adapter.fetch_for_function(tenant, 3, &digest) {
            Err(FunctionFetchError::Refused(reason)) => {
                assert!(reason.contains("invalid"), "{reason}")
            }
            other => panic!("expected a refusal with its reason, got {other:?}"),
        }
        assert_eq!(factory.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn with_no_source_the_adapter_says_not_yet_and_never_ends_the_function() {
        let dir = tempfile::tempdir().unwrap();
        let adapter = LayerFunctionFetch {
            sources: fixed_sources(Vec::new()),
            dest_dir: dir.path().to_path_buf(),
            limits: ImageLimits::default(),
            registry: Arc::new(RwLock::new(LeaseLayers::new())),
            live: Arc::new(|_, _| LiveRead::Live),
        };
        let tenant = crate::TenantAccount::from_committed_lease([7u8; 32]);
        let digest = format!("sha256:{}", "b".repeat(64));
        assert!(matches!(
            adapter.fetch_for_function(tenant, 1, &digest),
            Err(FunctionFetchError::NotYet(_))
        ));
    }
}

/// The ordinary-workload deploy path's fetch (ADR-077): fetches and accepts the spec's image
/// for the lease, then names the reference the container starts from, the lease's own mirror
/// reference. Used at delivery, before the executor starts anything.
pub struct LayerDeploy {
    pub fetch: LayerFunctionFetch,
    pub mirror: String,
}

impl LayerDeploy {
    /// Returns the mirror reference the container must start from. Any refusal, not-yet or
    /// lease-ended answer keeps the workload from starting.
    pub fn prepare(
        &self,
        tenant: crate::TenantAccount,
        lease: u64,
        manifest_digest: &str,
    ) -> Result<String, crate::function_tie::FunctionFetchError> {
        self.prepare_cancellable(tenant, lease, manifest_digest, &AtomicBool::new(false))
    }

    /// ID4: the answer a delivery gets for its lease's image, without waiting for a download.
    /// `Start` means the caller runs [`LayerDeploy::prepare_cancellable`] on its own task and
    /// reports with [`LayerDeploy::finish`].
    pub fn ask(
        &self,
        tenant: crate::TenantAccount,
        lease: u64,
    ) -> crate::lease_layers::FetchAnswer {
        let key = LeaseKey { tenant, lease };
        match self.fetch.registry.write() {
            Ok(mut records) => records.fetches().ask(key, Instant::now()),
            Err(_) => crate::lease_layers::FetchAnswer::Retry,
        }
    }

    /// ID4: reports a background fetch's result. A report for a cancelled fetch changes nothing.
    pub fn finish(
        &self,
        tenant: crate::TenantAccount,
        lease: u64,
        token: &Arc<AtomicBool>,
        result: Result<String, crate::function_tie::FunctionFetchError>,
    ) {
        if let Ok(mut records) = self.fetch.registry.write() {
            records
                .fetches()
                .finish(LeaseKey { tenant, lease }, token, result);
        }
    }

    /// [`LayerDeploy::prepare`] with a cancel flag: a set flag stops the download before its
    /// next blob, and the lease's reserved bytes come back.
    pub fn prepare_cancellable(
        &self,
        tenant: crate::TenantAccount,
        lease: u64,
        manifest_digest: &str,
        cancel: &AtomicBool,
    ) -> Result<String, crate::function_tie::FunctionFetchError> {
        use crate::function_tie::FunctionFetchError as E;
        self.fetch
            .fetch_cancellable(tenant, lease, manifest_digest, cancel)?;
        let digest = ImageDigest::parse(manifest_digest_of(manifest_digest))
            .map_err(|_| E::Refused("the image is not pinned by digest".to_string()))?;
        let key = LeaseKey { tenant, lease };
        self.fetch
            .registry
            .read()
            .map_err(|_| E::NotYet("the records are busy".to_string()))?
            .serving_reference(key, &digest, &self.mirror)
            .ok_or_else(|| E::NotYet("the lease's copy does not serve the image yet".to_string()))
    }
}

#[cfg(test)]
mod layer_deploy_tests {
    use super::*;
    use crate::function_tie::FunctionFetchError;

    #[test]
    fn prepare_names_the_lease_mirror_reference_and_refuses_without_a_source() {
        // With no source the path answers not yet and starts nothing (fail closed).
        let dir = tempfile::tempdir().unwrap();
        let deploy = LayerDeploy {
            fetch: LayerFunctionFetch {
                sources: fixed_sources(Vec::new()),
                dest_dir: dir.path().to_path_buf(),
                limits: ImageLimits::default(),
                registry: Arc::new(RwLock::new(LeaseLayers::new())),
                live: Arc::new(|_, _| LiveRead::Live),
            },
            mirror: "127.0.0.1:5055".to_string(),
        };
        let tenant = crate::TenantAccount::from_committed_lease([9u8; 32]);
        let digest = format!("sha256:{}", "c".repeat(64));
        assert!(matches!(
            deploy.prepare(tenant, 3, &digest),
            Err(FunctionFetchError::NotYet(_))
        ));
    }

    /// A 512-byte tar header with a valid checksum, for the counting tests.
    pub(super) fn tar_header_named(name: &[u8], size: u64, kind: u8) -> [u8; 512] {
        let mut block = [0u8; 512];
        block[..name.len()].copy_from_slice(name);
        block[100..108].copy_from_slice(b"0000644\0");
        block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        block[148..156].copy_from_slice(b"        ");
        block[156] = kind;
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        let sum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        block
    }

    fn tar_header(size: u64, kind: u8) -> [u8; 512] {
        tar_header_named(b"f.nm", size, kind)
    }

    /// A regular file entry: its header, its data and the padding that rounds it to a block.
    pub(super) fn tar_file(name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = tar_header_named(name, data.len() as u64, b'0').to_vec();
        out.extend_from_slice(data);
        out.resize(out.len() + padding(data.len() as u64) as usize, 0);
        out
    }

    /// A PAX extended header holding one `length key=value` record, then the entry it applies to.
    fn pax_file(record: &str) -> Vec<u8> {
        let body = format!(" {record}\n");
        let mut length = body.len() + 1;
        let record = loop {
            let text = format!("{length}{body}");
            if text.len() == length {
                break text.into_bytes();
            }
            length = text.len();
        };
        let mut out = tar_header_named(b"p", record.len() as u64, b'x').to_vec();
        out.extend_from_slice(&record);
        out.resize(out.len() + padding(record.len() as u64) as usize, 0);
        out
    }

    /// A complete plain archive: the entries, then the two zero blocks that end it.
    pub(super) fn archive(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out: Vec<u8> = entries.concat();
        out.extend(vec![0u8; 1024]);
        out
    }

    pub(super) fn gzip(data: &[u8]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn count_layer(path: &Path, budget: u64) -> Result<u64, CountError> {
        let cancel = AtomicBool::new(false);
        unpacked_bytes_of(path, budget, &cancel, None, MAX_TAR_ENTRIES)
    }

    fn write_layer(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    const MIB: u64 = 1024 * 1024;
    const SPARSE_CLAIM: u64 = (1 << 33) - 1;

    fn refused(result: Result<u64, CountError>, reason: &str) -> bool {
        matches!(result, Err(CountError::Refused(message)) if message == reason)
    }

    /// FN13: a gzip layer is counted by the bytes it writes, and a small one that writes a lot is
    /// refused at its budget.
    #[test]
    fn a_layer_is_counted_by_its_written_bytes_and_refused_past_the_budget() {
        let dir = tempfile::tempdir().unwrap();
        let big = archive(&[tar_file(b"big", &vec![0u8; 64 * 1024 * 1024])]);
        let bomb = write_layer(&dir, "bomb", &gzip(&big));
        // 64 MiB is written from a layer of a few kilobytes: refused against a 1 MiB budget.
        assert!(std::fs::metadata(&bomb).unwrap().len() < MIB);
        assert!(matches!(
            count_layer(&bomb, MIB),
            Err(CountError::UnpackedLimit)
        ));
        assert_eq!(count_layer(&bomb, 128 * MIB), Ok(64 * MIB));
        // An empty layer writes nothing and is never refused for its size.
        let empty = write_layer(&dir, "empty", b"");
        assert_eq!(count_layer(&empty, 0), Ok(0));
    }

    /// FN13b: a second gzip member, or any byte after the first, is refused: the layer is one stream.
    #[test]
    fn a_second_gzip_member_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = gzip(&archive(&[tar_file(b"a", &[1u8; 16])]));
        bytes.extend(gzip(&archive(&[tar_file(
            b"b",
            &vec![0u8; 64 * 1024 * 1024],
        )])));
        let layer = write_layer(&dir, "two-members", &bytes);
        assert!(refused(
            count_layer(&layer, 128 * MIB),
            "a layer has data after its gzip stream"
        ));
        let mut trailer = gzip(&archive(&[tar_file(b"a", &[1u8; 16])]));
        trailer.extend_from_slice(b"junk");
        let trailer = write_layer(&dir, "trailer", &trailer);
        // The decoder may report the junk as a malformed stream first; either way it is refused.
        assert!(matches!(
            count_layer(&trailer, MIB),
            Err(CountError::Refused(_))
        ));
    }

    /// FN13b: a layer the unpacker would sniff as another format is refused, not counted as tar.
    #[test]
    fn a_stream_that_is_neither_gzip_nor_tar_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut zstd = vec![0x28, 0xb5, 0x2f, 0xfd];
        zstd.extend(vec![0u8; 4096]);
        let zstd = write_layer(&dir, "zstd", &zstd);
        assert!(matches!(
            count_layer(&zstd, MIB),
            Err(CountError::Refused(_))
        ));
        let plain = write_layer(&dir, "plain", &vec![7u8; 3 * 1024]);
        assert!(matches!(
            count_layer(&plain, MIB),
            Err(CountError::Refused(_))
        ));
        // A truncated gzip is a malformed stream, a refusal rather than a read failure.
        let mut cut = gzip(&archive(&[tar_file(b"big", &vec![0u8; 1024 * 1024])]));
        cut.truncate(cut.len() / 2);
        let cut = write_layer(&dir, "cut", &cut);
        assert!(matches!(
            count_layer(&cut, 128 * MIB),
            Err(CountError::Refused(_))
        ));
    }

    /// FN13b: a plain layer whose first bytes are a compression magic is refused. The unpacker
    /// decompresses such a layer, so its header bytes are not the archive it would write.
    #[test]
    fn a_plain_layer_that_starts_like_a_compressed_stream_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut zstd_skippable = archive(&[tar_file(b"x", &[0u8; 8])]);
        zstd_skippable[..4].copy_from_slice(&[0x50, 0x2a, 0x4d, 0x18]);
        let layer = write_layer(&dir, "skippable", &zstd_skippable);
        assert!(matches!(
            count_layer(&layer, MIB),
            Err(CountError::Refused(_))
        ));
    }

    /// A plain tar layer is counted by its regular files' sizes, and refused past its budget.
    #[test]
    fn a_plain_tar_layer_is_counted_by_its_regular_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let tar = write_layer(&dir, "tar", &archive(&[tar_file(b"f", &vec![7u8; 3072])]));
        assert!(matches!(
            count_layer(&tar, 1024),
            Err(CountError::UnpackedLimit)
        ));
        // Each entry costs at least 4 KiB, so the 3 KiB file counts as one block.
        assert_eq!(count_layer(&tar, 4 * 1024), Ok(MIN_ENTRY_BYTES));
    }

    /// FN13c: a sparse entry is refused whatever its stream length; its header claims 8 GiB.
    #[test]
    fn a_sparse_entry_is_refused_whatever_its_stream_length() {
        let dir = tempfile::tempdir().unwrap();
        let sparse = write_layer(
            &dir,
            "sparse",
            &archive(&[tar_header(SPARSE_CLAIM, b'S').to_vec()]),
        );
        assert!(refused(
            count_layer(&sparse, MIB),
            "a layer has a sparse tar entry"
        ));
    }

    /// FN13c: a PAX record that declares a GNU sparse map is refused like the sparse type.
    #[test]
    fn a_pax_sparse_record_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut entries = pax_file("GNU.sparse.realsize=1099511627776");
        entries.extend(tar_header(0, b'0'));
        let layer = write_layer(&dir, "pax-sparse", &archive(&[entries]));
        assert!(refused(
            count_layer(&layer, MIB),
            "a layer has a sparse tar entry"
        ));
    }

    /// FN13c, FN13g: a PAX size record would change the size the unpacker writes, so it is refused.
    /// The size comes from the header only.
    #[test]
    fn a_pax_size_record_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut entries = pax_file("size=2048");
        entries.extend(tar_file(b"f", &[9u8; 2048]));
        let layer = write_layer(&dir, "pax-size", &archive(&[entries]));
        assert!(refused(
            count_layer(&layer, MIB),
            "a PAX record is not allowed"
        ));
    }

    /// FN13g: a PAX record that sizes the next entry, followed by a global header, is refused at
    /// the record. Read as a skipped record, the global header would hide the sized entry from the
    /// count while the unpacker still writes its bytes.
    #[test]
    fn a_pax_size_record_followed_by_a_global_header_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut entries = pax_file("size=2048");
        entries.extend(tar_header_named(b"g", 0, b'g').to_vec());
        entries.extend(tar_file(b"f", &[9u8; 2048]));
        let layer = write_layer(&dir, "pax-then-global", &archive(&[entries]));
        assert!(refused(
            count_layer(&layer, MIB),
            "a PAX record is not allowed"
        ));
    }

    /// FN13f: a directory, a symlink or a hardlink that carries data is refused. The data would be
    /// skipped over by one reader and parsed as entries by another.
    #[test]
    fn a_directory_or_link_that_carries_data_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let hidden = vec![0u8; 2048];
        for kind in *b"521" {
            let mut entry = tar_header_named(b"d/", hidden.len() as u64, kind).to_vec();
            entry.extend_from_slice(&hidden);
            let layer = write_layer(&dir, "carry", &archive(&[entry]));
            assert!(refused(
                count_layer(&layer, MIB),
                "a directory or link carries data"
            ));
        }
    }

    /// FN13f: a regular file named like a directory is refused, since readers disagree on its type.
    #[test]
    fn a_regular_file_named_like_a_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer(&dir, "slash", &archive(&[tar_file(b"d/", &[0u8; 512])]));
        assert!(refused(
            count_layer(&layer, MIB),
            "a regular file is named like a directory"
        ));
    }

    /// Extended attributes (`SCHILY.xattr.*`) are refused with their own reason: a file capability in a
    /// tenant's image is a privilege that must not be granted by accident (ADR-057 Amendment 1).
    #[test]
    fn extended_attributes_are_refused_with_their_own_reason() {
        let dir = tempfile::tempdir().unwrap();
        let mut entries = pax_file("SCHILY.xattr.security.capability=AAAA");
        entries.extend(tar_file(b"bin/tool", &[0u8; 16]));
        let layer = write_layer(&dir, "xattr", &archive(&[entries]));
        assert!(refused(
            count_layer(&layer, MIB),
            "a layer carries extended attributes, which are refused"
        ));
    }

    /// FN13g: an entry of a type not on the list is refused, whatever it would write.
    #[test]
    fn an_entry_of_an_unknown_type_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer(
            &dir,
            "char",
            &archive(&[tar_header_named(b"c", 0, b'3').to_vec()]),
        );
        assert!(refused(
            count_layer(&layer, MIB),
            "a layer has an entry of an unknown type"
        ));
    }

    /// FN13f: a layer that does not end with its end-of-archive marker, or has data after it, is
    /// refused.
    #[test]
    fn the_archive_must_end_properly() {
        let dir = tempfile::tempdir().unwrap();
        let mut open = tar_file(b"f", &[1u8; 16]);
        let open_layer = write_layer(&dir, "open", &open);
        assert!(refused(
            count_layer(&open_layer, MIB),
            "the layer does not end with an end-of-archive marker"
        ));
        open.extend(vec![0u8; 1024]);
        open.extend(tar_file(b"g", &[2u8; 16]));
        let after = write_layer(&dir, "after", &open);
        assert!(refused(
            count_layer(&after, MIB),
            "a layer has data after its end-of-archive marker"
        ));
    }

    /// FN13g: the number of entries is bounded, so bare headers cannot exhaust inodes.
    #[test]
    fn a_layer_with_too_many_entries_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let entries: Vec<Vec<u8>> = (0..5).map(|_| tar_file(b"x", &[])).collect();
        let layer = write_layer(&dir, "headers", &archive(&entries));
        let cancel = AtomicBool::new(false);
        assert!(matches!(
            unpacked_bytes_of(&layer, MIB, &cancel, None, 4),
            Err(CountError::Refused(_))
        ));
        assert_eq!(
            unpacked_bytes_of(&layer, MIB, &cancel, None, 5),
            Ok(5 * MIN_ENTRY_BYTES)
        );
    }

    /// Unpacking makes the folders above an entry, so they count as entries of their own, once each.
    #[test]
    fn folders_that_no_entry_names_are_counted() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let count = |name: &str, entries: &[Vec<u8>], limit| {
            let layer = write_layer(&dir, name, &archive(entries));
            unpacked_bytes_of(&layer, MIB, &cancel, None, limit)
        };
        let deep = tar_file(b"a/b/c/d/file", &[]);
        assert!(matches!(
            count("deep", std::slice::from_ref(&deep), 4),
            Err(CountError::Refused(_))
        ));
        assert_eq!(
            count("deep-fits", std::slice::from_ref(&deep), 5),
            Ok(5 * MIN_ENTRY_BYTES)
        );
        // The second file is in the same folders, and one more: only that one is new.
        assert_eq!(
            count("shared", &[deep, tar_file(b"./a/b/c/e/file", &[])], 7),
            Ok(7 * MIN_ENTRY_BYTES)
        );
        // Folders with an entry of their own are counted by it.
        let named = [
            tar_header_named(b"a/", 0, b'5').to_vec(),
            tar_header_named(b"a/b/", 0, b'5').to_vec(),
            tar_file(b"a/b/file", &[]),
        ];
        assert_eq!(count("named", &named, 3), Ok(3 * MIN_ENTRY_BYTES));
    }

    /// GNU long names and ordinary directories, links and PAX names and times are allowed: they are
    /// how ordinary builds write their layers.
    #[test]
    fn ordinary_entries_are_counted_by_their_regular_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let long = format!("dir/{}", "n".repeat(150)).into_bytes();
        let mut long_name =
            tar_header_named(b"././@LongLink", long.len() as u64 + 1, b'L').to_vec();
        long_name.extend_from_slice(&long);
        long_name.push(0);
        long_name.resize(long_name.len() + padding(long.len() as u64 + 1) as usize, 0);
        let mut entries = vec![
            pax_file("mtime=1700000000"),
            tar_header_named(b"dir/", 0, b'5').to_vec(),
            tar_header_named(b"dir/link", 0, b'2').to_vec(),
            long_name,
            tar_file(b"dir/data", &[5u8; 700]),
        ];
        entries.push(tar_header_named(b"dir/hard", 0, b'1').to_vec());
        let layer = write_layer(&dir, "ordinary", &gzip(&archive(&entries)));
        // Four entries, each costing one 4 KiB block whatever its size.
        assert_eq!(count_layer(&layer, MIB), Ok(4 * MIN_ENTRY_BYTES));
    }

    /// Run by suite 98 on a layer a real builder wrote, with `FN13_LAYER_FILE` set to its path:
    /// `cargo test -p agent-core layer_fetch::layer_deploy_tests::layer_file_is_counted -- --ignored --exact --nocapture`.
    #[test]
    #[ignore = "run by the e2e suite with FN13_LAYER_FILE"]
    fn layer_file_is_counted() {
        let path = std::env::var("FN13_LAYER_FILE").expect("set FN13_LAYER_FILE to a layer file");
        let cancel = AtomicBool::new(false);
        let count = unpacked_bytes_of(
            Path::new(&path),
            DEFAULT_UNPACKED_CAP_BYTES,
            &cancel,
            None,
            MAX_TAR_ENTRIES,
        );
        println!("FN13_LAYER_COUNT {count:?}");
        assert!(count.is_ok(), "the layer is refused: {count:?}");
    }

    /// A GNU long-name header naming the entry after it.
    fn long_name_file(name: &[u8]) -> Vec<u8> {
        let mut data = name.to_vec();
        data.push(0);
        let mut out = tar_header_named(b"././@LongLink", data.len() as u64, b'L').to_vec();
        out.extend_from_slice(&data);
        out.resize(out.len() + padding(data.len() as u64) as usize, 0);
        out
    }

    /// FN13f: a regular file whose name ends in a slash is refused however the name is given: in the
    /// header, in a GNU long name, in a PAX path, or in the ustar prefix.
    #[test]
    fn a_regular_file_named_with_a_trailing_slash_is_refused_however_it_is_given() {
        let dir = tempfile::tempdir().unwrap();
        let refusal = "a regular file is named like a directory";
        let via_long = write_layer(
            &dir,
            "long",
            &archive(&[long_name_file(b"d/"), tar_file(b"x", &[0u8; 16])]),
        );
        assert!(refused(count_layer(&via_long, MIB), refusal));
        let via_pax = write_layer(
            &dir,
            "pax",
            &archive(&[pax_file("path=d/"), tar_file(b"x", &[0u8; 16])]),
        );
        assert!(refused(count_layer(&via_pax, MIB), refusal));
        let mut prefixed = tar_header_named(b"", 0, b'0');
        prefixed[345] = b'd';
        prefixed[148..156].copy_from_slice(b"        ");
        let sum: u64 = prefixed.iter().map(|byte| u64::from(*byte)).sum();
        prefixed[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let via_prefix = write_layer(&dir, "prefix", &archive(&[prefixed.to_vec()]));
        assert!(refused(count_layer(&via_prefix, MIB), refusal));
    }

    /// FN13f: the old entry type (a null type byte) is refused outright.
    #[test]
    fn the_old_entry_type_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let layer = write_layer(
            &dir,
            "old",
            &archive(&[tar_header_named(b"f", 0, 0).to_vec()]),
        );
        assert!(refused(
            count_layer(&layer, MIB),
            "a layer has an old-format entry, which is refused"
        ));
    }

    /// FN13j: every entry costs at least 4 KiB, so empty entries count against the budget.
    #[test]
    fn every_entry_costs_at_least_4_kib() {
        let dir = tempfile::tempdir().unwrap();
        let ten: Vec<Vec<u8>> = (0..10).map(|_| tar_file(b"f", &[])).collect();
        let nine: Vec<Vec<u8>> = (0..9).map(|_| tar_file(b"f", &[])).collect();
        let budget = 10 * MIN_ENTRY_BYTES - 1;
        let ten_layer = write_layer(&dir, "ten", &archive(&ten));
        assert!(matches!(
            count_layer(&ten_layer, budget),
            Err(CountError::UnpackedLimit)
        ));
        let nine_layer = write_layer(&dir, "nine", &archive(&nine));
        assert_eq!(count_layer(&nine_layer, budget), Ok(9 * MIN_ENTRY_BYTES));
        let dirs = write_layer(
            &dir,
            "dirs",
            &archive(&[
                tar_header_named(b"a/", 0, b'5').to_vec(),
                tar_header_named(b"b/", 0, b'5').to_vec(),
                tar_header_named(b"c/", 0, b'5').to_vec(),
            ]),
        );
        assert!(matches!(
            count_layer(&dirs, 2 * MIN_ENTRY_BYTES),
            Err(CountError::UnpackedLimit)
        ));
    }

    /// FN13d: the count stops at the cancel flag and at the deadline, and a missing layer is a read
    /// error, not a refusal.
    #[test]
    fn cancel_and_the_deadline_stop_the_count() {
        let dir = tempfile::tempdir().unwrap();
        let bomb = write_layer(
            &dir,
            "bomb",
            &gzip(&archive(&[tar_file(b"big", &vec![0u8; 64 * 1024 * 1024])])),
        );
        let cancel = AtomicBool::new(true);
        assert_eq!(
            unpacked_bytes_of(&bomb, 128 * MIB, &cancel, None, MAX_TAR_ENTRIES),
            Err(CountError::Cancelled)
        );
        let cancel = AtomicBool::new(false);
        let passed = Instant::now();
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(
            unpacked_bytes_of(&bomb, 128 * MIB, &cancel, Some(passed), MAX_TAR_ENTRIES),
            Err(CountError::TimedOut)
        );
        let missing = dir.path().join("missing");
        assert!(matches!(
            count_layer(&missing, MIB),
            Err(CountError::Read(_))
        ));
    }
}

/// IL23-IL26: the probes of the review, as tests. Each one fails without its fix.
#[cfg(test)]
mod il23_26_tests {
    use super::layer_deploy_tests::{archive, gzip, tar_file};
    use super::lease_image_tests::{image_with_layers, sha256_hex, src};
    use super::*;
    use std::collections::HashMap;

    fn lim(disk: u64) -> ImageLimits {
        ImageLimits {
            unpacked_bytes: TEST_UNPACKED_BYTES,
            blob_bytes: 1 << 20,
            image_bytes: 4 << 20,
            disk_bytes: disk,
            ..ImageLimits::default()
        }
    }

    fn k(tenant: u8, lease: u64) -> LeaseKey {
        LeaseKey {
            tenant: crate::TenantAccount::from_committed_lease([tenant; 32]),
            lease,
        }
    }

    fn noise(seed: u8, n: usize) -> Vec<u8> {
        let mut x = seed as u64 + 1;
        (0..n)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (x >> 33) as u8
            })
            .collect()
    }

    fn layer(seed: u8, n: usize) -> Vec<u8> {
        gzip(&archive(&[tar_file(b"a", &noise(seed, n))]))
    }

    fn go(
        key: LeaseKey,
        digest: &str,
        store: HashMap<String, Vec<u8>>,
        dir: &Path,
        limits: ImageLimits,
        registry: &Arc<RwLock<LeaseLayers>>,
    ) -> Result<(), FunctionFetch> {
        fetch_for_function_cancellable(
            key,
            digest,
            &[src(store)],
            dir,
            limits,
            registry,
            &|| LiveRead::Live,
            &AtomicBool::new(false),
        )
        .map(|_| ())
    }

    /// IL23: a digest is not enough to read another tenant's (or another lease's) layer from the
    /// folder. Without the fix the other tenant's copy is found on disk and served.
    #[test]
    fn il23_a_layer_left_in_the_folder_by_another_lease_is_not_read_for_this_one() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let secret = layer(1, 3000);
        let (digest, store) = image_with_layers(std::slice::from_ref(&secret));
        go(
            k(1, 1),
            &digest,
            store,
            dir.path(),
            lim(u64::MAX),
            &registry,
        )
        .expect("the owner fetches its layer");
        let mine = layer(2, 100);
        let (other, mut other_store) = image_with_layers(&[secret.clone(), mine]);
        other_store.remove(&format!("sha256:{}", sha256_hex(&secret)));
        assert!(
            go(
                k(2, 2),
                &other,
                other_store.clone(),
                dir.path(),
                lim(u64::MAX),
                &registry
            )
            .is_err(),
            "another tenant read the layer from the folder"
        );
        assert!(
            go(
                k(1, 3),
                &other,
                other_store,
                dir.path(),
                lim(u64::MAX),
                &registry
            )
            .is_err(),
            "another lease of the same tenant read the layer from the folder"
        );
    }

    /// IL24: a retry reserves only what it does not keep yet. Without the fix the kept blobs are
    /// reserved again, and an image larger than the free half never starts.
    #[test]
    fn il24_a_retry_reserves_only_what_it_does_not_keep() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let (digest, store) = image_with_layers(&[layer(1, 60_000), layer(2, 1000)]);
        let mut part = store.clone();
        part.remove(&format!("sha256:{}", sha256_hex(&layer(2, 1000))));
        assert!(go(k(1, 1), &digest, part, dir.path(), lim(100_000), &registry).is_err());
        go(k(1, 1), &digest, store, dir.path(), lim(100_000), &registry)
            .expect("the retry starts with the layer it kept");
    }

    /// IL25: failing leases of one tenant keep one set at most, so an honest tenant is not refused
    /// by the folder they fill. Without the fix five kept sets fill the folder.
    #[test]
    fn il25_failing_leases_cannot_fill_the_folder_for_an_honest_tenant() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        for lease in 0..5u64 {
            let small = layer(100 + lease as u8, 10);
            let (digest, mut store) =
                image_with_layers(&[layer(10 + lease as u8, 20_000), small.clone()]);
            store.remove(&format!("sha256:{}", sha256_hex(&small)));
            assert!(go(
                k(1, lease + 1),
                &digest,
                store,
                dir.path(),
                lim(100_000),
                &registry
            )
            .is_err());
        }
        let (digest, store) = image_with_layers(&[layer(50, 20_000)]);
        go(
            k(2, 99),
            &digest,
            store,
            dir.path(),
            lim(100_000),
            &registry,
        )
        .expect("an honest tenant is not refused by the kept blobs of another tenant");
    }

    /// IL26: a digest a manifest names, which this try never got, is not kept for the lease, so a
    /// lease that ended does not leave another tenant's layer on disk.
    #[test]
    fn il26_a_name_in_a_manifest_is_not_kept_for_the_lease() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let big = layer(1, 50_000);
        let (digest, store) = image_with_layers(std::slice::from_ref(&big));
        go(
            k(1, 1),
            &digest,
            store,
            dir.path(),
            lim(u64::MAX),
            &registry,
        )
        .expect("A fetches its layer");
        let gone = layer(3, 10);
        let (other, mut other_store) = image_with_layers(&[gone.clone(), big.clone()]);
        other_store.remove(&format!("sha256:{}", sha256_hex(&gone)));
        other_store.remove(&format!("sha256:{}", sha256_hex(&big)));
        assert!(go(
            k(2, 2),
            &other,
            other_store,
            dir.path(),
            lim(u64::MAX),
            &registry
        )
        .is_err());
        let ended = registry.write().unwrap().end_lease_number(1, "mirror");
        let in_use = registry.read().unwrap().digests_in_use();
        remove_unused_blobs(dir.path(), &ended.blobs, &in_use);
        assert!(
            !dir.path().join(sha256_hex(&big)).exists(),
            "a name in another lease's manifest kept the layer on disk after its lease ended"
        );
    }

    /// IL27: a lease that ends while a try runs keeps nothing: the blobs the try brought are not
    /// left on disk, in no set, after the lease has ended. Without the fix they stay until restart.
    #[test]
    fn il27_a_lease_that_ends_during_a_try_leaves_nothing_on_disk() {
        struct EndsOnRead {
            inner: HashMap<String, Vec<u8>>,
            gone: String,
            registry: Arc<RwLock<LeaseLayers>>,
        }
        impl LayerSource for EndsOnRead {
            fn open(&self, digest: &str) -> std::io::Result<Option<Box<dyn Read + Send>>> {
                if digest == self.gone {
                    self.registry.write().unwrap().end_lease_number(1, "mirror");
                    return Ok(None);
                }
                Ok(self.inner.get(digest).map(|bytes| {
                    Box::new(std::io::Cursor::new(bytes.clone())) as Box<dyn Read + Send>
                }))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let small = layer(9, 10);
        let (digest, store) = image_with_layers(&[layer(1, 50_000), small.clone()]);
        let source: SourceRef = Arc::new(EndsOnRead {
            inner: store,
            gone: format!("sha256:{}", sha256_hex(&small)),
            registry: Arc::clone(&registry),
        });
        let result = fetch_for_function_cancellable(
            k(1, 1),
            &digest,
            &[source],
            dir.path(),
            lim(u64::MAX),
            &registry,
            &|| LiveRead::Live,
            &AtomicBool::new(false),
        );
        assert!(result.is_err());
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "a lease that ended left files on disk"
        );
        assert_eq!(registry.read().unwrap().downloading_bytes(), 0);
    }

    /// IL29: an image that cannot fit gives no kept set back: nothing is freed that the download
    /// would not use. Without the fix the kept set of another lease is emptied on every try.
    #[test]
    fn il29_an_image_that_cannot_fit_gives_no_kept_set_back() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let go = |key: LeaseKey, digest: &str, store: HashMap<String, Vec<u8>>, disk: u64| {
            fetch_for_function_cancellable(
                key,
                digest,
                &[src(store)],
                dir.path(),
                lim(disk),
                &registry,
                &|| LiveRead::Live,
                &AtomicBool::new(false),
            )
            .map(|_| ())
        };
        let small = layer(9, 10);
        let (first, mut first_store) = image_with_layers(&[layer(1, 30_000), small.clone()]);
        first_store.remove(&format!("sha256:{}", sha256_hex(&small)));
        assert!(go(k(1, 1), &first, first_store, 100_000).is_err());
        let kept_before = registry.read().unwrap().kept_leases();
        assert_eq!(kept_before, 1, "the first try keeps its blobs");
        let (huge, huge_store) = image_with_layers(&[layer(2, 120_000)]);
        assert!(go(k(2, 2), &huge, huge_store, 100_000).is_err());
        assert_eq!(
            registry.read().unwrap().kept_leases(),
            kept_before,
            "an image that cannot fit emptied another lease's kept set"
        );
    }

    /// IL29: the oldest idle kept set is given back when that is enough for a download to fit, and
    /// an honest tenant is then admitted.
    #[test]
    fn il29_the_oldest_kept_set_goes_first_and_only_as_far_as_needed() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let go = |key: LeaseKey, digest: &str, store: HashMap<String, Vec<u8>>| {
            fetch_for_function_cancellable(
                key,
                digest,
                &[src(store)],
                dir.path(),
                lim(100_000),
                &registry,
                &|| LiveRead::Live,
                &AtomicBool::new(false),
            )
            .map(|_| ())
        };
        for tenant in 1..=4u8 {
            let small = layer(90 + tenant, 10);
            let (digest, mut store) = image_with_layers(&[layer(tenant, 22_000), small.clone()]);
            store.remove(&format!("sha256:{}", sha256_hex(&small)));
            assert!(go(k(tenant, tenant as u64), &digest, store).is_err());
        }
        let (digest, store) = image_with_layers(&[layer(50, 30_000)]);
        go(k(9, 99), &digest, store)
            .expect("an honest tenant is admitted after the oldest kept set goes");
        assert_eq!(
            registry.read().unwrap().kept_leases(),
            3,
            "only the oldest kept set was given back"
        );
    }
}

#[cfg(test)]
mod unpacked_room_tests {
    use super::layer_deploy_tests::tar_file;
    use super::lease_image_tests::{image_with_layers, key, sha256_hex, src};
    use super::*;
    use crate::lease_layers::canonical_manifest;
    use std::collections::HashMap;
    use std::io::Write;

    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;

    #[test]
    fn the_default_unpacked_cap_is_ten_gib() {
        assert_eq!(DEFAULT_UNPACKED_CAP_BYTES, 10 * GIB);
        assert_eq!(ImageLimits::default().unpacked_bytes, 10 * GIB);
        assert_eq!(ImageLimits::default().disk_floor_bytes, NO_DISK_FLOOR);
    }

    #[test]
    fn the_folder_takes_a_download_with_room_for_its_compressed_bytes() {
        assert_eq!(download_room(10 * GIB, 100 * GIB, GIB, 0, GIB), Ok(()));
        assert!(matches!(
            download_room(10 * GIB, 100 * GIB, GIB, 9 * GIB, 2 * GIB),
            Err(LeaseRoomRefusal::Later(_))
        ));
    }

    #[test]
    fn a_download_that_can_never_fit_above_the_floor_is_final() {
        // IL38: the compressed bytes alone are more than the disk keeps above its floor.
        assert!(matches!(
            download_room(90 * GIB, 100 * GIB, 95 * GIB, 0, 6 * GIB),
            Err(LeaseRoomRefusal::Final(_))
        ));
    }

    #[test]
    fn docker_takes_the_exact_size_when_it_fits_above_the_floor_and_the_holds() {
        assert_eq!(
            docker_room(40 * GIB, 100 * GIB, 2 * GIB, GIB, 10 * GIB),
            Ok(())
        );
    }

    #[test]
    fn docker_is_later_when_the_holds_take_the_room() {
        // IL34/IL36: other pulls and downloads hold the room, so this image waits.
        assert!(matches!(
            docker_room(12 * GIB, 100 * GIB, 2 * GIB, 9 * GIB, 2 * GIB),
            Err(LeaseRoomRefusal::Later(_))
        ));
    }

    #[test]
    fn docker_is_final_when_the_image_is_larger_than_the_disk_keeps_above_its_floor() {
        // IL38: no hold can make this fit, so it is final rather than retried until the lease ends.
        assert!(matches!(
            docker_room(40 * GIB, 100 * GIB, 95 * GIB, 0, 6 * GIB),
            Err(LeaseRoomRefusal::Final(_))
        ));
    }

    #[test]
    fn the_free_space_of_a_folder_is_read_and_is_not_more_than_its_total() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (free, total) = filesystem_space(dir.path()).expect("statvfs");
        assert!(total > 0 && free <= total, "free {free} total {total}");
    }

    /// An image like `image_with_layers`, with its own config: two images of the test must not share
    /// a blob, or the kept set of one counts as in use by the other.
    fn image_with_config(
        layers: &[Vec<u8>],
        config_bytes: &[u8],
    ) -> (String, HashMap<String, Vec<u8>>) {
        let config_bytes = config_bytes.to_vec();
        let config = format!("sha256:{}", sha256_hex(&config_bytes));
        let digests: Vec<String> = layers
            .iter()
            .map(|bytes| format!("sha256:{}", sha256_hex(bytes)))
            .collect();
        let parsed: Vec<ImageDigest> = digests
            .iter()
            .map(|digest| ImageDigest::parse(digest).unwrap())
            .collect();
        let layer_refs: Vec<(&str, u64, &ImageDigest)> = layers
            .iter()
            .zip(&parsed)
            .map(|(bytes, digest)| {
                (
                    "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    bytes.len() as u64,
                    digest,
                )
            })
            .collect();
        let manifest = canonical_manifest(
            "application/vnd.docker.distribution.manifest.v2+json",
            (
                "application/vnd.docker.container.image.v1+json",
                config_bytes.len() as u64,
                &ImageDigest::parse(&config).unwrap(),
            ),
            &layer_refs,
        );
        let manifest_digest = format!("sha256:{}", sha256_hex(&manifest));
        let mut store = HashMap::new();
        store.insert(config, config_bytes);
        for (digest, bytes) in digests.iter().zip(layers) {
            store.insert(digest.clone(), bytes.clone());
        }
        store.insert(manifest_digest.clone(), manifest);
        (manifest_digest, store)
    }

    fn gz(bytes: &[u8]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    /// Bytes that do not compress: a layer of these is as big on disk as it is unpacked.
    fn noise(len: usize) -> Vec<u8> {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 56) as u8
            })
            .collect()
    }

    /// A layer whose one regular file holds `data`: unpacked, it is `data.len()` bytes.
    fn file_layer(data: &[u8]) -> Vec<u8> {
        let mut tar = tar_file(b"layer/file", data);
        tar.extend_from_slice(&[0u8; 1024]);
        gz(&tar)
    }

    fn limits(unpacked: u64, floor: u64) -> ImageLimits {
        ImageLimits {
            unpacked_bytes: unpacked,
            blob_bytes: 1 << 30,
            image_bytes: 1 << 32,
            disk_floor_bytes: floor,
            ..ImageLimits::default()
        }
    }

    fn lease(n: u64) -> LeaseKey {
        LeaseKey { lease: n, ..key() }
    }

    fn fetch(
        n: u64,
        digest: &str,
        store: HashMap<String, Vec<u8>>,
        dir: &Path,
        limits: ImageLimits,
        registry: &Arc<RwLock<LeaseLayers>>,
    ) -> Result<crate::function_tie::PullHold, FunctionFetch> {
        fetch_for_function(
            lease(n),
            digest,
            &[src(store)],
            dir,
            limits,
            registry,
            &|| LiveRead::Live,
        )
    }

    fn held(registry: &Arc<RwLock<LeaseLayers>>) -> u64 {
        registry.read().unwrap().docker_held()
    }

    #[test]
    fn an_image_holds_its_exact_size_on_docker_disk_until_its_hold_drops() {
        // IL36: a 1 MiB image holds about 1 MiB on Docker's disk, not the whole room or the setting.
        let dir = tempfile::tempdir().unwrap();
        let (digest, store) = image_with_layers(&[file_layer(&vec![0u8; MIB as usize])]);
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let hold = fetch(
            1,
            &digest,
            store,
            dir.path(),
            limits(64 * MIB, 0),
            &registry,
        )
        .expect("the image fits");
        let during = held(&registry);
        assert!((MIB..2 * MIB).contains(&during), "held {during}");
        drop(hold);
        assert_eq!(
            held(&registry),
            0,
            "the hold gives its bytes back when the pull ends"
        );
    }

    #[test]
    fn a_second_image_waits_while_the_first_pulls_and_fits_when_it_ends() {
        // IL34: the first image's hold lives through its pull, so the second sees the room taken.
        let _disk = TestDisk::new();
        let dir = tempfile::tempdir().unwrap();
        let (digest, store) = image_with_layers(&[file_layer(&vec![0u8; MIB as usize])]);
        let (free, _) = filesystem_space(dir.path()).unwrap();
        // The room above the floor holds one image's need with a little to spare, and no more.
        let floor = free.saturating_sub(MIB + 256 * 1024);
        let mut layers = LeaseLayers::new();
        layers.set_docker_root(dir.path().to_path_buf(), floor);
        let registry = Arc::new(RwLock::new(layers));
        let first = fetch(
            1,
            &digest,
            store.clone(),
            dir.path(),
            limits(64 * MIB, floor),
            &registry,
        )
        .expect("the first image fits");
        let second = fetch(
            2,
            &digest,
            store.clone(),
            dir.path(),
            limits(64 * MIB, floor),
            &registry,
        );
        assert!(
            matches!(second, Err(FunctionFetch::NotYet)),
            "the second waits while the first pull holds the room, got {second:?}"
        );
        drop(first);
        fetch(
            2,
            &digest,
            store,
            dir.path(),
            limits(64 * MIB, floor),
            &registry,
        )
        .expect("the second fits once the first pull has ended");
    }

    #[test]
    fn a_layer_whose_compressed_bytes_can_never_fit_is_refused_for_good() {
        // IL38: the layer is larger than the disk keeps above its floor, so it is not retried.
        let dir = tempfile::tempdir().unwrap();
        let (digest, store) = image_with_layers(&[file_layer(&noise(MIB as usize))]);
        let (_, total) = filesystem_space(dir.path()).unwrap();
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        let result = fetch(
            1,
            &digest,
            store,
            dir.path(),
            limits(64 * MIB, total - MIB / 2),
            &registry,
        );
        assert!(
            matches!(result, Err(FunctionFetch::Refused(_))),
            "a layer that can never fit is final, got {result:?}"
        );
    }

    #[test]
    fn a_room_refusal_says_why_when_ordinary_pulls_hold_the_room() {
        assert_eq!(later_room_reason("short".to_string(), 0), "short");
        let text = later_room_reason("short".to_string(), 10);
        assert!(
            text.contains("ordinary image pulls") && text.contains("tried again when they end"),
            "{text}"
        );
    }

    #[test]
    fn a_shortfall_counts_the_part_below_the_floor() {
        // IL43: free below the floor, the missing part is part of what must be freed.
        assert_eq!(room_shortfall(100, 1_000, 0, 50), 950);
        // Above the floor, the same formula as before.
        assert_eq!(room_shortfall(1_010, 1_000, 3, 5), 0);
        assert_eq!(room_shortfall(1_010, 1_000, 3, 20), 13);
    }

    #[test]
    fn docker_room_is_read_from_docker_root_not_the_layer_folder() {
        // IL35: the room is read on Docker's disk. A root that cannot be read stops the fetch
        // (retry), so the layer folder's disk is never used in its place.
        let dir = tempfile::tempdir().unwrap();
        let (digest, store) = image_with_layers(&[file_layer(&vec![0u8; MIB as usize])]);
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        registry
            .write()
            .unwrap()
            .set_docker_root(PathBuf::from("/nonexistent/openinfra-docker-root"), 0);
        let result = fetch(
            1,
            &digest,
            store,
            dir.path(),
            limits(64 * MIB, 0),
            &registry,
        );
        assert!(
            matches!(result, Err(FunctionFetch::NotYet)),
            "an unreadable Docker root is a retry, got {result:?}"
        );
    }

    #[test]
    fn idle_blobs_are_given_back_for_docker_room_on_the_same_disk() {
        // IL37: the first image's download is refused for the room on Docker's disk, a retry, so
        // its blobs are kept and idle. The second image needs that room: the idle blobs are given
        // back, on the same disk, and it fits.
        let _disk = TestDisk::new();
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let (first_digest, first_store) =
            image_with_config(&[file_layer(&noise(8 * MIB as usize))], b"first");
        let (free0, _) = filesystem_space(dir.path()).unwrap();
        registry
            .write()
            .unwrap()
            .set_docker_root(dir.path().to_path_buf(), free0.saturating_sub(12 * MIB));
        // The folder takes the 8 MiB download, but Docker's room (12 MiB) is less than the 16 MiB
        // the image needs once unpacked: a retry, with its blobs kept.
        let first = fetch(
            1,
            &first_digest,
            first_store,
            dir.path(),
            limits(64 * MIB, free0.saturating_sub(12 * MIB)),
            &registry,
        );
        assert!(matches!(first, Err(FunctionFetch::NotYet)), "got {first:?}");
        assert!(
            registry.read().unwrap().kept_leases() > 0,
            "the retry keeps its blobs"
        );
        // The second image needs about 1 MiB; the room above the floor is a little short of that.
        let (free, _) = filesystem_space(dir.path()).unwrap();
        let (second_digest, second_store) =
            image_with_layers(&[file_layer(&vec![0u8; MIB as usize])]);
        let floor = free.saturating_sub(MIB - 64 * 1024);
        registry
            .write()
            .unwrap()
            .set_docker_root(dir.path().to_path_buf(), floor);
        let second = fetch(
            2,
            &second_digest,
            second_store,
            dir.path(),
            limits(64 * MIB, floor),
            &registry,
        );
        assert!(
            second.is_ok(),
            "the idle blobs make the room, got {second:?}"
        );
    }

    #[test]
    fn a_second_try_after_a_failed_pull_takes_the_room_again() {
        // IL34: the image was accepted by the first try; its pull failed, so the hold ended. The second
        // try must take the room on Docker's disk again, not pass through with none.
        let dir = tempfile::tempdir().unwrap();
        let (digest, store) = image_with_config(&[file_layer(&vec![0u8; MIB as usize])], b"retry");
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let first = fetch(
            1,
            &digest,
            store.clone(),
            dir.path(),
            limits(64 * MIB, 0),
            &registry,
        )
        .expect("the first try fits");
        let need = held(&registry);
        assert!(need >= MIB, "the first try holds its room, held {need}");
        drop(first);
        assert_eq!(held(&registry), 0, "the failed pull gives its room back");
        let second = fetch(
            1,
            &digest,
            store,
            dir.path(),
            limits(64 * MIB, 0),
            &registry,
        )
        .expect("the second try");
        assert_eq!(held(&registry), need, "the second try holds its room again");
        drop(second);
        assert_eq!(held(&registry), 0);
    }

    #[test]
    fn a_lease_that_ends_during_its_pull_leaves_no_blob_on_disk() {
        // IL41: the lease ends while Docker pulls. When the pull ends, the blobs no lease covers go.
        let dir = tempfile::tempdir().unwrap();
        let (digest, store) = image_with_config(&[file_layer(&vec![0u8; MIB as usize])], b"ended");
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let hold = fetch(
            1,
            &digest,
            store,
            dir.path(),
            limits(64 * MIB, 0),
            &registry,
        )
        .expect("the image fits");
        assert!(std::fs::read_dir(dir.path()).unwrap().count() > 0);
        registry.write().unwrap().end_lease_number(1, "mirror");
        drop(hold);
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "the blobs of the ended lease are removed when its pull ends"
        );
    }

    #[test]
    fn the_idle_sets_are_given_back_before_a_download_is_refused_for_the_folder() {
        // IL37 (rest): the 8 MiB idle set of another lease goes before a 2 MiB download is refused
        // for want of room in the folder. The second image then gets through.
        let _disk = TestDisk::new();
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RwLock::new(docker_layers(dir.path())));
        let (first_digest, first_store) =
            image_with_config(&[file_layer(&noise(8 * MIB as usize))], b"idle-first");
        let (free0, _) = filesystem_space(dir.path()).unwrap();
        registry
            .write()
            .unwrap()
            .set_docker_root(dir.path().to_path_buf(), free0.saturating_sub(12 * MIB));
        let first = fetch(
            1,
            &first_digest,
            first_store,
            dir.path(),
            limits(64 * MIB, free0.saturating_sub(12 * MIB)),
            &registry,
        );
        assert!(matches!(first, Err(FunctionFetch::NotYet)), "got {first:?}");
        let (free, _) = filesystem_space(dir.path()).unwrap();
        let (second_digest, second_store) =
            image_with_config(&[file_layer(&noise(2 * MIB as usize))], b"idle-second");
        let floor = free.saturating_sub(MIB);
        registry
            .write()
            .unwrap()
            .set_docker_root(dir.path().to_path_buf(), floor);
        let second = fetch(
            2,
            &second_digest,
            second_store,
            dir.path(),
            limits(64 * MIB, floor),
            &registry,
        );
        assert!(
            second.is_ok(),
            "the idle set makes the room in the folder, got {second:?}"
        );
    }

    #[test]
    fn docker_room_takes_docker_disks_own_floor_not_the_folders() {
        // IL42: the floor of Docker's disk is its own. Here it keeps more than the disk has, so the
        // image can never fit there, although the folder's floor is 0.
        let dir = tempfile::tempdir().unwrap();
        let (_, total) = filesystem_space(dir.path()).unwrap();
        let (digest, store) = image_with_config(&[file_layer(&vec![0u8; MIB as usize])], b"floor");
        let registry = Arc::new(RwLock::new(LeaseLayers::new()));
        registry
            .write()
            .unwrap()
            .set_docker_root(dir.path().to_path_buf(), total.saturating_sub(1024));
        let result = fetch(
            1,
            &digest,
            store,
            dir.path(),
            limits(64 * MIB, 0),
            &registry,
        );
        assert!(
            matches!(result, Err(FunctionFetch::Refused(_))),
            "Docker's own floor makes it final, got {result:?}"
        );
    }

    #[test]
    fn filesystem_space_of_a_folder_is_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (free, total) = filesystem_space(dir.path()).expect("statvfs");
        assert!(total > 0 && free <= total, "free {free} total {total}");
    }
}
