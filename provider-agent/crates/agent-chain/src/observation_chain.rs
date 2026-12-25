//! The Agent's durable batch writer for tenant observation (ADR-053 Amendment 4).
//!
//! Off by default: a writer built with `enabled: false` writes nothing and returns
//! [`ChainError::Disabled`]. When enabled, each batch is written in this order:
//!
//! 1. Seal the batch, linked to the stream's last batch (`previous_digest`).
//! 2. Persist the sealed bytes in a pending file (write-ahead), atomically.
//! 3. Put the object in the store under its name.
//! 4. Advance the chain state (last sequence and link), atomically, then remove
//!    the pending file.
//!
//! A restart at any point resumes from the files. If it stops after step 2, the
//! pending bytes are put again: the name is the same and the bytes are identical,
//! so the store accepts the re-put and the chain cannot fork. If it stops after
//! step 3, the same happens, and step 4 is applied. A batch's sequence must
//! follow the stream's last sequence exactly, so the writer never skips a range
//! silently: a dropped range is a gap record inside a batch, or the write is refused.
//! The state file is created explicitly, and a missing state file is an error, so
//! a lost state never restarts a stream at zero.
//!
//! The on-disk sealed form is the fixed layout in the Go reader
//! (`control-plane/internal/observationbatch/sealedfile.go`): magic `OISB`, version
//! 1, lease, stream (0 stdout, 1 stderr, 2 metrics), first and last sequence, the
//! envelope and the signature with 32-bit lengths, and the digest.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::observation_positions::{
    advance, has_unstamped, load as load_positions_file, save_before_seal, Positions,
};
use agent_core::composite::CompositeKeyPair;
use agent_core::observation::{GapRecord, LineStamp, Record, Stream};
use thiserror::Error;

use crate::hybridkem::PublicKey;
use crate::observation_head::{
    encode_head, head_due, head_object_name, seal_head, Anchor, Covered,
};
use crate::observation_seal::{
    batch_link, check_sealed, seal_batch_linked, BatchHeader, Predecessor, SealError, SealedBatch,
    Segment, NO_PREVIOUS_LINK,
};

const MAGIC: &[u8] = b"OISB";
const SEALED_VERSION: u8 = 2;
const STATE_FILE: &str = "chain.json";
/// The lock a writer holds while it is open: one writer per stream folder (SG41).
const LOCK_FILE: &str = "writer.lock";
const PENDING_FILE: &str = "pending.sealed";

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("the observation writer is disabled")]
    Disabled,
    #[error("no chain state for this stream: create it explicitly; a missing state never restarts a stream at zero")]
    NoState,
    #[error("a chain state already exists for this stream")]
    StateExists,
    #[error("the batch does not belong to this stream: {0}")]
    Mismatch(&'static str),
    #[error("the batch starts at sequence {got}, the stream expects {expected}")]
    Gap { expected: u64, got: u64 },
    #[error("object {0} already exists with different bytes: refusing a fork")]
    Conflict(String),
    #[error("store: {0}")]
    Store(String),
    #[error("malformed sealed batch: {0}")]
    Malformed(&'static str),
    #[error("seal: {0}")]
    Seal(#[from] SealError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("state: {0}")]
    State(#[from] serde_json::Error),
    #[error("the random source failed, so no segment id can be chosen: {0}")]
    Random(String),
}

/// Where sealed batches are put. A put of identical bytes under an existing name
/// succeeds (this is what makes recovery idempotent); different bytes are a conflict.
pub trait BatchStore {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), ChainError>;
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, ChainError>;
}

impl<T: BatchStore + ?Sized> BatchStore for std::sync::Arc<T> {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), ChainError> {
        (**self).put(name, bytes)
    }
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, ChainError> {
        (**self).get(name)
    }
}

/// The object name of a batch: lease, stream, segment and first sequence, so the segment
/// is in the name (SG9) and a segment's batches sit under one folder. The sequence has 20
/// digits. The Go reader lists the lease and stream prefix and sorts what it decodes.
pub fn object_name(
    lease_id: u64,
    stream: Stream,
    segment: &[u8; 16],
    first_sequence: u64,
) -> String {
    format!(
        "observation/{lease_id}/{}/{}/{first_sequence:020}.sealed",
        stream.as_str(),
        hex::encode(segment)
    )
}

fn stream_byte(stream: Stream) -> u8 {
    match stream {
        Stream::Stdout => 0,
        Stream::Stderr => 1,
        Stream::Metrics => 2,
    }
}

fn stream_from_byte(byte: u8) -> Result<Stream, ChainError> {
    match byte {
        0 => Ok(Stream::Stdout),
        1 => Ok(Stream::Stderr),
        2 => Ok(Stream::Metrics),
        _ => Err(ChainError::Malformed("unknown stream")),
    }
}

/// Encodes a sealed batch in the fixed layout the Go reader parses.
pub fn encode_sealed(sealed: &SealedBatch) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        4 + 1
            + 8
            + 1
            + 8
            + 8
            + 16
            + 1
            + 16
            + 32
            + 4
            + sealed.envelope.len()
            + 32
            + 4
            + sealed.signature.len(),
    );
    out.extend_from_slice(MAGIC);
    out.push(SEALED_VERSION);
    out.extend_from_slice(&sealed.header.lease_id.to_le_bytes());
    out.push(stream_byte(sealed.header.stream));
    out.extend_from_slice(&sealed.header.first_sequence.to_le_bytes());
    out.extend_from_slice(&sealed.header.last_sequence.to_le_bytes());
    out.extend_from_slice(&sealed.header.segment.id);
    match sealed.header.segment.predecessor {
        Some(predecessor) => {
            out.push(1);
            out.extend_from_slice(&predecessor.segment);
            out.extend_from_slice(&predecessor.head);
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 16]);
            out.extend_from_slice(&[0u8; 32]);
        }
    }
    out.extend_from_slice(&(sealed.envelope.len() as u32).to_le_bytes());
    out.extend_from_slice(&sealed.envelope);
    out.extend_from_slice(&sealed.digest);
    out.extend_from_slice(&(sealed.signature.len() as u32).to_le_bytes());
    out.extend_from_slice(&sealed.signature);
    out
}

/// Decodes the fixed layout, refusing any other version, any overrun, and trailing bytes.
pub fn decode_sealed(bytes: &[u8]) -> Result<SealedBatch, ChainError> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<&[u8], ChainError> {
        let end = at
            .checked_add(n)
            .filter(|end| *end <= bytes.len())
            .ok_or(ChainError::Malformed("truncated"))?;
        let slice = &bytes[at..end];
        at = end;
        Ok(slice)
    };
    if take(4)? != MAGIC {
        return Err(ChainError::Malformed("bad magic"));
    }
    if take(1)?[0] != SEALED_VERSION {
        return Err(ChainError::Malformed("unsupported version"));
    }
    let lease_id = u64::from_le_bytes(take(8)?.try_into().unwrap());
    let stream = stream_from_byte(take(1)?[0])?;
    let first_sequence = u64::from_le_bytes(take(8)?.try_into().unwrap());
    let last_sequence = u64::from_le_bytes(take(8)?.try_into().unwrap());
    let segment_id: [u8; 16] = take(16)?.try_into().unwrap();
    let flag = take(1)?[0];
    let predecessor_segment: [u8; 16] = take(16)?.try_into().unwrap();
    let predecessor_head: [u8; 32] = take(32)?.try_into().unwrap();
    let predecessor = match flag {
        0 => {
            if predecessor_segment != [0u8; 16] || predecessor_head != [0u8; 32] {
                return Err(ChainError::Malformed(
                    "predecessor bytes without a predecessor",
                ));
            }
            None
        }
        1 => Some(Predecessor {
            segment: predecessor_segment,
            head: predecessor_head,
        }),
        _ => return Err(ChainError::Malformed("predecessor flag")),
    };
    let envelope_len = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
    let envelope = take(envelope_len)?.to_vec();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(take(32)?);
    let signature_len = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
    let signature = take(signature_len)?.to_vec();
    if at != bytes.len() {
        return Err(ChainError::Malformed("trailing bytes"));
    }
    Ok(SealedBatch {
        header: BatchHeader {
            lease_id,
            stream,
            first_sequence,
            last_sequence,
            segment: Segment {
                id: segment_id,
                predecessor,
            },
        },
        envelope,
        digest,
        signature,
    })
}

/// A fake or local store for tests and for wiring before the storage client is in place.
#[derive(Default)]
pub struct MemoryStore {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    fail_next_put: Mutex<bool>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// The next put fails once, as a crash or a dropped connection would.
    pub fn fail_next_put(&self) {
        *self.fail_next_put.lock().unwrap() = true;
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.objects.lock().unwrap().keys().cloned().collect();
        names.sort();
        names
    }
}

impl BatchStore for MemoryStore {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), ChainError> {
        {
            let mut fail = self.fail_next_put.lock().unwrap();
            if *fail {
                *fail = false;
                return Err(ChainError::Store("injected failure".into()));
            }
        }
        let mut objects = self.objects.lock().unwrap();
        match objects.get(name) {
            Some(existing) if existing.as_slice() == bytes => Ok(()),
            Some(_) => Err(ChainError::Conflict(name.to_string())),
            None => {
                objects.insert(name.to_string(), bytes.to_vec());
                Ok(())
            }
        }
    }

    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, ChainError> {
        Ok(self.objects.lock().unwrap().get(name).cloned())
    }
}

/// The durable state of one stream's chain.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ChainState {
    lease_id: u64,
    stream: Stream,
    started: bool,
    last_sequence: u64,
    last_link: [u8; 32],
    /// The segment of the last recorded batch (OW1b). Set when a batch is recorded, from the
    /// batch itself, so a segment that recorded nothing is never named as a predecessor.
    segment: Option<[u8; 16]>,
}

impl ChainState {
    fn next_sequence(&self) -> u64 {
        if self.started {
            self.last_sequence + 1
        } else {
            0
        }
    }

    fn link(&self) -> [u8; 32] {
        if self.started {
            self.last_link
        } else {
            NO_PREVIOUS_LINK
        }
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "lease_id": self.lease_id,
            "stream": self.stream.as_str(),
            "started": self.started,
            "last_sequence": self.last_sequence,
            "last_link_hex": hex::encode(self.last_link),
            "segment_hex": self.segment.map(hex::encode),
        })
    }

    fn from_json(value: &serde_json::Value) -> Result<Self, ChainError> {
        let stream = match value["stream"].as_str() {
            Some("stdout") => Stream::Stdout,
            Some("stderr") => Stream::Stderr,
            Some("metrics") => Stream::Metrics,
            _ => return Err(ChainError::Malformed("state stream")),
        };
        let link = hex::decode(value["last_link_hex"].as_str().unwrap_or_default())
            .map_err(|_| ChainError::Malformed("state link"))?;
        let last_link: [u8; 32] = link
            .try_into()
            .map_err(|_| ChainError::Malformed("state link length"))?;
        let segment = match value["segment_hex"].as_str() {
            None => None,
            Some(text) => {
                let bytes =
                    hex::decode(text).map_err(|_| ChainError::Malformed("state segment"))?;
                Some(
                    <[u8; 16]>::try_from(bytes)
                        .map_err(|_| ChainError::Malformed("state segment length"))?,
                )
            }
        };
        Ok(Self {
            segment,
            lease_id: value["lease_id"]
                .as_u64()
                .ok_or(ChainError::Malformed("state lease"))?,
            stream,
            started: value["started"]
                .as_bool()
                .ok_or(ChainError::Malformed("state started"))?,
            last_sequence: value["last_sequence"]
                .as_u64()
                .ok_or(ChainError::Malformed("state sequence"))?,
            last_link,
        })
    }
}

/// Writes a file atomically: a temporary file in the same directory, synced, then renamed.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ChainError> {
    let dir = path
        .parent()
        .ok_or(ChainError::Malformed("no parent directory"))?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().unwrap().to_string_lossy()
    ));
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Creates the chain state for a stream, explicitly. Refuses an existing state.
pub fn create_stream(dir: &Path, lease_id: u64, stream: Stream) -> Result<(), ChainError> {
    fs::create_dir_all(dir)?;
    let path = dir.join(STATE_FILE);
    if path.exists() {
        return Err(ChainError::StateExists);
    }
    let state = ChainState {
        lease_id,
        stream,
        started: false,
        last_sequence: 0,
        last_link: NO_PREVIOUS_LINK,
        segment: None,
    };
    write_atomic(&path, state.to_json().to_string().as_bytes())
}

/// What one written batch left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenBatch {
    pub name: String,
    pub first_sequence: u64,
    pub last_sequence: u64,
    /// The link the next batch of this stream carries.
    pub link: [u8; 32],
}

/// The Agent's batch writer for one stream.
pub struct BatchWriter<S: BatchStore> {
    lock: StreamLock,
    store: S,
    dir: PathBuf,
    enabled: bool,
    recipient: PublicKey,
    genesis: [u8; 32],
    signer: std::sync::Arc<CompositeKeyPair>,
    state: ChainState,
    /// Where each container's lines were last sealed (SG52). A container with no entry is unknown,
    /// and the restart declares a gap for it. Kept in step with the recorded state.
    positions: Positions,
    /// Whether the positions file was read for the recorded state (SG60). Unknown positions are not
    /// the same as none: a container absent from known positions never sealed a line.
    positions_known: bool,
    /// The segment this run writes in (OW1b), opened by the first batch of the run. Its
    /// predecessor is named by that first batch only: cleared once a batch of the segment is
    /// sealed into the pending file.
    run_segment: Option<Segment>,
    /// The finalized height of the last head written for the run's segment (SG4). Heads are
    /// paced by it; a run's first head is due at once.
    last_head_height: Option<u64>,
    /// Whether this run has published its start head: the one head a stream writes before any batch
    /// (SG18). Once per run, so a restart loop writes one head per start and no more.
    start_head_written: bool,
    #[cfg(test)]
    fail_next_state_save: bool,
    #[cfg(test)]
    fixed_segment: Option<[u8; 16]>,
}

/// The folder lock a writer holds while it is open: an exclusive flock on the lock file (SG41). The
/// kernel releases it when the file closes, and when the process dies, so a crash leaves no lock
/// behind. The file stays on disk; only the lock counts.
struct StreamLock {
    file: fs::File,
}

/// Closing the file is not enough: a process this one is starting at that moment holds a copy of it
/// until it runs its own program, and the lock with it. Unlocking frees every copy.
impl Drop for StreamLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

impl<S: BatchStore> BatchWriter<S> {
    /// The sequence number the next record of this stream must carry: one past the last recorded.
    /// A session numbers its lines from here, so a container that starts later continues the
    /// stream instead of restarting it (SG52).
    pub fn next_sequence(&self) -> u64 {
        self.state.next_sequence()
    }

    /// Gives the store back and releases the folder lock, so the folder can be opened again.
    pub fn into_store(self) -> S {
        let BatchWriter { store, lock, .. } = self;
        drop(lock);
        store
    }

    /// Opens the stream's writer from its state directory, then finishes any batch
    /// that a crash left pending. Refuses a missing state.
    pub fn open(
        store: S,
        dir: PathBuf,
        enabled: bool,
        recipient: PublicKey,
        genesis: [u8; 32],
        signer: std::sync::Arc<CompositeKeyPair>,
    ) -> Result<Self, ChainError> {
        // SG41/SG43: the lock is taken before the state is read. A second writer on the same folder
        // would start its own segments at sequence 0, which a reader takes for a fork; reading the
        // state first lets a writer that closes in between leave this one with an old state.
        // The lock is released when this writer drops.
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(dir.join(LOCK_FILE))?;
        fs2::FileExt::try_lock_exclusive(&lock_file).map_err(|_| {
            ChainError::Store("the stream folder is already open for writing".to_string())
        })?;
        let path = dir.join(STATE_FILE);
        if !path.exists() {
            return Err(ChainError::NoState);
        }
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
        let state = ChainState::from_json(&value)?;
        let mut writer = Self {
            lock: StreamLock { file: lock_file },
            store,
            dir,
            enabled,
            recipient,
            genesis,
            signer,
            state,
            positions: Positions::new(),
            positions_known: false,
            run_segment: None,
            last_head_height: None,
            start_head_written: false,
            #[cfg(test)]
            fail_next_state_save: false,
            #[cfg(test)]
            fixed_segment: None,
        };
        if enabled {
            writer.recover()?;
        }
        writer.reload_positions();
        Ok(writer)
    }

    fn pending_path(&self) -> PathBuf {
        self.dir.join(PENDING_FILE)
    }

    /// The last sequence recorded, if any batch was recorded.
    pub fn recorded_last(&self) -> Option<u64> {
        self.state.started.then_some(self.state.last_sequence)
    }

    /// Whether the positions of the recorded state were read (SG60).
    pub fn positions_known(&self) -> bool {
        self.positions_known
    }

    /// The positions of the recorded state (SG52). Empty when unknown: then each container is
    /// unknown and its restart declares a gap.
    pub fn positions(&self) -> &Positions {
        &self.positions
    }

    /// Takes the positions from the file that matches the recorded state. Unknown is empty.
    fn reload_positions(&mut self) {
        match load_positions_file(&self.dir, self.recorded_last()) {
            Some(positions) => {
                self.positions = positions;
                self.positions_known = true;
            }
            None => {
                self.positions = Positions::new();
                self.positions_known = false;
            }
        }
    }

    /// Test only: the next segment this writer opens takes this id, so a test can name the
    /// object it will write.
    #[cfg(test)]
    pub(crate) fn fix_segment_for_test(&mut self, id: [u8; 16]) {
        self.fixed_segment = Some(id);
    }

    /// Writes `state` durably. The in-memory state changes only after this succeeds.
    fn save_state(&mut self, state: &ChainState) -> Result<(), ChainError> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_state_save) {
            return Err(ChainError::Store("injected state failure".into()));
        }
        write_atomic(
            &self.dir.join(STATE_FILE),
            state.to_json().to_string().as_bytes(),
        )
    }

    /// Finishes a pending batch: put its bytes (idempotent), advance the state, remove
    /// the pending file. A pending batch already reflected in the state is only removed.
    fn recover(&mut self) -> Result<(), ChainError> {
        let path = self.pending_path();
        if !path.exists() {
            return Ok(());
        }
        let sealed = decode_sealed(&fs::read(&path)?)?;
        check_sealed(&self.signer.public_key(), &sealed).map_err(|_| {
            ChainError::Mismatch("pending batch fails its own signature or digest check")
        })?;
        let header = sealed.header;
        if header.lease_id != self.state.lease_id || header.stream != self.state.stream {
            return Err(ChainError::Mismatch(
                "pending batch belongs to another stream",
            ));
        }
        let next = self.state.next_sequence();
        if header.first_sequence < next {
            fs::remove_file(&path)?;
            return Ok(());
        }
        if header.first_sequence > next {
            return Err(ChainError::Gap {
                expected: next,
                got: header.first_sequence,
            });
        }
        let name = object_name(
            header.lease_id,
            header.stream,
            &header.segment.id,
            header.first_sequence,
        );
        // The store refuses other bytes at a name it already holds (Conflict), so a chain
        // that diverged from the store is never forked over (OW1b).
        self.store.put(&name, &encode_sealed(&sealed))?;
        let advanced = ChainState {
            started: true,
            last_sequence: header.last_sequence,
            last_link: batch_link(&sealed),
            segment: Some(header.segment.id),
            ..self.state.clone()
        };
        self.save_state(&advanced)?;
        self.state = advanced;
        self.reload_positions();
        fs::remove_file(&path)?;
        Ok(())
    }

    /// Seals, stores and records one batch. The batch must start exactly where the
    /// stream left off (sequence 0 for a new stream).
    pub fn write(
        &mut self,
        header: BatchHeader,
        records: &[Record],
        gaps: &[GapRecord],
    ) -> Result<WrittenBatch, ChainError> {
        self.write_stamped(header, records, gaps, &[])
    }

    /// As [`BatchWriter::write`], with the Docker time of each record (SG52). `stamps` is empty or
    /// has one entry per record. The times are carried here for the position of the last sealed
    /// line; the sealed bytes do not change.
    pub fn write_stamped(
        &mut self,
        header: BatchHeader,
        records: &[Record],
        gaps: &[GapRecord],
        stamps: &[Option<LineStamp>],
    ) -> Result<WrittenBatch, ChainError> {
        debug_assert!(stamps.is_empty() || stamps.len() == records.len());
        if !self.enabled {
            return Err(ChainError::Disabled);
        }
        // A pending batch from an earlier failed put is finished with its own bytes
        // before anything new is sealed. Sealing over it would seal a range again.
        self.recover()?;
        if header.lease_id != self.state.lease_id || header.stream != self.state.stream {
            return Err(ChainError::Mismatch(
                "header is for another lease or stream",
            ));
        }
        let expected = self.state.next_sequence();
        if header.first_sequence != expected {
            return Err(ChainError::Gap {
                expected,
                got: header.first_sequence,
            });
        }
        // The batch belongs to this run's segment. The first batch of a run opens the segment
        // and names the segment it continues with that segment's last recorded head. Nothing is
        // named when no batch was recorded before, so an empty segment is never a predecessor.
        let segment = match self.run_segment {
            Some(segment) => segment,
            None => self.open_segment()?,
        };
        let header = BatchHeader { segment, ..header };
        let sealed = seal_batch_linked(
            &self.recipient,
            &self.genesis,
            &self.signer,
            header,
            &self.state.link(),
            records,
            gaps,
        )?;
        // The positions before and after this batch are on disk before its bytes, so a crash at any
        // point leaves a file that matches the recorded state (SG52).
        let after = advance(&self.positions, records, stamps);
        save_before_seal(
            &self.dir,
            self.recorded_last(),
            &self.positions,
            header.last_sequence,
            &after,
            has_unstamped(records, stamps),
        )?;
        write_atomic(&self.pending_path(), &encode_sealed(&sealed))?;
        // The predecessor is in the pending bytes now; later batches of the segment carry none.
        self.run_segment = Some(Segment {
            id: segment.id,
            predecessor: None,
        });
        self.recover()?;
        Ok(WrittenBatch {
            name: object_name(
                header.lease_id,
                header.stream,
                &header.segment.id,
                header.first_sequence,
            ),
            first_sequence: header.first_sequence,
            last_sequence: header.last_sequence,
            link: self.state.last_link,
        })
    }

    /// Chooses the segment this run writes in. The id comes from the OS random source, and a
    /// failed read opens nothing.
    fn open_segment(&mut self) -> Result<Segment, ChainError> {
        use rand::RngCore;
        let mut id = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut id)
            .map_err(|error| ChainError::Random(error.to_string()))?;
        #[cfg(test)]
        if let Some(fixed) = self.fixed_segment {
            id = fixed;
        }
        let predecessor = match (self.state.started, self.state.segment) {
            (true, Some(segment)) => Some(Predecessor {
                segment,
                head: self.state.last_link,
            }),
            _ => None,
        };
        let segment = Segment { id, predecessor };
        self.run_segment = Some(segment);
        Ok(segment)
    }

    /// Finishes the pending batch, if one is on disk, with its own bytes. Returns whether
    /// there was one. Nothing new is sealed here.
    pub fn finish_pending(&mut self) -> Result<bool, ChainError> {
        if !self.pending_path().exists() {
            return Ok(false);
        }
        self.recover()?;
        Ok(true)
    }

    /// Signs and stores a head for this run's segment (SG4) at the chain's finalized `height`,
    /// covering what is recorded. Nothing is written before the segment has a recorded batch,
    /// and nothing less than `HEAD_INTERVAL_BLOCKS` after the last head: `Ok(None)` then. A head
    /// that is not stored is not counted, so the next call tries again.
    pub fn write_head(
        &mut self,
        height: u64,
        block_hash: [u8; 32],
    ) -> Result<Option<String>, ChainError> {
        if !self.enabled {
            return Err(ChainError::Disabled);
        }
        // Before any batch, the run's start head covers nothing, so a silent stream is "started,
        // silent" and not "no head at all" (SG18). Once per run. After a batch, the heads cover the
        // recorded batches, as before.
        // The start head opens the run's segment, if no batch has; the first batch of the run then
        // writes into that segment, with no predecessor (nothing was recorded before it).
        let run = match self.run_segment {
            Some(run) => Some(run),
            None if !self.state.started && !self.start_head_written => Some(self.open_segment()?),
            None => None,
        };
        let (segment, covered) = match (run, self.state.segment) {
            (Some(run), Some(recorded)) if run.id == recorded && self.state.started => (
                run.id,
                Some(Covered {
                    last_sequence: self.state.last_sequence,
                    link: self.state.last_link,
                }),
            ),
            (Some(run), None) if !self.state.started && !self.start_head_written => (run.id, None),
            _ => return Ok(None),
        };
        if !head_due(self.last_head_height, height) {
            return Ok(None);
        }
        let head = seal_head(
            &self.signer,
            self.state.lease_id,
            self.state.stream,
            segment,
            covered,
            Anchor {
                height,
                genesis: self.genesis,
                block_hash,
            },
        )
        .map_err(|error| ChainError::Store(error.to_string()))?;
        let name = head_object_name(
            self.state.lease_id,
            self.state.stream,
            &segment,
            covered,
            height,
        );
        self.store.put(&name, &encode_head(&head))?;
        self.last_head_height = Some(height);
        if covered.is_none() {
            self.start_head_written = true;
        }
        Ok(Some(name))
    }

    /// The last recorded sequence and link, if any batch has been recorded.
    pub fn recorded(&self) -> Option<(u64, [u8; 32])> {
        self.state
            .started
            .then_some((self.state.last_sequence, self.state.last_link))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybridkem::{generate_keypair, PrivateKey};
    use crate::observation_seal::open_batch;
    use agent_core::composite::ParamSet;

    const GENESIS: [u8; 32] = [0x33; 32];
    const LEASE: u64 = 42;

    struct Fixture {
        dir: tempfile::TempDir,
        recipient: PublicKey,
        secret: PrivateKey,
        signer: CompositeKeyPair,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let (recipient, secret) = generate_keypair().unwrap();
        let signer = CompositeKeyPair::generate(ParamSet::Composite65).unwrap();
        Fixture {
            dir,
            recipient,
            secret,
            signer,
        }
    }

    fn header(first: u64, last: u64) -> BatchHeader {
        BatchHeader {
            lease_id: LEASE,
            stream: Stream::Stdout,
            first_sequence: first,
            last_sequence: last,
            segment: Segment::default(),
        }
    }

    fn record(sequence: u64) -> Record {
        Record {
            stream: Stream::Stdout,
            sequence,
            received_at_ms: 1_000 + sequence,
            payload: format!("line {sequence}").into_bytes(),
        }
    }

    fn open_writer(
        f: &Fixture,
        store: MemoryStore,
        enabled: bool,
    ) -> Result<BatchWriter<MemoryStore>, ChainError> {
        // A second key pair of the same shape stands in for the Agent's signer on reopen:
        // the writer must sign with the same key, so the test reuses the fixture's signer.
        let signer = std::sync::Arc::new(
            CompositeKeyPair::from_seed(ParamSet::Composite65, &f.signer.seed()).unwrap(),
        );
        BatchWriter::open(
            store,
            f.dir.path().to_path_buf(),
            enabled,
            f.recipient.clone(),
            GENESIS,
            signer,
        )
    }

    /// The one object of the lease's stdout stream whose first sequence is `first`. Its name
    /// holds the segment the writer chose, so a test finds it rather than computing it.
    fn name_at(store: &MemoryStore, first: u64) -> String {
        let suffix = format!("/{first:020}.sealed");
        let found: Vec<String> = store
            .names()
            .into_iter()
            .filter(|n| n.starts_with("observation/42/stdout/") && n.ends_with(&suffix))
            .collect();
        assert_eq!(found.len(), 1, "one object at sequence {first}: {found:?}");
        found.into_iter().next().unwrap()
    }

    fn stored(store: &MemoryStore, name: &str) -> SealedBatch {
        decode_sealed(&store.get(name).unwrap().unwrap()).unwrap()
    }

    /// SG41: a process that dies while it holds the folder lock releases it, so the next writer
    /// opens. The holder is a real child process, killed with the lock held.
    #[test]
    fn a_killed_holder_releases_the_folder_lock() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let lock_path = f.dir.path().join(LOCK_FILE);
        let mut holder = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "exec 9>'{}'; flock -x 9; exec sleep 60",
                lock_path.display()
            ))
            .spawn()
            .expect("spawn the lock holder");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while open_writer(&f, MemoryStore::new(), true).is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "the holder never took the lock"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        holder.kill().expect("kill the holder");
        holder.wait().expect("reap the holder");
        assert!(
            open_writer(&f, MemoryStore::new(), true).is_ok(),
            "a dead holder must not keep the folder locked"
        );
        assert!(
            lock_path.exists(),
            "the lock file stays; only the lock counts"
        );
    }

    #[test]
    fn a_second_writer_on_the_same_folder_is_refused_until_the_first_drops() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let first = open_writer(&f, MemoryStore::new(), true).unwrap();
        assert!(
            open_writer(&f, MemoryStore::new(), true).is_err(),
            "one writer per stream folder"
        );
        drop(first);
        assert!(open_writer(&f, MemoryStore::new(), true).is_ok());
    }

    #[test]
    fn a_writer_is_disabled_by_default_and_writes_nothing() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut writer = open_writer(&f, MemoryStore::new(), false).unwrap();
        assert!(matches!(
            writer.write(header(0, 0), &[record(0)], &[]),
            Err(ChainError::Disabled)
        ));
        assert!(!f.dir.path().join(PENDING_FILE).exists());
    }

    #[test]
    fn a_missing_state_is_refused_so_a_stream_never_restarts_at_zero() {
        let f = fixture();
        assert!(matches!(
            open_writer(&f, MemoryStore::new(), true),
            Err(ChainError::NoState)
        ));
    }

    #[test]
    fn two_batches_chain_and_each_opens_with_the_link_of_its_predecessor() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let store = MemoryStore::new();
        let mut writer = open_writer(&f, store, true).unwrap();
        let first = writer
            .write(header(0, 1), &[record(0), record(1)], &[])
            .unwrap();
        let second = writer.write(header(2, 2), &[record(2)], &[]).unwrap();
        assert_eq!(first.name, name_at(&writer.store, 0));
        assert_eq!(second.first_sequence, 2);

        let store = writer.into_store();
        let opened_first = open_batch(
            &f.secret,
            &GENESIS,
            &f.signer.public_key(),
            &stored(&store, &first.name),
        )
        .unwrap();
        assert_eq!(opened_first.previous_digest, NO_PREVIOUS_LINK);
        let opened_second = open_batch(
            &f.secret,
            &GENESIS,
            &f.signer.public_key(),
            &stored(&store, &second.name),
        )
        .unwrap();
        assert_eq!(opened_second.previous_digest, first.link);
    }

    #[test]
    fn a_crash_after_the_pending_write_is_finished_on_restart() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let store = MemoryStore::new();
        store.fail_next_put();
        let mut writer = open_writer(&f, store, true).unwrap();
        assert!(writer.write(header(0, 0), &[record(0)], &[]).is_err());
        assert!(
            f.dir.path().join(PENDING_FILE).exists(),
            "the sealed batch is persisted before the put"
        );
        assert!(writer.recorded().is_none());

        // Restart: a new writer finishes the pending batch.
        let store = writer.into_store();
        let mut restarted = open_writer(&f, store, true).unwrap();
        assert!(!f.dir.path().join(PENDING_FILE).exists());
        assert_eq!(restarted.recorded().map(|(seq, _)| seq), Some(0));
        assert_eq!(restarted.store.names(), vec![name_at(&restarted.store, 0)]);

        // The next batch continues from the recovered link.
        let next = restarted.write(header(1, 1), &[record(1)], &[]).unwrap();
        let opened = open_batch(
            &f.secret,
            &GENESIS,
            &f.signer.public_key(),
            &stored(&restarted.store, &next.name),
        )
        .unwrap();
        let recovered = stored(&restarted.store, &name_at(&restarted.store, 0));
        assert_eq!(opened.previous_digest, batch_link(&recovered));
    }

    #[test]
    fn a_new_write_finishes_the_pending_batch_and_never_seals_its_range_again() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let store = MemoryStore::new();
        store.fail_next_put();
        let mut writer = open_writer(&f, store, true).unwrap();
        assert!(writer.write(header(0, 0), &[record(0)], &[]).is_err());
        let pending_before = fs::read(f.dir.path().join(PENDING_FILE)).unwrap();

        // A different batch for the same range must not replace the pending bytes.
        let retry = writer.write(header(0, 0), &[record(9)], &[]);
        assert!(
            matches!(retry, Err(ChainError::Gap { .. })),
            "the range was already attempted, so it is not sealed again"
        );
        assert!(!f.dir.path().join(PENDING_FILE).exists());
        assert_eq!(writer.recorded().map(|(seq, _)| seq), Some(0));
        assert_eq!(writer.store.names(), vec![name_at(&writer.store, 0)]);
        assert_eq!(
            encode_sealed(&stored(&writer.store, &name_at(&writer.store, 0))),
            pending_before,
            "the stored bytes are the pending batch's own bytes"
        );
    }

    #[test]
    fn an_altered_pending_file_is_refused_at_restart_before_anything_is_put() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let store = MemoryStore::new();
        store.fail_next_put();
        let mut writer = open_writer(&f, store, true).unwrap();
        assert!(writer.write(header(0, 0), &[record(0)], &[]).is_err());

        let path = f.dir.path().join(PENDING_FILE);
        let mut bytes = fs::read(&path).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0x01;
        fs::write(&path, &bytes).unwrap();

        let store = writer.into_store();
        assert!(
            open_writer(&f, store, true).is_err(),
            "an altered pending batch is refused at once"
        );
    }

    #[test]
    fn a_crash_after_the_put_and_before_the_state_is_recorded_does_not_fork() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut writer = open_writer(&f, MemoryStore::new(), true).unwrap();
        writer.fail_next_state_save = true;
        assert!(writer.write(header(0, 0), &[record(0)], &[]).is_err());
        // The object is stored, but the state still says nothing was recorded.
        assert_eq!(writer.store.names().len(), 1);
        assert!(writer.recorded().is_none());

        // Restart: the same bytes are put again (accepted, identical), and the state advances.
        let mut restarted = open_writer(&f, writer.into_store(), true).unwrap();
        assert_eq!(
            restarted.store.names().len(),
            1,
            "no second object: the re-put is identical"
        );
        assert_eq!(restarted.recorded().map(|(seq, _)| seq), Some(0));
        let link0 = restarted.recorded().unwrap().1;
        let next = restarted.write(header(1, 1), &[record(1)], &[]).unwrap();
        assert_eq!(next.first_sequence, 1);
        let opened = open_batch(
            &f.secret,
            &GENESIS,
            &f.signer.public_key(),
            &stored(&restarted.store, &next.name),
        )
        .unwrap();
        assert_eq!(opened.previous_digest, link0);
    }

    #[test]
    fn a_gap_in_sequence_is_refused_and_nothing_is_written() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut writer = open_writer(&f, MemoryStore::new(), true).unwrap();
        writer.write(header(0, 0), &[record(0)], &[]).unwrap();
        let before = writer.store.names();
        assert!(matches!(
            writer.write(header(5, 5), &[record(5)], &[]),
            Err(ChainError::Gap {
                expected: 1,
                got: 5
            })
        ));
        assert_eq!(writer.store.names(), before);
        assert!(!f.dir.path().join(PENDING_FILE).exists());
    }

    #[test]
    fn a_new_stream_must_start_at_sequence_zero() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut writer = open_writer(&f, MemoryStore::new(), true).unwrap();
        assert!(matches!(
            writer.write(header(3, 3), &[record(3)], &[]),
            Err(ChainError::Gap {
                expected: 0,
                got: 3
            })
        ));
    }

    #[test]
    fn an_object_with_different_bytes_is_a_refused_fork() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let segment = [0x5a; 16];
        let store = MemoryStore::new();
        store
            .put(
                &object_name(LEASE, Stream::Stdout, &segment, 0),
                b"someone else's bytes",
            )
            .unwrap();
        let mut writer = open_writer(&f, store, true).unwrap();
        writer.fix_segment_for_test(segment);
        assert!(matches!(
            writer.write(header(0, 0), &[record(0)], &[]),
            Err(ChainError::Conflict(_))
        ));
        assert!(
            writer.recorded().is_none(),
            "a conflict must not advance the chain"
        );
    }

    #[test]
    fn the_sealed_layout_round_trips_and_refuses_damage() {
        let f = fixture();
        let sealed = seal_batch_linked(
            &f.recipient,
            &GENESIS,
            &f.signer,
            header(0, 0),
            &NO_PREVIOUS_LINK,
            &[record(0)],
            &[],
        )
        .unwrap();
        let bytes = encode_sealed(&sealed);
        assert_eq!(decode_sealed(&bytes).unwrap(), sealed);
        assert!(decode_sealed(&bytes[..bytes.len() - 1]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_sealed(&trailing).is_err());
        let mut version = bytes.clone();
        version[4] = 9;
        assert!(decode_sealed(&version).is_err());
        // Version 1 is the layout before segments: refused.
        let mut v1 = bytes;
        v1[4] = 1;
        assert!(decode_sealed(&v1).is_err());
    }

    #[test]
    fn a_run_opens_one_segment_and_only_its_first_batch_names_a_predecessor() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut writer = open_writer(&f, MemoryStore::new(), true).unwrap();
        writer.write(header(0, 0), &[record(0)], &[]).unwrap();
        writer.write(header(1, 1), &[record(1)], &[]).unwrap();
        let first = stored(&writer.store, &name_at(&writer.store, 0));
        let second = stored(&writer.store, &name_at(&writer.store, 1));
        assert_eq!(first.header.segment.predecessor, None);
        assert_ne!(
            first.header.segment.id, [0u8; 16],
            "the id is random, not zero"
        );
        assert_eq!(
            second.header.segment,
            Segment {
                id: first.header.segment.id,
                predecessor: None,
            }
        );
    }

    #[test]
    fn a_restarted_run_opens_a_new_segment_that_names_the_last_recorded_head() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut run1 = open_writer(&f, MemoryStore::new(), true).unwrap();
        run1.write(header(0, 0), &[record(0)], &[]).unwrap();
        run1.write(header(1, 1), &[record(1)], &[]).unwrap();
        let last = stored(&run1.store, &name_at(&run1.store, 1));
        let first_segment = last.header.segment.id;
        let last_link = batch_link(&last);
        let store = run1.into_store();

        let mut run2 = open_writer(&f, store, true).unwrap();
        run2.write(header(2, 2), &[record(2)], &[]).unwrap();
        run2.write(header(3, 3), &[record(3)], &[]).unwrap();
        let opened = stored(&run2.store, &name_at(&run2.store, 2));
        let next = stored(&run2.store, &name_at(&run2.store, 3));
        assert_ne!(opened.header.segment.id, first_segment);
        assert_eq!(
            opened.header.segment.predecessor,
            Some(Predecessor {
                segment: first_segment,
                head: last_link,
            })
        );
        assert_eq!(
            next.header.segment,
            Segment {
                id: opened.header.segment.id,
                predecessor: None,
            }
        );
    }

    #[test]
    fn a_closed_writer_frees_its_folder_even_while_a_copy_of_the_lock_file_is_open() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let run1 = open_writer(&f, MemoryStore::new(), true).unwrap();
        // What a process holds between its start and its own program.
        let _copy = run1.lock.file.try_clone().unwrap();
        let store = run1.into_store();
        open_writer(&f, store, true).unwrap();
    }

    #[test]
    fn a_frozen_batch_keeps_its_segment_across_a_restart_and_the_next_run_names_it() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut run1 = open_writer(&f, MemoryStore::new(), true).unwrap();
        run1.write(header(0, 0), &[record(0)], &[]).unwrap();
        let first = stored(&run1.store, &name_at(&run1.store, 0));
        let first_segment = first.header.segment.id;
        let store = run1.into_store();

        // Run 2: the put of its first batch is refused, so the batch stays pending.
        store.fail_next_put();
        let mut run2 = open_writer(&f, store, true).unwrap();
        assert!(run2.write(header(1, 1), &[record(1)], &[]).is_err());
        assert!(f.dir.path().join(PENDING_FILE).exists());
        let store = run2.into_store();

        // Run 3: the pending batch is finished with its own bytes, in its own segment.
        let mut run3 = open_writer(&f, store, true).unwrap();
        assert!(!f.dir.path().join(PENDING_FILE).exists());
        let frozen = stored(&run3.store, &name_at(&run3.store, 1));
        assert_eq!(
            frozen.header.segment.predecessor,
            Some(Predecessor {
                segment: first_segment,
                head: batch_link(&first),
            })
        );
        let frozen_segment = frozen.header.segment.id;

        run3.write(header(2, 2), &[record(2)], &[]).unwrap();
        let after = stored(&run3.store, &name_at(&run3.store, 2));
        assert_ne!(after.header.segment.id, frozen_segment);
        assert_eq!(
            after.header.segment.predecessor,
            Some(Predecessor {
                segment: frozen_segment,
                head: batch_link(&frozen),
            })
        );
    }

    #[test]
    fn a_changed_segment_id_fails_the_check_before_anything_is_put() {
        let f = fixture();
        let sealed = seal_batch_linked(
            &f.recipient,
            &GENESIS,
            &f.signer,
            BatchHeader {
                segment: Segment {
                    id: [7; 16],
                    predecessor: None,
                },
                ..header(0, 0)
            },
            &NO_PREVIOUS_LINK,
            &[record(0)],
            &[],
        )
        .unwrap();
        let mut moved = sealed.clone();
        moved.header.segment.id[0] ^= 1;
        assert!(check_sealed(&f.signer.public_key(), &sealed).is_ok());
        assert!(check_sealed(&f.signer.public_key(), &moved).is_err());
    }

    #[test]
    fn a_stream_publishes_one_start_head_before_its_first_batch() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut writer = open_writer(&f, MemoryStore::new(), true).unwrap();
        // The start head covers nothing: a silent stream is "started, silent", not "no head" (SG18).
        let start = writer
            .write_head(1_000, [0xbb; 32])
            .unwrap()
            .expect("the start head, once per run");
        assert_eq!(
            start,
            crate::observation_head::head_object_name(
                LEASE,
                Stream::Stdout,
                &segment_of(&writer),
                None,
                1_000,
            )
        );
        let start_head =
            crate::observation_head::decode_head(&writer.store.get(&start).unwrap().unwrap())
                .unwrap();
        assert_eq!(start_head.covered, None);
        crate::observation_head::check_head(&f.signer.public_key(), &start_head).unwrap();
        assert_eq!(
            writer.write_head(2_000, [0xbb; 32]).unwrap(),
            None,
            "one start head per run, whatever the height"
        );
        writer.write(header(0, 0), &[record(0)], &[]).unwrap();
        let name = writer
            .write_head(3_000, [0xbb; 32])
            .unwrap()
            .expect("a head covering the recorded batch");
        assert_eq!(
            name,
            crate::observation_head::head_object_name(
                LEASE,
                Stream::Stdout,
                &segment_of(&writer),
                Some(crate::observation_head::Covered {
                    last_sequence: 0,
                    link: batch_link(&stored(&writer.store, &name_at(&writer.store, 0))),
                }),
                3_000,
            )
        );
        let bytes = writer.store.get(&name).unwrap().unwrap();
        let head = crate::observation_head::decode_head(&bytes).unwrap();
        crate::observation_head::check_head(&f.signer.public_key(), &head).unwrap();
    }

    #[test]
    fn an_idle_stream_writes_a_head_each_interval_of_finalized_blocks_and_each_covers_the_same_batch(
    ) {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut writer = open_writer(&f, MemoryStore::new(), true).unwrap();
        writer.write(header(0, 0), &[record(0)], &[]).unwrap();
        let first = writer.write_head(100, [0xbb; 32]).unwrap().unwrap();
        let interval = crate::observation_head::HEAD_INTERVAL_BLOCKS;
        assert_eq!(
            writer.write_head(100 + interval - 1, [0xbb; 32]).unwrap(),
            None,
            "not due before the interval of finalized blocks"
        );
        let second = writer
            .write_head(100 + interval, [0xbb; 32])
            .unwrap()
            .unwrap();
        assert_ne!(
            first, second,
            "each head has its own name, so none is overwritten"
        );
        let a = crate::observation_head::decode_head(&writer.store.get(&first).unwrap().unwrap())
            .unwrap();
        let b = crate::observation_head::decode_head(&writer.store.get(&second).unwrap().unwrap())
            .unwrap();
        assert_eq!(a.covered, b.covered, "no new batch, so the same cover");
        assert_eq!(b.height, 100 + interval);
    }

    #[test]
    fn a_head_is_never_a_batch_in_the_listing() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut writer = open_writer(&f, MemoryStore::new(), true).unwrap();
        writer.write(header(0, 0), &[record(0)], &[]).unwrap();
        writer.write_head(5_000, [0xbb; 32]).unwrap();
        let sealed: Vec<String> = writer
            .store
            .names()
            .into_iter()
            .filter(|n| n.ends_with(".sealed"))
            .collect();
        assert_eq!(
            sealed.len(),
            1,
            "only the batch is a .sealed object: {sealed:?}"
        );
    }

    #[test]
    fn a_disabled_writer_writes_no_head() {
        let f = fixture();
        create_stream(f.dir.path(), LEASE, Stream::Stdout).unwrap();
        let mut writer = open_writer(&f, MemoryStore::new(), false).unwrap();
        assert!(matches!(
            writer.write_head(1, [0xbb; 32]),
            Err(ChainError::Disabled)
        ));
        assert!(writer.store.names().is_empty());
    }

    /// The segment this writer's run writes in, once a batch has been recorded.
    fn segment_of(writer: &BatchWriter<MemoryStore>) -> [u8; 16] {
        writer
            .run_segment
            .expect("a batch opened the run's segment")
            .id
    }

    const GO_SEALED_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../control-plane/internal/observationbatch/testdata/sealed_rust_v2.bin"
    );

    /// Writes a sealed file the Go reader must parse back byte for byte:
    /// `cargo test -p agent-chain write_go_sealed_file -- --ignored`. Test keys only.
    #[test]
    #[ignore = "regenerates control-plane/internal/observationbatch/testdata"]
    fn write_go_sealed_file() {
        let recipient = PrivateKey::from_seed(&[0x11; 32]).unwrap().public_key();
        let signer = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x22; 64]).unwrap();
        let sealed = seal_batch_linked(
            &recipient,
            &GENESIS,
            &signer,
            header(0, 1),
            &NO_PREVIOUS_LINK,
            &[record(0), record(1)],
            &[],
        )
        .unwrap();
        fs::write(GO_SEALED_PATH, encode_sealed(&sealed)).unwrap();
    }

    const GO_STORAGE_DIR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../control-plane/pkg/tenantobjects/testdata/agent-written"
    );

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Writes the Agent's own output, as the objects the Agent would put, for the Go
    /// end-to-end test: `cargo test -p agent-chain write_go_storage_fixture -- --ignored`.
    /// Test keys only. The batches carry a declared gap, sequence 1, with 6 dropped bytes.
    #[test]
    #[ignore = "regenerates control-plane/pkg/tenantobjects/testdata/agent-written"]
    fn write_go_storage_fixture() {
        let out = std::path::PathBuf::from(GO_STORAGE_DIR);
        let _ = fs::remove_dir_all(&out);
        fs::create_dir_all(&out).unwrap();
        let dir = tempfile::tempdir().unwrap();
        create_stream(dir.path(), LEASE, Stream::Stdout).unwrap();
        let recipient = crate::hybridkem::PrivateKey::from_seed(&[0x11; 32])
            .unwrap()
            .public_key();
        let signer = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x22; 64]).unwrap();
        let signer_public = signer.public_key();
        let signer = std::sync::Arc::new(signer);
        let store = std::sync::Arc::new(MemoryStore::new());
        let mut writer = BatchWriter::open(
            std::sync::Arc::clone(&store),
            dir.path().to_path_buf(),
            true,
            recipient,
            GENESIS,
            signer,
        )
        .unwrap();
        let gap = GapRecord {
            stream: Stream::Stdout,
            first_sequence: 1,
            last_sequence: 1,
            dropped_records: 1,
            dropped_bytes: 6,
        };
        writer
            .write(header(0, 2), &[record(0), record(2)], &[gap])
            .unwrap();
        writer
            .write(header(3, 4), &[record(3), record(4)], &[])
            .unwrap();
        writer.write(header(5, 5), &[record(5)], &[]).unwrap();

        let mut objects = Vec::new();
        for name in store.names() {
            let file = name.replace('/', "_");
            fs::write(out.join(&file), store.get(&name).unwrap().unwrap()).unwrap();
            objects.push(serde_json::json!({ "name": name, "file": file }));
        }
        let keys = serde_json::json!({
            "genesis_hex": hex_of(&GENESIS),
            "recipient_seed_hex": hex_of(&[0x11; 32]),
            "signer_public_key_hex": hex_of(&signer_public),
            "lease_id": LEASE,
            "objects": objects,
        });
        fs::write(
            out.join("keys.json"),
            serde_json::to_string_pretty(&keys).unwrap(),
        )
        .unwrap();
    }
}
