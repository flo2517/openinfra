//! Streaming pipeline: walk -> record stream -> SealWriter -> chunk sink.

use agent_snapshot::archive::{archive_to, encode, ArchiveError, Entry, Kind};
use agent_snapshot::hash::content_root;
use agent_snapshot::seal::{ChunkInfo, ChunkSink, SealWriter, BLOCK_SIZE};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn scratch(tag: &str) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "agent-snapshot-stream-{}-{}-{}",
        tag,
        std::process::id(),
        n
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

#[derive(Default)]
struct Keep {
    chunks: Vec<(ChunkInfo, Vec<u8>)>,
}

impl ChunkSink for Keep {
    fn chunk(&mut self, info: ChunkInfo, ct: &[u8]) -> Result<(), ArchiveError> {
        self.chunks.push((info, ct.to_vec()));
        Ok(())
    }
}

/// Counts chunks and records the largest one, without keeping any bytes.
#[derive(Default)]
struct Count {
    n: usize,
    max_len: u64,
}

impl ChunkSink for Count {
    fn chunk(&mut self, info: ChunkInfo, _ct: &[u8]) -> Result<(), ArchiveError> {
        self.n += 1;
        self.max_len = self.max_len.max(info.len);
        Ok(())
    }
}

fn seal_bytes(data: &[u8]) -> agent_snapshot::seal::Summary {
    let mut sink = Keep::default();
    let mut sw = SealWriter::new(&[0x11; 32], [0x22; 32], [0x33; 32], &mut sink).unwrap();
    sw.write_all(data).unwrap();
    sw.finish().unwrap()
}

#[test]
fn one_sealed_block_matches_go_vector() {
    let block = vec_pattern(BLOCK_SIZE);
    let mut sink = Keep::default();
    let mut sw = SealWriter::new(&[0x11; 32], [0x22; 32], [0x33; 32], &mut sink).unwrap();
    sw.write_all(&block).unwrap();
    sw.finish().unwrap();
    assert_eq!(sink.chunks.len(), 1);
    assert_eq!(
        hex(&Sha256::digest(&sink.chunks[0].1)),
        "cfa3ba22a2ff4d4ed5571e6ba86543d16d7ba3791989ad8abbdbaf8d78462a09"
    );
}

fn vec_pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

#[test]
fn streamed_roots_match_go_vectors() {
    let entries = vec![
        Entry {
            path: b".".to_vec(),
            kind: Kind::Dir,
            mode: 0o750,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_000,
            data: vec![],
        },
        Entry {
            path: b"a.txt".to_vec(),
            kind: Kind::File,
            mode: 0o640,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_001,
            data: b"alpha".to_vec(),
        },
        Entry {
            path: b"d".to_vec(),
            kind: Kind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 1_700_000_002,
            data: vec![],
        },
        Entry {
            path: b"d/l".to_vec(),
            kind: Kind::Symlink,
            mode: 0o777,
            uid: 0,
            gid: 0,
            mtime: 1_700_000_003,
            data: b"../a.txt".to_vec(),
        },
    ];
    let stream = encode(&entries).unwrap();
    assert_eq!(
        hex(&seal_bytes(&stream).content_root),
        "198792b166fec067e119e7d2b60c707cc0c8618d8027c105e86291690e3fab4a"
    );
    assert_eq!(
        hex(&seal_bytes(b"openinfra-snapshot-vector-v1").content_root),
        "099bf974f3f24ceb22f66f7059d9a397ffe7f290e25275a0a7017eb2f2d6b230"
    );
}

#[test]
fn streaming_root_equals_whole_buffer_root_at_block_edges() {
    for n in [
        1usize,
        4095,
        4096,
        4097,
        8191,
        8192,
        3 * 4096 + 5,
        256 * 4096,
        256 * 4096 + 1,
        300 * 4096 + 17,
    ] {
        let data = vec_pattern(n);
        let s = seal_bytes(&data);
        assert_eq!(s.content_root, content_root(&data), "length {}", n);
        assert_eq!(s.stream_len, n as u64);
        let blocks = n.div_ceil(BLOCK_SIZE);
        assert_eq!(s.chunks.len(), blocks.div_ceil(256), "chunk count at {}", n);
    }
}

#[test]
fn walk_order_is_bytewise_order_of_full_paths() {
    let d = scratch("order");
    fs::write(d.join("a-b"), b"1").unwrap();
    fs::create_dir(d.join("a")).unwrap();
    fs::write(d.join("a").join("c"), b"2").unwrap();
    fs::write(d.join("a0"), b"3").unwrap();
    fs::write(d.join("a.z"), b"4").unwrap();
    let mut out = Vec::new();
    archive_to(&d, &mut out).unwrap();
    let paths = record_paths(&out);
    let expected: Vec<String> = [".", "a", "a-b", "a.z", "a/c", "a0"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(paths, expected);
}

/// Reads the paths of an ARCHIVE_V1 stream (test-side parser).
fn record_paths(s: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    loop {
        let pl = u16::from_le_bytes([s[off], s[off + 1]]) as usize;
        off += 2;
        if pl == 0 {
            break;
        }
        out.push(String::from_utf8(s[off..off + pl].to_vec()).unwrap());
        off += pl;
        off += 1 + 4 + 4 + 4 + 8;
        let dl = u64::from_le_bytes(s[off..off + 8].try_into().unwrap()) as usize;
        off += 8 + dl;
    }
    assert_eq!(off, s.len(), "bytes after the end record");
    out
}

#[test]
fn memory_stays_bounded_on_a_large_volume() {
    let d = scratch("big");
    let big = d.join("big.bin");
    let mut f = fs::File::create(&big).unwrap();
    let chunk = vec_pattern(1 << 20);
    for _ in 0..64 {
        f.write_all(&chunk).unwrap();
    }
    drop(f);
    let mut count = Count::default();
    let mut sw = SealWriter::new(&[0x11; 32], [0x22; 32], [0x33; 32], &mut count).unwrap();
    archive_to(&d, &mut sw).unwrap();
    let buffers = sw.buffer_bytes();
    let summary = sw.finish().unwrap();
    assert!(summary.stream_len > 64 << 20);
    assert!(
        count.n >= 64,
        "expected at least 64 chunks, got {}",
        count.n
    );
    assert!(count.max_len <= 256 * (BLOCK_SIZE as u64 + 16));
    // What the pipeline holds at once: the sealer's buffers, one read buffer of
    // the walk, and one directory listing. None of it depends on the volume size.
    assert!(buffers <= 2 << 20, "sealer buffers {} bytes", buffers);
}

#[test]
fn file_changed_under_the_reader_fails_closed() {
    struct Touch {
        path: PathBuf,
        done: bool,
    }
    impl ChunkSink for Touch {
        fn chunk(&mut self, _i: ChunkInfo, _ct: &[u8]) -> Result<(), ArchiveError> {
            if !self.done {
                self.done = true;
                let mut f = fs::OpenOptions::new().write(true).open(&self.path).unwrap();
                f.write_all(b"changed").unwrap();
            }
            Ok(())
        }
    }
    let d = scratch("touch");
    let big = d.join("big.bin");
    fs::write(&big, vec_pattern(4 << 20)).unwrap();
    let mut sink = Touch {
        path: big.clone(),
        done: false,
    };
    let mut sw = SealWriter::new(&[0x11; 32], [0x22; 32], [0x33; 32], &mut sink).unwrap();
    let err = archive_to(&d, &mut sw).expect_err("a changed file must fail the pass");
    assert!(matches!(err, ArchiveError::Changed(_)), "got {err:?}");
}

#[test]
fn directory_changed_during_walk_fails_closed() {
    struct Add {
        dir: PathBuf,
        done: bool,
    }
    impl ChunkSink for Add {
        fn chunk(&mut self, _i: ChunkInfo, _ct: &[u8]) -> Result<(), ArchiveError> {
            if !self.done {
                self.done = true;
                fs::write(self.dir.join("late.txt"), b"x").unwrap();
            }
            Ok(())
        }
    }
    let d = scratch("adddir");
    fs::write(d.join("big.bin"), vec_pattern(4 << 20)).unwrap();
    let mut sink = Add {
        dir: d.clone(),
        done: false,
    };
    let mut sw = SealWriter::new(&[0x11; 32], [0x22; 32], [0x33; 32], &mut sink).unwrap();
    let err = archive_to(&d, &mut sw)
        .expect_err("a directory changed during the walk must fail the pass");
    assert!(matches!(err, ArchiveError::Changed(_)), "got {err:?}");
    let _ = Path::new(".");
}
