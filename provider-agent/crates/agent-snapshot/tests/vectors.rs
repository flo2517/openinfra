//! Cross-language vectors: the same bytes and roots as the Go package
//! pkg/tenantsnapshot (TestVectors). A change on either side breaks these.

use agent_snapshot::archive::{encode, Entry, Kind};
use agent_snapshot::hash::content_root;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn vector_entries() -> Vec<Entry> {
    vec![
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
    ]
}

#[test]
fn record_stream_matches_go() {
    let stream = encode(&vector_entries()).expect("encode");
    assert_eq!(hex(&stream), "01002e02e8010000e8030000e803000000f153650000000000000000000000000500612e74787401a0010000e8030000e803000001f15365000000000500000000000000616c70686101006402ed010000000000000000000002f153650000000000000000000000000300642f6c03ff010000000000000000000003f153650000000008000000000000002e2e2f612e7478740000");
}

#[test]
fn content_root_of_small_tree_matches_go() {
    let stream = encode(&vector_entries()).expect("encode");
    assert_eq!(
        hex(&content_root(&stream)),
        "198792b166fec067e119e7d2b60c707cc0c8618d8027c105e86291690e3fab4a"
    );
}

#[test]
fn content_root_text_matches_go() {
    assert_eq!(
        hex(&content_root(b"openinfra-snapshot-vector-v1")),
        "099bf974f3f24ceb22f66f7059d9a397ffe7f290e25275a0a7017eb2f2d6b230"
    );
}
