//! Walker tests on real trees (N4): refusals, determinism, and the root.

use agent_snapshot::archive::{archive_directory, ArchiveError};
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn scratch(tag: &str) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "agent-snapshot-{}-{}-{}",
        tag,
        std::process::id(),
        n
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn root_file_and_root_symlink_are_refused() {
    let base = scratch("root");
    let f = base.join("f");
    fs::write(&f, b"x").unwrap();
    assert!(matches!(
        archive_directory(&f),
        Err(ArchiveError::RootNotDirectory)
    ));
    let ln = base.join("ln");
    std::os::unix::fs::symlink(&base, &ln).unwrap();
    assert!(matches!(
        archive_directory(&ln),
        Err(ArchiveError::RootNotDirectory)
    ));
}

#[test]
fn fifo_is_refused() {
    let d = scratch("fifo");
    let c = CString::new(d.join("pipe").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert!(matches!(
        archive_directory(&d),
        Err(ArchiveError::Unsupported { .. })
    ));
}

#[test]
fn hard_link_is_refused() {
    let d = scratch("hard");
    fs::write(d.join("a"), b"x").unwrap();
    fs::hard_link(d.join("a"), d.join("b")).unwrap();
    assert!(matches!(
        archive_directory(&d),
        Err(ArchiveError::Unsupported { .. })
    ));
}

#[test]
fn escaping_link_is_refused() {
    let d = scratch("esc");
    std::os::unix::fs::symlink("/etc/passwd", d.join("ln")).unwrap();
    assert!(matches!(
        archive_directory(&d),
        Err(ArchiveError::OutsideVolume(_))
    ));
    let d2 = scratch("esc2");
    std::os::unix::fs::symlink("data/../../x", d2.join("ln")).unwrap();
    assert!(matches!(
        archive_directory(&d2),
        Err(ArchiveError::OutsideVolume(_))
    ));
}

#[test]
fn non_utf8_name_is_refused() {
    let d = scratch("utf8");
    let name = std::ffi::OsStr::from_bytes(&[0xff, b'a']);
    fs::write(d.join(name), b"x").unwrap();
    assert!(archive_directory(&d).is_err());
}

fn build(dir: &Path, order: &[&str]) {
    for name in order {
        let p = dir.join(name);
        match *name {
            "data" => fs::create_dir_all(&p).unwrap(),
            "data/sub" => fs::create_dir_all(&p).unwrap(),
            "link" => std::os::unix::fs::symlink("data/sub/x.bin", &p).unwrap(),
            _ => {
                let mut f = fs::File::create(&p).unwrap();
                f.write_all(format!("content of {}", name).as_bytes())
                    .unwrap();
            }
        }
    }
}

#[test]
fn same_tree_built_in_another_order_gives_the_same_stream() {
    let names_a = [
        "data",
        "data/sub",
        "data/sub/x.bin",
        "a.txt",
        "link",
        "zeta",
    ];
    let names_b = [
        "data",
        "data/sub",
        "zeta",
        "link",
        "a.txt",
        "data/sub/x.bin",
    ];
    let a = scratch("det-a");
    let b = scratch("det-b");
    build(&a, &names_a);
    build(&b, &names_b);
    // Equal metadata: the same mode and owner everywhere, and the same mtime.
    let mt = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    for d in [&a, &b] {
        for entry in walk_all(d) {
            let f = fs::File::open(&entry).unwrap();
            f.set_times(fs::FileTimes::new().set_modified(mt)).unwrap();
        }
        fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o750)).unwrap();
    }
    let sa = archive_directory(&a).unwrap();
    let sb = archive_directory(&b).unwrap();
    assert_eq!(sa, sb);
}

fn walk_all(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            out.push(p.clone());
            if p.symlink_metadata().unwrap().is_dir() {
                stack.push(p);
            }
        }
    }
    out.push(root.to_path_buf());
    out
}
