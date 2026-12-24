//! The pure inputs of the order loop's discovery (ADR-057 Amendment 8, rules 9 and 10):
//! the canonical lease id, the volume id the order carries, and the ledger's path under
//! the Agent's state folder. Nothing here reads the chain, the state or the network.
//! The loop is off by default: its switch is [`crate::run::enabled_from_env`].

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The domain string of the volume id, with its terminating zero byte.
pub const VOLUME_DOMAIN: &[u8] = b"openinfra-snapshot-volume-v1\0";

/// The file name of the replay ledger, under the Agent's state folder.
pub const LEDGER_FILE: &str = "snapshot-replay.ledger";

/// Parses a lease id in its one canonical spelling: unsigned decimal, no sign, no space,
/// no leading zero. Anything else is `None`, and the caller skips the lease with a log line.
pub fn parse_lease_id(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    text.parse::<u64>().ok()
}

/// Parses a Cinder volume UUID in its canonical text form, lowercase with dashes at 8, 13,
/// 18 and 23, into its sixteen bytes.
pub fn parse_volume_uuid(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let mut out = [0u8; 16];
    let mut next = 0usize;
    let mut i = 0usize;
    while i < 36 {
        if matches!(i, 8 | 13 | 18 | 23) {
            if bytes[i] != b'-' {
                return None;
            }
            i += 1;
        } else {
            let hi = lowercase_hex(bytes[i])?;
            let lo = lowercase_hex(bytes[i + 1])?;
            out[next] = (hi << 4) | lo;
            next += 1;
            i += 2;
        }
    }
    Some(out)
}

fn lowercase_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// The volume id the order carries: `SHA-256(domain ‖ lease id, 8 bytes big-endian ‖ volume
/// UUID, 16 bytes)`.
pub fn snapshot_volume_id(lease_id: u64, volume_uuid: &[u8; 16]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(VOLUME_DOMAIN);
    hasher.update(lease_id.to_be_bytes());
    hasher.update(volume_uuid);
    hasher.finalize().into()
}

/// The replay ledger's path under the Agent's state folder.
pub fn ledger_path(state_dir: &Path) -> PathBuf {
    state_dir.join(LEDGER_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shared vector. Go and Rust must both produce it.
    #[test]
    fn the_volume_id_matches_the_shared_vector() {
        let uuid = parse_volume_uuid("0f1e2d3c-4b5a-4968-8778-6988a7b6c5d4").expect("uuid");
        assert_eq!(
            hex(&snapshot_volume_id(42, &uuid)),
            "f9bfbd2142ead6ff9ed850a23cc91fe58c9ed91ab855a45a33cba17e6197f86e"
        );
    }

    #[test]
    fn only_the_canonical_lease_id_spelling_is_accepted() {
        assert_eq!(parse_lease_id("0"), Some(0));
        assert_eq!(parse_lease_id("42"), Some(42));
        assert_eq!(parse_lease_id("18446744073709551615"), Some(u64::MAX));
        for bad in [
            "",
            "00",
            "042",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1_000",
            "18446744073709551616",
            "0x1f",
        ] {
            assert_eq!(parse_lease_id(bad), None, "{bad:?} is refused");
        }
    }

    #[test]
    fn only_the_canonical_uuid_text_is_accepted() {
        let bytes = parse_volume_uuid("0f1e2d3c-4b5a-4968-8778-6988a7b6c5d4").expect("canonical");
        assert_eq!(bytes[0], 0x0f);
        assert_eq!(bytes[15], 0xd4);
        for bad in [
            "0F1E2D3C-4B5A-4968-8778-6988A7B6C5D4",
            "0f1e2d3c4b5a-4968-8778-6988a7b6c5d4",
            "0f1e2d3c-4b5a-4968-8778-6988a7b6c5d",
            "0f1e2d3c-4b5a-4968-8778-6988a7b6c5dx",
            "",
        ] {
            assert_eq!(parse_volume_uuid(bad), None, "{bad:?} is refused");
        }
    }

    #[test]
    fn the_ledger_is_named_under_the_state_folder() {
        assert_eq!(
            ledger_path(Path::new("/var/lib/openinfra")),
            PathBuf::from("/var/lib/openinfra/snapshot-replay.ledger")
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
