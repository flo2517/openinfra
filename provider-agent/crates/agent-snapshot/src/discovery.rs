//! The pure inputs of the order loop's discovery: the canonical lease id (ADR-057
//! Amendment 8, rule 10) and the ledger's path under the Agent's state folder. The volume
//! id is the one Amendment 4 defines (`caller::volume_id_of`). Nothing here reads the chain, the state or the network.
//! The loop is off by default: its switch is [`crate::run::enabled_from_env`].

use std::path::{Path, PathBuf};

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

/// The replay ledger's path under the Agent's state folder.
pub fn ledger_path(state_dir: &Path) -> PathBuf {
    state_dir.join(LEDGER_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_canonical_lease_id_spelling_is_accepted() {
        assert_eq!(parse_lease_id("0"), Some(0));
        assert_eq!(parse_lease_id("42"), Some(42));
        assert_eq!(parse_lease_id("18446744073709551615"), Some(u64::MAX));
        for bad in [
            "",
            "00",
            "042",
            "+42",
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
    fn the_ledger_is_named_under_the_state_folder() {
        assert_eq!(
            ledger_path(Path::new("/var/lib/openinfra")),
            PathBuf::from("/var/lib/openinfra/snapshot-replay.ledger")
        );
    }
}
