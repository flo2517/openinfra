//! ADR-044 Amendment 5: the eclipse rule for the light client source.
//!
//! The light source verifies finality and state itself, so a boot peer cannot
//! forge either. A set of boot peers controlled by one party can still keep
//! the Agent on a stale, valid view. This module counts the distinct boot
//! peers in the chain spec, checks the spec against a pinned sha256, and
//! turns "below the minimum" into a readiness refusal when the operator has
//! chosen `refuse`. Everything here is a pure function, so the rule is tested
//! without a node.

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use crate::verifier::ReadinessRefusal;

/// What the light source knows about its boot peers and its pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EclipseGuard {
    /// Distinct ADR-048-compliant boot peers in the chain spec.
    pub boot_peers: usize,
    /// `chain.min_boot_peers`.
    pub minimum: usize,
    /// True when `chain.chain_spec_sha256` is set and matches the spec's bytes.
    pub pinned: bool,
    /// True when `chain.eclipse_enforcement` is `refuse`.
    pub refuse: bool,
}

impl EclipseGuard {
    /// Below the rule: fewer distinct boot peers than the minimum, or no pin.
    pub fn below_minimum(&self) -> bool {
        !self.pinned || self.boot_peers < self.minimum
    }
}

/// Counts distinct boot peers. An entry counts only if neither its peer id
/// nor its address (the multiaddr without `/p2p/<id>`) was counted before.
/// An entry with no `/p2p/` part has no id and counts by address alone.
pub fn distinct_boot_peers(multiaddrs: &[String]) -> usize {
    let mut ids: HashSet<&str> = HashSet::new();
    let mut addresses: HashSet<&str> = HashSet::new();
    let mut count = 0;
    for entry in multiaddrs {
        let (address, peer) = match entry.rsplit_once("/p2p/") {
            Some((address, peer)) => (address, Some(peer)),
            None => (entry.as_str(), None),
        };
        if peer.is_some_and(|id| ids.contains(id)) || addresses.contains(address) {
            continue;
        }
        if let Some(id) = peer {
            ids.insert(id);
        }
        addresses.insert(address);
        count += 1;
    }
    count
}

/// Lowercase hex sha256 of the chain spec file's exact bytes.
pub fn spec_sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether a configured pin names the digest. A leading `0x` and letter case
/// are ignored, so a pin copied from a tool's output still matches.
pub fn pin_matches(digest_hex: &str, pin: &str) -> bool {
    let pin = pin.trim();
    let pin = pin.strip_prefix("0x").unwrap_or(pin);
    pin.eq_ignore_ascii_case(digest_hex)
}

/// The readiness refusal for the rule: `Some` only when the operator chose
/// `refuse` and the Agent is below the minimum. `warn` never refuses here; it
/// is logged at source construction.
pub fn eclipse_refusal(guard: Option<&EclipseGuard>) -> Option<ReadinessRefusal> {
    let guard = guard?;
    (guard.refuse && guard.below_minimum()).then_some(ReadinessRefusal::EclipseRisk {
        boot_peers: guard.boot_peers,
        minimum: guard.minimum,
        pinned: guard.pinned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID_A: &str = "12D3KooWA";
    const ID_B: &str = "12D3KooWB";

    fn entry(address: &str, id: &str) -> String {
        format!("{address}/p2p/{id}")
    }

    #[test]
    fn two_distinct_peers_count_twice() {
        let peers = vec![
            entry("/ip4/10.0.0.1/tcp/30333", ID_A),
            entry("/ip4/10.0.0.2/tcp/30333", ID_B),
        ];
        assert_eq!(distinct_boot_peers(&peers), 2);
    }

    #[test]
    fn a_repeated_peer_id_counts_once_even_at_another_address() {
        let peers = vec![
            entry("/ip4/10.0.0.1/tcp/30333", ID_A),
            entry("/ip4/10.0.0.2/tcp/30333", ID_A),
        ];
        assert_eq!(distinct_boot_peers(&peers), 1);
    }

    #[test]
    fn a_repeated_address_counts_once_even_with_another_peer_id() {
        let peers = vec![
            entry("/ip4/10.0.0.1/tcp/30333", ID_A),
            entry("/ip4/10.0.0.1/tcp/30333", ID_B),
        ];
        assert_eq!(distinct_boot_peers(&peers), 1);
    }

    #[test]
    fn an_entry_without_a_peer_id_counts_by_address_alone() {
        let peers = vec![
            "/ip4/10.0.0.1/tcp/30333".to_string(),
            "/ip4/10.0.0.1/tcp/30333".to_string(),
            "/ip4/10.0.0.2/tcp/30333".to_string(),
        ];
        assert_eq!(distinct_boot_peers(&peers), 2);
    }

    #[test]
    fn the_digest_is_the_sha256_of_the_exact_bytes() {
        // sha256("abc")
        assert_eq!(
            spec_sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_pin_matches_with_or_without_prefix_and_case() {
        let digest = spec_sha256_hex(b"abc");
        assert!(pin_matches(&digest, &digest));
        assert!(pin_matches(
            &digest,
            &format!("0x{}", digest.to_uppercase())
        ));
        assert!(!pin_matches(&digest, &spec_sha256_hex(b"abd")));
    }

    #[test]
    fn warn_never_refuses_and_refuse_refuses_only_below_the_minimum() {
        let below = EclipseGuard {
            boot_peers: 1,
            minimum: 2,
            pinned: true,
            refuse: false,
        };
        assert!(below.below_minimum());
        assert_eq!(eclipse_refusal(Some(&below)), None, "warn takes new work");

        let refusing = EclipseGuard {
            refuse: true,
            ..below
        };
        assert!(matches!(
            eclipse_refusal(Some(&refusing)),
            Some(ReadinessRefusal::EclipseRisk {
                boot_peers: 1,
                minimum: 2,
                pinned: true
            })
        ));

        let met = EclipseGuard {
            boot_peers: 2,
            ..refusing
        };
        assert_eq!(eclipse_refusal(Some(&met)), None);
    }

    #[test]
    fn an_unpinned_agent_is_below_the_rule_even_with_enough_peers() {
        let unpinned = EclipseGuard {
            boot_peers: 3,
            minimum: 2,
            pinned: false,
            refuse: true,
        };
        assert!(unpinned.below_minimum());
        assert!(matches!(
            eclipse_refusal(Some(&unpinned)),
            Some(ReadinessRefusal::EclipseRisk { pinned: false, .. })
        ));
    }

    /// The pin is checked against the file's bytes before the spec is parsed:
    /// a mismatch refuses the light source at start, by name.
    #[tokio::test]
    async fn a_spec_that_does_not_match_its_pin_refuses_the_source() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("spec.json");
        std::fs::write(&path, b"not a chain spec").expect("write spec");
        let settings = agent_core::ChainSettings {
            chain_spec_path: path,
            chain_spec_sha256: Some("00".repeat(32)),
            ..Default::default()
        };
        let error = crate::build_verifier_any_mode(&settings)
            .await
            .err()
            .expect("a mismatched pin refuses the source");
        assert!(
            error
                .to_string()
                .contains("does not match the pinned chain_spec_sha256"),
            "{error}"
        );
    }

    #[test]
    fn no_guard_means_no_refusal() {
        assert_eq!(eclipse_refusal(None), None);
    }
}
