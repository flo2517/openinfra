//! The write-grant checks the log starter runs before it opens a session (ADR-068 Amendment 2, SG37).
#![allow(dead_code)] // wired by the switch, after security confirms the gates
//!
//! The authority is the finalized chain: a grant is live while the finalized height is below its
//! expiry height (the signed body's `expiry_height`), and a height that cannot be read means no
//! write. `not_after_unix` in the part can only shorten that, never extend it. Nothing here blocks:
//! callers run it on the session's own thread.

use agent_chain::log_grant_part::{check_for, LogGrantCheckError, LogGrantPart};
use agent_storage::write::WriteError;

/// The write quorum (ADR-068 Amendment 2): a session needs at least this many nodes in its grant.
pub const WRITE_QUORUM: usize = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum GrantRefusal {
    /// The grant's signature or layout does not check.
    Invalid(String),
    /// The grant is for another lease.
    OtherLease,
    /// The grant names another Agent.
    OtherAgent,
    /// The grant's tenant is not the lease's consumer (SG53).
    OtherTenant,
    /// The grant names another genesis (SG53).
    OtherGenesis,
    /// Fewer nodes than a write quorum.
    NotEnoughNodes,
    /// The finalized height cannot be read: nothing is written.
    NoFinalizedHeight,
    /// The finalized height has reached the grant's expiry, or the clock has passed `not_after_unix`.
    Expired,
}

impl From<WriteError> for GrantRefusal {
    fn from(error: WriteError) -> Self {
        GrantRefusal::Invalid(error.to_string())
    }
}

impl From<LogGrantCheckError> for GrantRefusal {
    fn from(error: LogGrantCheckError) -> Self {
        match error {
            LogGrantCheckError::Grant => GrantRefusal::Invalid(error.to_string()),
            LogGrantCheckError::Tenant => GrantRefusal::OtherTenant,
            LogGrantCheckError::Genesis => GrantRefusal::OtherGenesis,
            LogGrantCheckError::Lease => GrantRefusal::OtherLease,
            LogGrantCheckError::Agent => GrantRefusal::OtherAgent,
        }
    }
}

/// Checks a log-grant part for one lease and one Agent, at the finalized height and the clock. The SG37
/// check (`check_for`) covers the tenant (the lease's consumer), the genesis, the lease and the Agent.
/// Returns the grant's expiry height when it is live.
pub fn check_live(
    part: &LogGrantPart,
    lease_id: u64,
    agent: &[u8; 32],
    consumer: [u8; 32],
    genesis: [u8; 32],
    finalized_height: Option<u64>,
    now_unix: u64,
) -> Result<u64, GrantRefusal> {
    let verified = check_for(part, genesis, lease_id, consumer, *agent)?;
    let body = &verified.body;
    if part.nodes.len() < WRITE_QUORUM {
        return Err(GrantRefusal::NotEnoughNodes);
    }
    let height = finalized_height.ok_or(GrantRefusal::NoFinalizedHeight)?;
    if height >= body.expiry_height || now_unix >= part.not_after_unix {
        return Err(GrantRefusal::Expired);
    }
    Ok(body.expiry_height)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use agent_chain::image_layers_part::NodeEntry;
    use agent_storage::storagev1::WriteGrant;
    use serde_json::Value;

    /// The shared vectors: the accepted grant of the test writer (sdk/vectors/storage-write-grant.json).
    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../sdk/vectors/storage-write-grant.json"
        ))
        .expect("the vectors are JSON")
    }

    fn hex_bytes(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().expect("a hex string")).expect("hex")
    }

    /// The tenant of the accepted grant: the first 32 bytes of its public key.
    pub(crate) fn consumer() -> [u8; 32] {
        let key = hex_bytes(&vectors()["public_key"]);
        key[..32].try_into().expect("32 bytes")
    }

    /// The genesis of the vectors.
    pub(crate) fn genesis() -> [u8; 32] {
        hex_bytes(&vectors()["terms"]["genesis"])
            .try_into()
            .expect("32 bytes")
    }

    /// The part around the accepted grant: lease 42, agent a1…, three nodes, expiry 123456.
    pub(crate) fn accepted_part() -> LogGrantPart {
        let vectors = vectors();
        let case = vectors["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|case| case["expect"] == "ok")
            .expect("an accepted case");
        let nodes = vectors["terms"]["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .map(|node| NodeEntry {
                account: hex_bytes(node).try_into().expect("32 bytes"),
                address: "127.0.0.1:9".to_string(),
            })
            .collect();
        LogGrantPart {
            not_after_unix: 2_000_000_000,
            grant: WriteGrant {
                body: hex_bytes(&case["body"]),
                public_key: hex_bytes(&vectors["public_key"]),
                signature: hex_bytes(&case["signature"]),
            },
            nodes,
            recipient: vec![0; 32],
        }
    }

    pub(crate) fn agent() -> [u8; 32] {
        hex_bytes(&vectors()["terms"]["agent"])
            .try_into()
            .expect("32 bytes")
    }

    pub(crate) const LEASE: u64 = 42;
    pub(crate) const EXPIRY: u64 = 123_456;
    pub(crate) const NOW: u64 = 1_900_000_000;

    #[test]
    fn a_live_grant_is_accepted_below_its_expiry_height() {
        let part = accepted_part();
        assert_eq!(
            check_live(
                &part,
                LEASE,
                &agent(),
                consumer(),
                genesis(),
                Some(EXPIRY - 1),
                NOW
            ),
            Ok(EXPIRY)
        );
    }

    #[test]
    fn a_grant_is_expired_at_its_expiry_height() {
        let part = accepted_part();
        assert_eq!(
            check_live(
                &part,
                LEASE,
                &agent(),
                consumer(),
                genesis(),
                Some(EXPIRY),
                NOW
            ),
            Err(GrantRefusal::Expired)
        );
    }

    #[test]
    fn no_finalized_height_means_no_write() {
        let part = accepted_part();
        assert_eq!(
            check_live(&part, LEASE, &agent(), consumer(), genesis(), None, NOW),
            Err(GrantRefusal::NoFinalizedHeight)
        );
    }

    #[test]
    fn the_clock_can_only_shorten_the_grant() {
        let mut part = accepted_part();
        part.not_after_unix = 1_000;
        assert_eq!(
            check_live(&part, LEASE, &agent(), consumer(), genesis(), Some(1), NOW),
            Err(GrantRefusal::Expired)
        );
    }

    #[test]
    fn a_grant_for_another_lease_or_agent_is_refused() {
        let part = accepted_part();
        assert_eq!(
            check_live(
                &part,
                LEASE + 1,
                &agent(),
                consumer(),
                genesis(),
                Some(1),
                NOW
            ),
            Err(GrantRefusal::OtherLease)
        );
        let mut other = agent();
        other[0] ^= 1;
        assert_eq!(
            check_live(&part, LEASE, &other, consumer(), genesis(), Some(1), NOW),
            Err(GrantRefusal::OtherAgent)
        );
    }

    #[test]
    fn fewer_than_a_write_quorum_of_nodes_is_refused() {
        let mut part = accepted_part();
        part.nodes.truncate(WRITE_QUORUM - 1);
        assert_eq!(
            check_live(&part, LEASE, &agent(), consumer(), genesis(), Some(1), NOW),
            Err(GrantRefusal::NotEnoughNodes)
        );
    }

    #[test]
    fn a_changed_grant_is_refused_by_its_signature() {
        let mut part = accepted_part();
        part.grant.body[0] ^= 1;
        assert!(matches!(
            check_live(&part, LEASE, &agent(), consumer(), genesis(), Some(1), NOW),
            Err(GrantRefusal::Invalid(_))
        ));
    }
}
