//! ADR-039 Amendment 3: the payload of the Agent's own `PROVIDER_ATTESTED`
//! entries, layout 2.
//!
//! The payload is part of the signed bytes (its hash is in the event id), so
//! the layout version inside it is signed too. An entry without a layout
//! field is the old layout and is never read as this one. Layout 2 carries a
//! spec commitment only when the Agent verified it itself, and a stop reason.
//! The Control Plane never supplies either value.

/// The layout version written into every layout 2 entry.
pub const LAYOUT: u64 = 2;

/// Why the Agent stopped a workload. Written as the entry's `stop_reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// The tenant's finalized `request_completion` for this lease is on chain.
    /// Only written when the same test K9 applies has passed.
    TenantRequested,
    /// The Control Plane asked for the stop. Not checkable on chain.
    ControlPlaneRequested,
    /// The lease's record `end` is at or before the anchor (ADR-039 Amendment
    /// 3, point 3). Not written by the Agent's watcher.
    LeaseEnded,
    /// The lease is Completed at the finalized head and its terminal block is
    /// at or before it. The Agent does not say who asked; a reader joins it
    /// with the tenant's finalized call (ADR-039 Amendment 3, point 3).
    LeaseCompleted,
    Governance,
    ProviderStatement,
    ProviderFault,
    Abandoned,
}

impl StopReason {
    pub fn as_str(self) -> &'static str {
        match self {
            StopReason::TenantRequested => "TENANT_REQUESTED",
            StopReason::ControlPlaneRequested => "CONTROL_PLANE_REQUESTED",
            StopReason::LeaseEnded => "LEASE_ENDED",
            StopReason::LeaseCompleted => "LEASE_COMPLETED",
            StopReason::Governance => "GOVERNANCE",
            StopReason::ProviderStatement => "PROVIDER_STATEMENT",
            StopReason::ProviderFault => "PROVIDER_FAULT",
            StopReason::Abandoned => "ABANDONED",
        }
    }
}

/// The commitment the Agent holds for a lease, with how it got it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Commitment {
    /// The Agent checked the received spec against this value itself.
    Verified([u8; 32]),
    /// The Agent could not verify it. No value is carried.
    NotVerified,
}

/// Payload of a RUNNING entry, layout 2. Keys are written in sorted order by
/// hand, so no serde_json feature can change the bytes (ADR-039 Amendment 3,
/// rule 6). The vectors in `testdata/attestation-layout-2.txt` lock them.
pub fn running(container_id: &str, commitment: Commitment) -> Result<Vec<u8>, String> {
    if !valid_container_id(container_id) {
        return Err(format!(
            "container id {container_id:?} is not an allowed id"
        ));
    }
    let id = serde_json::to_string(container_id).expect("string");
    let text = match commitment {
        Commitment::Verified(c) => format!(
            "{{\"commitment_status\":\"verified\",\"container_id\":{id},\"layout\":{LAYOUT},\"spec_commitment\":\"{}\",\"state\":\"RUNNING\"}}",
            hex::encode(c)
        ),
        Commitment::NotVerified => format!(
            "{{\"commitment_status\":\"not verified\",\"container_id\":{id},\"layout\":{LAYOUT},\"state\":\"RUNNING\"}}"
        ),
    };
    Ok(text.into_bytes())
}

/// ADR-039 Amendment 3, C10: 1 to 128 characters of letters, digits, `_`,
/// `.`, `:` and `-`. Anything else is refused, so every reader encodes the
/// same bytes.
pub fn valid_container_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

/// Payload of a STOPPED entry, layout 2, keys sorted by hand.
pub fn stopped(reason: StopReason) -> Vec<u8> {
    format!(
        "{{\"layout\":{LAYOUT},\"state\":\"STOPPED\",\"stop_reason\":\"{}\"}}",
        reason.as_str()
    )
    .into_bytes()
}

/// Why a stop is planned. Written in a NOTICE entry (ADR-039 Amendment 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeCause {
    /// The lease's escrow can pay nothing more. The workload is stopped once
    /// the Agent's wait (`chain.exhausted_stop_secs`) has run out.
    EscrowExhausted,
    /// The lease's term ends at `planned_stop_block`. Written when the Agent
    /// starts the workload, from the lease's own end block.
    LeaseEnd,
}

impl NoticeCause {
    pub fn as_str(self) -> &'static str {
        match self {
            NoticeCause::EscrowExhausted => "ESCROW_EXHAUSTED",
            NoticeCause::LeaseEnd => "LEASE_END",
        }
    }
}

/// Payload of a NOTICE entry, layout 2: the cause and the planned stop as a
/// Unix time in seconds, on the Agent's clock. Keys sorted by hand.
pub fn notice(cause: NoticeCause, planned_stop_unix: u64) -> Vec<u8> {
    format!(
        "{{\"cause\":\"{}\",\"layout\":{LAYOUT},\"planned_stop_unix\":{planned_stop_unix},\"state\":\"NOTICE\"}}",
        cause.as_str()
    )
    .into_bytes()
}

/// Payload of a LEASE_END notice, layout 2: the block at which the lease's term
/// ends (its `end`, a finalized block number). Keys sorted by hand.
pub fn lease_end_notice(planned_stop_block: u64) -> Vec<u8> {
    format!(
        "{{\"cause\":\"{}\",\"layout\":{LAYOUT},\"planned_stop_block\":{planned_stop_block},\"state\":\"NOTICE\"}}",
        NoticeCause::LeaseEnd.as_str()
    )
    .into_bytes()
}

/// Why a lease was refused before it started (ADR-039 Amendment 9). Written in a
/// REFUSED entry, once per lease, only for a final refusal. A closed list: a
/// reader that does not know a code still reads the entry as a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// Image layers are off on this Agent, so the spec cannot be run here.
    LayersOff,
    /// The image digest or signature did not match what the spec names.
    ImageRefused,
    /// The image is larger than this Agent can ever accept.
    ImageTooLarge,
    /// The image can never fit above the disk floor on this Agent.
    NoRoom,
    /// The database block was refused.
    DatabaseRefused,
    /// The secrets block was refused.
    SecretRefused,
    /// Any other final refusal.
    Other,
}

impl RefusalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            RefusalReason::LayersOff => "LAYERS_OFF",
            RefusalReason::ImageRefused => "IMAGE_REFUSED",
            RefusalReason::ImageTooLarge => "IMAGE_TOO_LARGE",
            RefusalReason::NoRoom => "NO_ROOM",
            RefusalReason::DatabaseRefused => "DATABASE_REFUSED",
            RefusalReason::SecretRefused => "SECRET_REFUSED",
            RefusalReason::Other => "OTHER",
        }
    }
}

/// Payload of a REFUSED entry, layout 2: the closed reason code only. Keys sorted by hand.
pub fn refused(reason: RefusalReason) -> Vec<u8> {
    format!(
        "{{\"layout\":{LAYOUT},\"reason\":\"{}\",\"state\":\"REFUSED\"}}",
        reason.as_str()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn a_container_id_outside_the_allowed_set_is_refused() {
        assert!(valid_container_id("abc-1.2_3:4"));
        assert!(!valid_container_id(""));
        assert!(!valid_container_id("a b"));
        assert!(!valid_container_id("a\"b"));
        assert!(!valid_container_id(&"x".repeat(129)));
        assert!(running("a\"b", Commitment::NotVerified).is_err());
    }

    fn parse(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).unwrap()
    }

    #[test]
    fn running_carries_the_verified_commitment_and_the_layout() {
        let p = parse(&running("c1", Commitment::Verified([7u8; 32])).unwrap());
        assert_eq!(p["layout"], 2);
        assert_eq!(p["state"], "RUNNING");
        assert_eq!(p["commitment_status"], "verified");
        assert_eq!(p["spec_commitment"], hex::encode([7u8; 32]));
    }

    #[test]
    fn not_verified_running_has_no_commitment_value() {
        let p = parse(&running("c1", Commitment::NotVerified).unwrap());
        assert_eq!(p["commitment_status"], "not verified");
        assert!(p.get("spec_commitment").is_none());
    }

    #[test]
    fn stopped_names_its_reason_and_layout() {
        let p = parse(&stopped(StopReason::ControlPlaneRequested));
        assert_eq!(p["layout"], 2);
        assert_eq!(p["state"], "STOPPED");
        assert_eq!(p["stop_reason"], "CONTROL_PLANE_REQUESTED");
    }

    #[test]
    fn every_reason_has_its_own_name() {
        let names: std::collections::BTreeSet<_> = [
            StopReason::TenantRequested,
            StopReason::ControlPlaneRequested,
            StopReason::LeaseCompleted,
            StopReason::LeaseEnded,
            StopReason::Governance,
            StopReason::ProviderStatement,
            StopReason::ProviderFault,
            StopReason::Abandoned,
        ]
        .iter()
        .map(|r| r.as_str())
        .collect();
        assert_eq!(names.len(), 8);
    }

    #[test]
    fn an_old_layout_payload_has_no_layout_field() {
        // The old Agent wrote {"state":"RUNNING"}. It has no layout, so a
        // reader of layout 2 must treat it as the old layout.
        let old: Value = serde_json::from_str(r#"{"state":"RUNNING"}"#).unwrap();
        assert!(old.get("layout").is_none());
    }
}

#[cfg(test)]
mod vector_tests {
    use super::*;

    /// The byte-exact layouts. The Go reader tests the same file.
    #[test]
    fn the_bytes_match_the_vector_file() {
        let vectors = include_str!("../testdata/attestation-layout-2.txt");
        let want: Vec<&str> = vectors.lines().filter(|l| !l.is_empty()).collect();
        let got = [
            String::from_utf8(running("c1", Commitment::Verified([0xab; 32])).unwrap()).unwrap(),
            String::from_utf8(running("c1", Commitment::NotVerified).unwrap()).unwrap(),
            String::from_utf8(stopped(StopReason::ControlPlaneRequested)).unwrap(),
            String::from_utf8(stopped(StopReason::LeaseCompleted)).unwrap(),
            String::from_utf8(stopped(StopReason::ProviderStatement)).unwrap(),
            String::from_utf8(stopped(StopReason::Abandoned)).unwrap(),
            String::from_utf8(notice(NoticeCause::EscrowExhausted, 1_700_000_000)).unwrap(),
            String::from_utf8(lease_end_notice(123_456)).unwrap(),
            String::from_utf8(refused(RefusalReason::NoRoom)).unwrap(),
        ];
        assert_eq!(want, got.iter().map(|s| s.as_str()).collect::<Vec<_>>());
    }
}
