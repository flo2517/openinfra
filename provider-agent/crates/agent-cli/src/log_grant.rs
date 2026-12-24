//! The write-grant checks the log starter runs before it opens a session (ADR-068 Amendment 2, SG37).
#![allow(dead_code)] // wired by the switch, after security confirms the gates
//!
//! The authority is the finalized chain: a grant is live while the finalized height is below its
//! expiry height (the signed body's `expiry_height`), and a height that cannot be read means no
//! write. `not_after_unix` in the part can only shorten that, never extend it. Nothing here blocks:
//! callers run it on the session's own thread.

use agent_chain::log_grant_part::LogGrantPart;
use agent_storage::write::{verify_grant, WriteError};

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

/// Checks a log-grant part for one lease and one Agent, at the finalized height and the clock.
/// Returns the grant's expiry height when it is live.
pub fn check_live(
    part: &LogGrantPart,
    lease_id: u64,
    agent: &[u8; 32],
    finalized_height: Option<u64>,
    now_unix: u64,
) -> Result<u64, GrantRefusal> {
    let verified = verify_grant(&part.grant)?;
    let body = &verified.body;
    if body.lease != lease_id {
        return Err(GrantRefusal::OtherLease);
    }
    if &body.agent != agent {
        return Err(GrantRefusal::OtherAgent);
    }
    if part.nodes.len() < WRITE_QUORUM {
        return Err(GrantRefusal::NotEnoughNodes);
    }
    let height = finalized_height.ok_or(GrantRefusal::NoFinalizedHeight)?;
    if height >= body.expiry_height || now_unix >= part.not_after_unix {
        return Err(GrantRefusal::Expired);
    }
    Ok(body.expiry_height)
}
