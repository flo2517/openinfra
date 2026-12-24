//! ADR-065: the Agent's side of the peer-to-peer WireGuard mesh.
//!
//! The unprivileged Agent holds the per-lease keys ([`keys`]), decides which
//! peers a lease should have ([`reconcile`]) and asks the privileged helper to
//! apply that ([`protocol`]). The helper ([`helper`]) is the only part that
//! touches interfaces and network namespaces.

pub mod addressing;
pub mod cadence;
pub mod controller;
pub mod dial;
pub mod docker;
pub mod helper;
pub mod keys;
pub mod private_file;
pub mod protocol;
pub mod reconcile;
pub mod secret;
pub mod socket;
mod watch;
