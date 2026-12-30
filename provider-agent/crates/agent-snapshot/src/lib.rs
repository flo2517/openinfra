//! Agent-side archiver for portable volume snapshots (ADR-057 §3.1, Amendment 1
//! and 2 of the snapshot format). It produces the ARCHIVE_V1 record stream and
//! the content root that the tenant-side Go package `pkg/tenantsnapshot`
//! reproduces byte for byte.
//!
//! The volume is read by handle, never by path after the root is opened
//! (security review N4): every child is opened with `openat` and `O_NOFOLLOW`,
//! its type is decided on the opened descriptor with `fstat`, and its bytes are
//! read from that descriptor. A link is never followed while walking.
//!
//! Linux only. Extended attributes are refused in v1 (Amendment 1 §A).

pub mod archive;
pub mod caller;
pub mod discovery;
pub mod dispatch;
pub mod docker;
pub mod driver;
pub mod envelope;
pub mod hash;
pub mod ledger;
pub mod order;
pub mod order_loop;
pub mod order_mailbox;
pub mod pass_summary;
pub mod pause;
pub mod return_record;
pub mod run;
pub mod seal;
pub mod spool;
pub mod wiring;
