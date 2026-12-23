//! The write gate's epoch source in production (ADR-076, ADR-044 Amendment 3).
//!
//! The gate's `EpochReader` is synchronous, but the chain read is async. The Agent's
//! timer reads the finalized epoch record (agent-chain `epoch_reader`) and stores the
//! result here; the gate reads the stored value. A missing or failed read is stored too,
//! so the gate sees "no answer" and refuses to write on it. The gate never reads the
//! chain itself.

use std::sync::Mutex;

use agent_core::epoch_fence::Observation;

use crate::caller::EpochReader;
use crate::PgError;

#[derive(Default)]
pub struct EpochSnapshot {
    latest: Mutex<Option<Result<Observation<String>, String>>>,
}

impl EpochSnapshot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a finalized read: the epoch, its writer as the gate formats accounts, and the
    /// height of the finalized block it was served at.
    pub fn record_finalized(&self, epoch: u32, writer: String, finalized_height: u64) {
        *self.latest.lock().expect("epoch snapshot") = Some(Ok(Observation {
            epoch,
            writer,
            finalized_height,
        }));
    }

    /// Stores a read that failed or found no record. The gate refuses to write on it.
    pub fn record_failed(&self, reason: String) {
        *self.latest.lock().expect("epoch snapshot") = Some(Err(reason));
    }
}

impl EpochReader for EpochSnapshot {
    fn finalized(&self) -> Result<Observation<String>, PgError> {
        match self.latest.lock().expect("epoch snapshot").as_ref() {
            Some(Ok(observed)) => Ok(observed.clone()),
            Some(Err(reason)) => Err(PgError::Refused(format!("the epoch is not read: {reason}"))),
            None => Err(PgError::Refused(
                "the epoch has not been read from the finalized chain yet".into(),
            )),
        }
    }
}

/// Admission refuses to create a database when no epoch source is configured (DP16/DL-gate):
/// without the gate running, a database could start and keep writing after another writer took
/// over. Every admission calls this first.
pub fn require_epoch_source(source: Option<&EpochSnapshot>) -> Result<(), PgError> {
    match source {
        Some(_) => Ok(()),
        None => Err(PgError::Refused(
            "no epoch source is configured; a database is not admitted without the write gate"
                .into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_read_yet_is_a_refusal_not_a_writer() {
        let s = EpochSnapshot::new();
        assert!(s.finalized().is_err());
    }

    #[test]
    fn a_stored_finalized_read_is_what_the_gate_sees() {
        let s = EpochSnapshot::new();
        s.record_finalized(4, "agent-a".into(), 12);
        let o = s.finalized().expect("read");
        assert_eq!(
            (o.epoch, o.writer.as_str(), o.finalized_height),
            (4, "agent-a", 12)
        );
    }

    #[test]
    fn a_failed_read_overwrites_an_earlier_good_one() {
        let s = EpochSnapshot::new();
        s.record_finalized(4, "agent-a".into(), 12);
        s.record_failed("node down".into());
        assert!(s.finalized().is_err());
    }

    #[test]
    fn admission_without_a_source_is_refused() {
        assert!(require_epoch_source(None).is_err());
        let s = EpochSnapshot::new();
        assert!(require_epoch_source(Some(&s)).is_ok());
    }
}
