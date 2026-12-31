//! What the Agent keeps to end the orders it has taken (ADR-044 Amendment 11).
//!
//! Closing an order and collecting its pay are signed calls, and a call is
//! refused when the account can't pay its fee. An Agent that spends its last
//! units on new orders does the work and is never paid. So it takes a new
//! order only while it can still pay for the end of every open one.
//!
//! Only new orders are refused. A stop, a closing, a payout and an order the
//! Agent already holds never read this.

use crate::chain_change::{beside, write};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::{PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// The most each call can cost, from the runtime (`sdk/vectors/provider-fees.json`,
/// which a runtime test and a test below both read).
pub const ACTIVATE_FEE: u64 = 4;
pub const STATEMENT_FEE: u64 = 8;
pub const CLOSE_FEE: u64 = 10;
pub const COLLECT_FEE: u64 = 5;
pub const WITHDRAW_OFFER_FEE: u64 = 4;

/// Closing one open order, then collecting what it is owed.
pub const OPEN_ORDER_FEES: u64 = CLOSE_FEE + COLLECT_FEE;
/// One more order, from its start to its pay.
pub const NEW_ORDER_FEES: u64 = ACTIVATE_FEE + OPEN_ORDER_FEES;
/// How far above the need the balance must come back before orders are taken
/// again: withdrawing and publishing the offer costs fees each time.
pub const RESUME_MARGIN: u64 = 20;

/// A status older than this says nothing any more: the Agent has stopped.
const STATUS_AGE_SECS: u64 = 600;

/// The account against what the open orders still need.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeStatus {
    /// Free units on the account that signs.
    pub free: u64,
    pub open_orders: u64,
    /// To close and collect every open order.
    pub reserved: u64,
    /// Free units from which a new order is taken.
    pub needed: u64,
    pub takes_orders: bool,
    pub read_at_unix: u64,
}

impl std::fmt::Display for FeeStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            free,
            open_orders,
            reserved,
            needed,
            ..
        } = self;
        write!(
            f,
            "{free} units free, {reserved} kept to close and collect {open_orders} open order(s), \
             {needed} needed for a new one"
        )
    }
}

#[derive(Debug, Default)]
struct Reading {
    free: Option<u64>,
    /// What each lease still needs. One that is missing was taken since.
    owed: BTreeMap<u64, u64>,
    short: bool,
}

/// The last reading of the chain. Empty until the first one, and always
/// without a chain: then nothing is refused.
#[derive(Debug, Default)]
pub struct FeeReserve(RwLock<Reading>);

impl FeeReserve {
    /// Records one reading, and returns the status when orders stop or start
    /// being taken.
    pub fn record(
        &self,
        free: u64,
        owed: BTreeMap<u64, u64>,
        leases: impl IntoIterator<Item = u64>,
    ) -> (FeeStatus, bool) {
        let was_short = {
            let mut reading = self.0.write().unwrap_or_else(PoisonError::into_inner);
            reading.free = Some(free);
            reading.owed = owed;
            reading.short
        };
        // A reading was just recorded, so there is a status.
        let status = self.status(leases).unwrap_or(FeeStatus {
            free,
            open_orders: 0,
            reserved: 0,
            needed: 0,
            takes_orders: true,
            read_at_unix: 0,
        });
        self.0.write().unwrap_or_else(PoisonError::into_inner).short = !status.takes_orders;
        (status, was_short == status.takes_orders)
    }

    /// The status over the leases held now, or `None` before the first reading.
    pub fn status(&self, leases: impl IntoIterator<Item = u64>) -> Option<FeeStatus> {
        let reading = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let free = reading.free?;
        let owed: Vec<u64> = leases
            .into_iter()
            .map(|lease| reading.owed.get(&lease).copied().unwrap_or(NEW_ORDER_FEES))
            .filter(|fees| *fees > 0)
            .collect();
        let reserved = owed.iter().copied().fold(0, u64::saturating_add);
        let margin = if reading.short { RESUME_MARGIN } else { 0 };
        let needed = reserved
            .saturating_add(NEW_ORDER_FEES)
            .saturating_add(margin);
        Some(FeeStatus {
            free,
            open_orders: owed.len() as u64,
            reserved,
            needed,
            takes_orders: free >= needed,
            read_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |now| now.as_secs()),
        })
    }
}

/// The running Agent holds the lock of its state, so `doctor` and the
/// heartbeat read the status from a file beside it.
pub fn write_status(state_path: &Path, status: &FeeStatus) -> io::Result<()> {
    write(
        &beside(state_path, "-fees.json"),
        &serde_json::to_vec(status)?,
    )
}

/// The status a running Agent wrote in the last minutes.
pub fn read_status(state_path: &Path, now_unix: u64) -> Option<FeeStatus> {
    let bytes = std::fs::read(beside(state_path, "-fees.json")).ok()?;
    serde_json::from_slice::<FeeStatus>(&bytes)
        .ok()
        .filter(|status| now_unix.saturating_sub(status.read_at_unix) <= STATUS_AGE_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fees_are_those_of_the_runtime() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../../sdk/vectors/provider-fees.json"))
                .unwrap();
        for (name, fee) in [
            ("activate_lease", ACTIVATE_FEE),
            ("stream_settle", STATEMENT_FEE),
            ("complete_and_payout", CLOSE_FEE),
            ("release_payout", COLLECT_FEE),
            ("remove_offer", WITHDRAW_OFFER_FEE),
        ] {
            assert_eq!(vector[name], fee, "{name}");
        }
    }

    #[test]
    fn an_order_is_taken_only_while_every_open_one_can_be_ended() {
        let reserve = FeeReserve::default();
        assert_eq!(reserve.status([1, 2]), None, "nothing is known yet");

        // Two open orders and one that is over.
        let owed = BTreeMap::from([(1, OPEN_ORDER_FEES), (2, OPEN_ORDER_FEES), (3, 0)]);
        let exact = 2 * OPEN_ORDER_FEES + NEW_ORDER_FEES;
        let (status, changed) = reserve.record(exact, owed.clone(), [1, 2, 3]);
        assert!(status.takes_orders && !changed);
        assert_eq!((status.open_orders, status.reserved), (2, 30));
        // An order taken since the reading counts whole.
        let status = reserve.status([1, 2, 3, 4]).unwrap();
        assert!(!status.takes_orders);
        assert_eq!(status.reserved, 30 + NEW_ORDER_FEES);

        let (status, changed) = reserve.record(exact - 1, owed.clone(), [1, 2, 3]);
        assert!(!status.takes_orders && changed);
        let (_, changed) = reserve.record(exact - 1, owed.clone(), [1, 2, 3]);
        assert!(!changed, "said once");
        // Coming back takes a margin.
        let (status, changed) = reserve.record(exact, owed.clone(), [1, 2, 3]);
        assert!(!status.takes_orders && !changed);
        let (status, changed) = reserve.record(exact + RESUME_MARGIN, owed, [1, 2, 3]);
        assert!(status.takes_orders && changed);
    }

    #[test]
    fn the_status_is_read_back_until_it_is_too_old() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join(".openinfra-state");
        assert_eq!(read_status(&state, 0), None);
        let reserve = FeeReserve::default();
        let (status, _) = reserve.record(7, BTreeMap::new(), []);
        write_status(&state, &status).unwrap();
        let at = status.read_at_unix;
        assert_eq!(read_status(&state, at + STATUS_AGE_SECS), Some(status));
        assert_eq!(read_status(&state, at + STATUS_AGE_SECS + 1), None);
    }
}
