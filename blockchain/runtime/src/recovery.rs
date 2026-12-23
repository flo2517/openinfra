//! The emergency runtime of a finality recovery: replaces the GRANDPA voters,
//! and the Aura authors if given, when too many of their keys are lost for
//! finality to come back.
//!
//! Built only with the `finality-recovery` feature, with the new keys given at
//! build time so that every voter can rebuild it and compare code hashes:
//!
//! - `OPENINFRA_RECOVERY_GRANDPA_KEYS`: the new voters, comma-separated hex
//!   Ed25519 public keys, each of weight 1;
//! - `OPENINFRA_RECOVERY_FINALIZED`: the number of the last finalized block;
//! - `OPENINFRA_RECOVERY_AURA_KEYS`, optional: the new authors, hex Sr25519.
//!
//! `spec_version` must be raised by hand in the same build, or the chain refuses
//! the code.

use alloc::vec::Vec;
use polkadot_sdk::{
    frame_support, frame_system, pallet_aura, pallet_grandpa, sp_consensus_aura,
    sp_consensus_grandpa, sp_core,
    sp_runtime::{DispatchResult, Saturating},
};

/// Blocks between the upgrade and the new voters taking over.
pub const FORCED_CHANGE_DELAY: u32 = 10;

/// Schedules a forced GRANDPA authority change. Call it from a runtime upgrade,
/// before the block is initialized.
pub fn replace_voters<T>(voters: &[[u8; 32]], finalized: u32) -> DispatchResult
where
    T: pallet_grandpa::Config + frame_system::Config,
    frame_system::pallet_prelude::BlockNumberFor<T>: From<u32>,
{
    let authorities = voters
        .iter()
        .map(|key| {
            let key =
                sp_consensus_grandpa::AuthorityId::from(sp_core::ed25519::Public::from_raw(*key));
            (key, 1)
        })
        .collect();
    pallet_grandpa::Pallet::<T>::schedule_change(
        authorities,
        FORCED_CHANGE_DELAY.into(),
        Some(finalized.into()),
    )?;
    // An upgrade runs before the block is initialized, so the change is dated
    // at the parent. It is announced by `on_finalize` of the block it is dated
    // at, which has to be this one: else no node ever follows it.
    pallet_grandpa::PendingChange::<T>::mutate(|change| {
        if let Some(change) = change {
            change.scheduled_at = change.scheduled_at.saturating_add(1u32.into());
        }
    });
    Ok(())
}

/// Replaces the Aura authorities. Does nothing for an empty list.
pub fn replace_authors<T>(authors: &[[u8; 32]])
where
    T: pallet_aura::Config<AuthorityId = sp_consensus_aura::sr25519::AuthorityId>,
{
    let authorities: Vec<_> = authors
        .iter()
        .map(|key| {
            sp_consensus_aura::sr25519::AuthorityId::from(sp_core::sr25519::Public::from_raw(*key))
        })
        .collect();
    pallet_aura::Pallet::<T>::change_authorities(frame_support::BoundedVec::truncate_from(
        authorities,
    ));
}

#[cfg(feature = "finality-recovery")]
pub use built::ReplaceAuthorities;

#[cfg(feature = "finality-recovery")]
mod built {
    use super::*;
    use crate::Runtime;
    use polkadot_sdk::frame_support::weights::Weight;

    const VOTERS_TEXT: &str = env!("OPENINFRA_RECOVERY_GRANDPA_KEYS");
    const VOTERS: [[u8; 32]; key_count(VOTERS_TEXT)] = parse_keys(VOTERS_TEXT);
    const AUTHORS_TEXT: &str = match option_env!("OPENINFRA_RECOVERY_AURA_KEYS") {
        Some(text) => text,
        None => "",
    };
    const AUTHORS: [[u8; 32]; key_count(AUTHORS_TEXT)] = parse_keys(AUTHORS_TEXT);
    const FINALIZED: u32 = parse_number(env!("OPENINFRA_RECOVERY_FINALIZED"));

    /// The one-time upgrade step of the emergency runtime. It never panics: a
    /// panic here would stop block production too.
    pub struct ReplaceAuthorities;

    impl frame_support::traits::OnRuntimeUpgrade for ReplaceAuthorities {
        fn on_runtime_upgrade() -> Weight {
            replace_authors::<Runtime>(&AUTHORS);
            if let Err(error) = replace_voters::<Runtime>(&VOTERS, FINALIZED) {
                log::error!("finality recovery: the voters were not replaced: {error:?}");
            }
            <Runtime as frame_system::Config>::DbWeight::get().reads_writes(4, 4)
        }
    }
}

/// How many keys a comma-separated list of 64-character hex keys holds.
pub const fn key_count(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    assert!(
        (text.len() + 1).is_multiple_of(65),
        "keys are 64 hex characters each, separated by commas"
    );
    (text.len() + 1) / 65
}

/// Reads the list [`key_count`] counted. A mistake stops the build.
pub const fn parse_keys<const N: usize>(text: &str) -> [[u8; 32]; N] {
    let text = text.as_bytes();
    let mut keys = [[0u8; 32]; N];
    let mut i = 0;
    while i < N {
        let start = i * 65;
        assert!(
            i == 0 || text[start - 1] == b',',
            "keys are separated by commas"
        );
        let mut j = 0;
        while j < 32 {
            keys[i][j] = hex(text[start + 2 * j]) << 4 | hex(text[start + 2 * j + 1]);
            j += 1;
        }
        i += 1;
    }
    keys
}

const fn hex(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => panic!("a key holds a character that is not lower-case hex"),
    }
}

/// A block number in decimal. A mistake stops the build.
pub const fn parse_number(text: &str) -> u32 {
    let text = text.as_bytes();
    assert!(!text.is_empty(), "the block number is empty");
    let mut number = 0u32;
    let mut i = 0;
    while i < text.len() {
        assert!(text[i].is_ascii_digit(), "the block number is not decimal");
        number = match number.checked_mul(10) {
            Some(tens) => match tens.checked_add((text[i] - b'0') as u32) {
                Some(number) => number,
                None => panic!("the block number is too large"),
            },
            None => panic!("the block number is too large"),
        };
        i += 1;
    }
    number
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Runtime, System};
    use polkadot_sdk::{
        frame_support::traits::Hooks, sp_io::TestExternalities, sp_runtime::DigestItem,
    };

    #[test]
    fn keys_and_the_block_number_are_read_from_text() {
        const TEXT: &str = "00000000000000000000000000000000000000000000000000000000000000ff,\
             0100000000000000000000000000000000000000000000000000000000000000";
        const KEYS: [[u8; 32]; key_count(TEXT)] = parse_keys(TEXT);
        assert_eq!(KEYS.len(), 2);
        assert_eq!(KEYS[0][31], 0xff);
        assert_eq!(KEYS[1][0], 1);
        assert_eq!(key_count(""), 0);
        assert_eq!(parse_number("32000"), 32_000);
    }

    /// The node follows a forced change only if the block announces it, so the
    /// step, which runs before the block is initialized, must leave a change
    /// that `on_finalize` of that very block announces.
    #[test]
    fn the_forced_change_is_announced_by_the_upgrade_block_and_applied() {
        TestExternalities::default().execute_with(|| {
            System::set_block_number(99);
            replace_voters::<Runtime>(&[[7; 32]], 40).expect("scheduled");
            assert_eq!(System::block_number(), 99);

            System::set_block_number(100);
            pallet_grandpa::Pallet::<Runtime>::on_finalize(100);
            let announced = System::digest().logs.iter().any(|log| {
                matches!(log, DigestItem::Consensus(id, _) if *id == sp_consensus_grandpa::GRANDPA_ENGINE_ID)
            });
            assert!(announced, "the change is not announced");

            let applied_at = 100 + FORCED_CHANGE_DELAY;
            System::set_block_number(applied_at);
            pallet_grandpa::Pallet::<Runtime>::on_finalize(applied_at);
            let voters = pallet_grandpa::Pallet::<Runtime>::grandpa_authorities();
            assert_eq!(voters.len(), 1);
            assert_eq!(AsRef::<[u8]>::as_ref(&voters[0].0), &[7; 32]);
        });
    }

    #[test]
    fn authors_are_replaced_only_when_some_are_given() {
        TestExternalities::default().execute_with(|| {
            replace_authors::<Runtime>(&[[9; 32]]);
            replace_authors::<Runtime>(&[]);
            let authors = pallet_aura::Authorities::<Runtime>::get();
            assert_eq!(authors.len(), 1);
            assert_eq!(AsRef::<[u8]>::as_ref(&authors[0]), &[9; 32]);
        });
    }
}
