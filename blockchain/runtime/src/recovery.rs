//! The emergency runtime of a finality recovery: replaces the GRANDPA voters,
//! and the Aura authors if given, when too many of their keys are lost for
//! finality to come back.
//!
//! Built only with the `finality-recovery` feature, with the new keys given at
//! build time so that every voter can rebuild it and compare code hashes (see
//! `make runtime-recovery`):
//!
//! - `OPENINFRA_RECOVERY_GRANDPA_KEYS`: the new voters, comma-separated hex
//!   Ed25519 public keys, each of weight 1;
//! - `OPENINFRA_RECOVERY_FINALIZED`: the number of the last finalized block;
//! - `OPENINFRA_RECOVERY_AURA_KEYS`, optional: the new authors, hex Sr25519.
//!
//! `spec_version` must be raised in the same build, or the chain refuses the
//! code: the reference build does it from its `SPEC_VERSION` value.
//!
//! An unusable list of keys stops the build, and is refused again by the upgrade
//! step, which then changes nothing: an empty voter set would stop block
//! production, and the step cannot run twice.

use crate::MAX_AUTHORITIES;
use alloc::vec::Vec;
use polkadot_sdk::{
    frame_support, frame_system, pallet_aura, pallet_grandpa, sp_consensus_aura,
    sp_consensus_grandpa, sp_core,
    sp_runtime::{DispatchError, DispatchResult, Saturating},
};

/// Blocks between the upgrade and the new voters taking over.
pub const FORCED_CHANGE_DELAY: u32 = 10;

/// Why a list of authorities cannot be used, if it cannot. Both pallets would
/// take a longer list or a repeated key: GRANDPA only warns, and counts a
/// repeated key twice.
pub const fn list_fault(keys: &[[u8; 32]]) -> Option<&'static str> {
    if keys.len() > MAX_AUTHORITIES as usize {
        return Some("more keys than the chain takes authorities");
    }
    let mut i = 0;
    while i < keys.len() {
        let mut j = i + 1;
        while j < keys.len() {
            let mut byte = 0;
            while byte < 32 && keys[i][byte] == keys[j][byte] {
                byte += 1;
            }
            if byte == 32 {
                return Some("a key is listed twice");
            }
            j += 1;
        }
        i += 1;
    }
    None
}

/// [`list_fault`] for the voters, which cannot be left out.
pub const fn voters_fault(voters: &[[u8; 32]]) -> Option<&'static str> {
    if voters.is_empty() {
        return Some("no voter: the chain would stop producing blocks");
    }
    list_fault(voters)
}

/// Replaces the voters and, if `authors` is not empty, the authors. Both lists
/// are checked first: on an error nothing is changed.
pub fn replace_authorities<T>(
    voters: &[[u8; 32]],
    authors: &[[u8; 32]],
    finalized: u32,
) -> DispatchResult
where
    T: pallet_grandpa::Config
        + pallet_aura::Config<AuthorityId = sp_consensus_aura::sr25519::AuthorityId>
        + frame_system::Config,
    frame_system::pallet_prelude::BlockNumberFor<T>: From<u32>,
{
    if let Some(fault) = list_fault(authors) {
        return Err(DispatchError::Other(fault));
    }
    replace_voters::<T>(voters, finalized)?;
    replace_authors::<T>(authors)
}

/// Schedules a forced GRANDPA authority change. Call it from a runtime upgrade,
/// before the block is initialized.
pub fn replace_voters<T>(voters: &[[u8; 32]], finalized: u32) -> DispatchResult
where
    T: pallet_grandpa::Config + frame_system::Config,
    frame_system::pallet_prelude::BlockNumberFor<T>: From<u32>,
{
    if let Some(fault) = voters_fault(voters) {
        return Err(DispatchError::Other(fault));
    }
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

/// The places of ADR-085 name the keys that were just replaced. Governance adopts
/// the new lists once finality is back, with the number the nodes then count.
#[cfg_attr(not(feature = "finality-recovery"), allow(dead_code))]
pub fn forget_places(voters: &[[u8; 32]]) {
    let authors = pallet_aura::Authorities::<crate::Runtime>::get();
    pallet_authorities::Pallet::<crate::Runtime>::lists_were_replaced(|key| {
        voters.contains(key) || authors.iter().any(|author| author.as_ref() as &[u8] == key)
    });
}

/// Replaces the Aura authorities. Does nothing for an empty list.
pub fn replace_authors<T>(authors: &[[u8; 32]]) -> DispatchResult
where
    T: pallet_aura::Config<AuthorityId = sp_consensus_aura::sr25519::AuthorityId>,
{
    if authors.is_empty() {
        return Ok(());
    }
    if let Some(fault) = list_fault(authors) {
        return Err(DispatchError::Other(fault));
    }
    let authorities: Vec<_> = authors
        .iter()
        .map(|key| {
            sp_consensus_aura::sr25519::AuthorityId::from(sp_core::sr25519::Public::from_raw(*key))
        })
        .collect();
    let authorities = frame_support::BoundedVec::try_from(authorities)
        .map_err(|_| DispatchError::Other("more keys than the chain takes authorities"))?;
    pallet_aura::Pallet::<T>::change_authorities(authorities);
    Ok(())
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

    const _: () = {
        if let Some(fault) = voters_fault(&VOTERS) {
            panic!("{}", fault);
        }
        if let Some(fault) = list_fault(&AUTHORS) {
            panic!("{}", fault);
        }
    };

    /// The one-time upgrade step of the emergency runtime. It never panics: a
    /// panic here would stop block production too.
    pub struct ReplaceAuthorities;

    impl frame_support::traits::OnRuntimeUpgrade for ReplaceAuthorities {
        fn on_runtime_upgrade() -> Weight {
            match replace_authorities::<Runtime>(&VOTERS, &AUTHORS, FINALIZED) {
                Ok(()) => forget_places(&VOTERS),
                Err(error) => {
                    log::error!("finality recovery: nothing was replaced: {error:?}")
                }
            }
            <Runtime as frame_system::Config>::DbWeight::get().reads_writes(8, 40)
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
            replace_authors::<Runtime>(&[[9; 32]]).expect("replaced");
            replace_authors::<Runtime>(&[]).expect("nothing to do");
            let authors = pallet_aura::Authorities::<Runtime>::get();
            assert_eq!(authors.len(), 1);
            assert_eq!(AsRef::<[u8]>::as_ref(&authors[0]), &[9; 32]);
        });
    }

    /// The places name the keys the recovery replaced: they go, waiting change
    /// included, and only a key that is still listed can be used again.
    #[test]
    fn the_places_are_forgotten_with_their_keys() {
        use pallet_authorities::{ChangeWaits, Place, Places, RetiredKeys};
        TestExternalities::default().execute_with(|| {
            System::set_block_number(99);
            let place = |byte: u8| Place {
                operator: [byte; 32].into(),
                aura: [byte; 32],
                grandpa: [byte + 100; 32],
                keys_since: 0,
            };
            Places::<Runtime>::put(frame_support::BoundedVec::truncate_from(vec![
                place(1),
                place(2),
            ]));
            ChangeWaits::<Runtime>::put(());
            replace_authorities::<Runtime>(&[[7; 32], [102; 32]], &[[1; 32]], 40).expect("usable");
            forget_places(&[[7; 32], [102; 32]]);
            assert!(Places::<Runtime>::get().is_empty());
            assert!(!ChangeWaits::<Runtime>::exists());
            for (key, retired) in [
                ([1; 32], false),
                ([2; 32], true),
                ([101; 32], true),
                ([102; 32], false),
            ] {
                assert_eq!(RetiredKeys::<Runtime>::contains_key(key), retired);
            }
        });
    }

    fn keys(count: u8) -> Vec<[u8; 32]> {
        (1..=count).map(|byte| [byte; 32]).collect()
    }

    #[test]
    fn an_unusable_list_is_named() {
        assert!(voters_fault(&[]).is_some());
        assert!(list_fault(&[]).is_none());
        assert!(voters_fault(&keys(1)).is_none());
        assert!(voters_fault(&keys(MAX_AUTHORITIES as u8)).is_none());
        assert!(voters_fault(&keys(MAX_AUTHORITIES as u8 + 1)).is_some());
        assert!(list_fault(&[[1; 32], [2; 32], [1; 32]]).is_some());
        let mut nearly_the_same = [1; 32];
        nearly_the_same[31] = 2;
        assert!(list_fault(&[[1; 32], nearly_the_same]).is_none());
    }

    /// The step must not half-apply: it cannot run again.
    #[test]
    fn a_refused_list_changes_nothing() {
        TestExternalities::default().execute_with(|| {
            System::set_block_number(100);
            let good = keys(3);
            let too_many = keys(MAX_AUTHORITIES as u8 + 1);
            let twice = [[4; 32], [4; 32]];
            for (voters, authors) in [
                (&[][..], &good[..]),
                (&too_many[..], &good[..]),
                (&twice[..], &good[..]),
                (&good[..], &too_many[..]),
                (&good[..], &twice[..]),
            ] {
                assert!(replace_authorities::<Runtime>(voters, authors, 40).is_err());
                assert!(pallet_grandpa::PendingChange::<Runtime>::get().is_none());
                assert!(pallet_aura::Authorities::<Runtime>::get().is_empty());
            }
            assert!(replace_authors::<Runtime>(&too_many).is_err());
            assert!(replace_authors::<Runtime>(&twice).is_err());
            assert!(pallet_aura::Authorities::<Runtime>::get().is_empty());

            replace_authorities::<Runtime>(&good, &good, 40).expect("usable lists");
            assert!(pallet_grandpa::PendingChange::<Runtime>::get().is_some());
            assert_eq!(pallet_aura::Authorities::<Runtime>::get().len(), 3);
        });
    }
}
