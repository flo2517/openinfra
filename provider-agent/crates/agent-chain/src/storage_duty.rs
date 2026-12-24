//! What a storage node reads of the storage challenge (ADR-080): whether it is
//! challenged in a window, on what, and by whom. Everything is read at the
//! verified finalized head.

use crate::codec::{blake2_128, blake2_256, map_storage_key, twox128};
use crate::verifier::{ChainError, ChainVerifier};

/// Rounds in a window, and one window out of how many is a challenge, on
/// average: pallet-storage's `WINDOW_ROUNDS` and `CHALLENGE_ONE_IN`.
pub const WINDOW_ROUNDS: u64 = 3;
pub const CHALLENGE_ONE_IN: u64 = 12;
/// The runtime's `ValidatorTargetCommitteeSize`.
pub const COMMITTEE_SIZE: usize = 5;

const DRAW_LABEL: &[u8] = b"openinfra-storage-window-v1";

/// The terms of one tenant's commitment in force in a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Terms {
    pub root: [u8; 32],
    pub leaves: u64,
}

/// A validator of a round's committee, as the node reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub account: [u8; 32],
    /// The account's current key.
    pub key: [u8; 32],
    pub address: String,
}

/// pallet-storage's `is_drawn`: whether `node` is challenged in `window`,
/// from the seed of the window's first round.
pub fn drawn(node: &[u8; 32], window: u64, seed: &[u8; 32]) -> bool {
    let input = [DRAW_LABEL, node, &window.to_le_bytes(), seed].concat();
    let mut head = [0; 8];
    head.copy_from_slice(&blake2_256(&input)[..8]);
    u64::from_le_bytes(head).is_multiple_of(CHALLENGE_ONE_IN)
}

/// pallet-network-validator's `committee` draw.
pub fn committee(
    provider: &[u8; 32],
    round: u64,
    candidates: &[[u8; 32]],
    seed: Option<&[u8; 32]>,
) -> Vec<[u8; 32]> {
    let mut left: Vec<[u8; 32]> = candidates
        .iter()
        .filter(|candidate| *candidate != provider)
        .copied()
        .collect();
    let wanted = COMMITTEE_SIZE.min(left.len());
    let mut out = Vec::with_capacity(wanted);
    for nth in 0..wanted as u32 {
        let mut input = [
            provider.as_slice(),
            &round.to_le_bytes(),
            &nth.to_le_bytes(),
        ]
        .concat();
        if let Some(seed) = seed {
            input.extend_from_slice(seed);
        }
        let mut head = [0; 8];
        head.copy_from_slice(&blake2_256(&input)[..8]);
        out.push(left.remove((u64::from_le_bytes(head) % left.len() as u64) as usize));
    }
    out
}

fn commitment_key(node: &[u8; 32], tenant: &[u8; 32]) -> Vec<u8> {
    let mut key = map_storage_key("BucketStorage", "Commitments", node);
    key.extend_from_slice(&blake2_128(tenant));
    key.extend_from_slice(tenant);
    key
}

/// The key of a `Twox64Concat` map with a u64 key.
fn round_key(item: &str, round: u64) -> Vec<u8> {
    let raw = round.to_le_bytes();
    let mut key = Vec::with_capacity(48);
    key.extend_from_slice(&twox128(b"NetworkValidator"));
    key.extend_from_slice(&twox128(item.as_bytes()));
    key.extend_from_slice(&twox_hash::XxHash64::oneshot(0, &raw).to_le_bytes());
    key.extend_from_slice(&raw);
    key
}

fn decode(what: &str) -> ChainError {
    ChainError::MalformedResponse(format!("{what} has an unexpected encoding"))
}

/// The start of a pallet-storage `Commitment` (current, previous, ending) and
/// its rule: the newest terms whose first window is not after `window`, unless
/// the end is not after it either.
pub fn terms_in_force(mut value: &[u8], window: u64) -> Result<Option<Terms>, ChainError> {
    fn take<'a>(value: &mut &'a [u8], len: usize) -> Result<&'a [u8], ChainError> {
        let (head, rest) = value
            .split_at_checked(len)
            .ok_or_else(|| decode("a commitment"))?;
        *value = rest;
        Ok(head)
    }
    fn number(value: &mut &[u8]) -> Result<u64, ChainError> {
        let mut raw = [0; 8];
        raw.copy_from_slice(take(value, 8)?);
        Ok(u64::from_le_bytes(raw))
    }
    fn terms(value: &mut &[u8]) -> Result<(Terms, u64), ChainError> {
        number(value)?; // the sequence
        let mut root = [0; 32];
        root.copy_from_slice(take(value, 32)?);
        let leaves = number(value)?;
        Ok((Terms { root, leaves }, number(value)?))
    }
    fn set(value: &mut &[u8]) -> Result<bool, ChainError> {
        match take(value, 1)? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(decode("a commitment")),
        }
    }
    let (current, from) = terms(&mut value)?;
    let previous = if set(&mut value)? {
        Some(terms(&mut value)?)
    } else {
        None
    };
    if set(&mut value)? && number(&mut value)? <= window {
        return Ok(None);
    }
    Ok(if from <= window {
        Some(current)
    } else {
        previous
            .filter(|(_, from)| *from <= window)
            .map(|(terms, _)| terms)
    })
}

/// The terms of `tenant`'s commitment on `node` in force in `window`, which
/// must be the current window of the finalized head.
pub async fn commitment_in_force<V: ChainVerifier + ?Sized>(
    chain: &V,
    node: &[u8; 32],
    tenant: &[u8; 32],
    window: u64,
) -> Result<Option<Terms>, ChainError> {
    match chain
        .read_storage_finalized(&commitment_key(node, tenant))
        .await?
    {
        None => Ok(None),
        Some(value) => terms_in_force(&value, window),
    }
}

/// The seed drawn at a round's first block, while the chain keeps it.
pub async fn round_seed<V: ChainVerifier + ?Sized>(
    chain: &V,
    round: u64,
) -> Result<Option<[u8; 32]>, ChainError> {
    chain
        .read_storage_finalized(&round_key("RoundSeed", round))
        .await?
        .map(|value| value.as_slice().try_into().map_err(|_| decode("RoundSeed")))
        .transpose()
}

/// A compact-prefixed list of 32-byte accounts.
fn accounts(value: &[u8]) -> Result<Vec<[u8; 32]>, ChainError> {
    Ok(crate::codec::decode_active_validator_set(value)?)
}

/// The committee of `node` in `round`, with each member's current key and
/// service address. A member that recorded no address is left out: it cannot
/// be reached.
pub async fn members<V: ChainVerifier + ?Sized>(
    chain: &V,
    node: &[u8; 32],
    round: u64,
) -> Result<Vec<Member>, ChainError> {
    let candidates = match chain
        .read_storage_finalized(&round_key("RoundValidators", round))
        .await?
    {
        Some(value) => accounts(&value)?,
        None => match chain
            .read_storage_finalized(&crate::codec::active_validator_set_storage_key())
            .await?
        {
            Some(value) => accounts(&value)?,
            None => Vec::new(),
        },
    };
    let seed = round_seed(chain, round).await?;
    let mut out = Vec::new();
    for account in committee(node, round, &candidates, seed.as_ref()) {
        let key = map_storage_key("NetworkValidator", "ServiceAddresses", &account);
        let Some(value) = chain.read_storage_finalized(&key).await? else {
            continue;
        };
        out.push(Member {
            account,
            key: crate::rotation::present_key(chain, &account).await?,
            address: service_address(&value)?,
        });
    }
    Ok(out)
}

/// A bounded byte string of at most 128 bytes: its compact length, then it.
fn service_address(value: &[u8]) -> Result<String, ChainError> {
    let (length, at) = match value {
        [first, ..] if first & 3 == 0 => (usize::from(first >> 2), 1),
        [first, second, ..] if first & 3 == 1 => {
            (usize::from(u16::from_le_bytes([*first, *second]) >> 2), 2)
        }
        _ => return Err(decode("a service address")),
    };
    let bytes = value
        .get(at..)
        .filter(|bytes| bytes.len() == length && length <= 128)
        .ok_or_else(|| decode("a service address"))?;
    String::from_utf8(bytes.to_vec()).map_err(|_| decode("a service address"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The vector of pallet-storage's the_challenge_draw_is_the_documented_hash.
    #[test]
    fn the_draw_is_the_pallets() {
        let windows: Vec<u64> = (0..100)
            .filter(|window| drawn(&[0x11; 32], *window, &[0x22; 32]))
            .collect();
        assert_eq!(windows, [4, 8, 37, 57, 80]);
    }

    #[test]
    fn the_terms_in_force_follow_the_pallets_rule() {
        let terms = |leaves: u64, from: u64| {
            [
                &1u64.to_le_bytes()[..],
                &[9; 32],
                &leaves.to_le_bytes(),
                &from.to_le_bytes(),
            ]
            .concat()
        };
        let record = |previous: Option<Vec<u8>>, ending: Option<u64>| {
            let mut out = terms(20, 10);
            match previous {
                Some(previous) => out.extend([vec![1], previous].concat()),
                None => out.push(0),
            }
            match ending {
                Some(window) => out.extend([&[1][..], &window.to_le_bytes()].concat()),
                None => out.push(0),
            }
            out.extend([0; 36]);
            out
        };
        let leaves = |value: &[u8], window| {
            terms_in_force(value, window)
                .unwrap()
                .map(|terms| terms.leaves)
        };
        assert_eq!(leaves(&record(None, None), 9), None);
        assert_eq!(leaves(&record(None, None), 10), Some(20));
        assert_eq!(leaves(&record(Some(terms(10, 3)), None), 9), Some(10));
        assert_eq!(leaves(&record(Some(terms(10, 3)), None), 2), None);
        assert_eq!(leaves(&record(None, Some(12)), 11), Some(20));
        assert_eq!(leaves(&record(None, Some(12)), 12), None);
        assert!(terms_in_force(&terms(20, 10), 11).is_err());
    }
}
