//! Key rotation (ADR-049 Amendment 6): the call bytes of `pallet-keys`, and
//! the submission of this Agent's own rotation.
//!
//! The provider's records stay keyed by its first account. After a rotation
//! the present key signs for it through `act_as`, which
//! [`crate::submit::sign_and_submit`] adds by itself.

use agent_core::errors::IdentityError;
use agent_core::identity::{Ed25519IdentityManager, IdentityManager};

use crate::bond::providers_storage_key;
use crate::codec::map_storage_key;
use crate::submit::{sign_and_submit, SubmitTiming};
use crate::verifier::{ChainError, ChainVerifier};

/// `pallet-keys`' index in the runtime's `construct_runtime!`.
const KEYS_PALLET: u8 = 27;
const ACT_AS: u8 = 0;
const ROTATE: u8 = 1;
/// The `KeySignature::Ed25519` variant.
const ED25519: u8 = 0;
const DOMAIN: &[u8; 25] = b"openinfra/key-rotation/v1";

/// How many blocks a signed rotation stays valid for, under the runtime's
/// bound of one hour.
const DEADLINE_BLOCKS: u64 = 200;

#[derive(Debug, thiserror::Error)]
pub enum RotationError {
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("this provider is not registered on chain: there is nothing to rotate the key of")]
    NotRegistered,
    #[error(
        "the chain's present key for this provider is not this Agent's key, so this Agent \
         cannot rotate it"
    )]
    NotPresentKey,
    #[error(
        "the rotation was submitted but is not finalized yet: run rotate-key again, and keep \
         the key files as they are"
    )]
    NotFinalized,
    #[error(
        "a key rotation was stopped part way, and the chain does not show its new key yet: run \
         rotate-key again to submit it, and start the Agent once it has finished. Once its \
         deadline has passed, the next start drops it and runs on the current key"
    )]
    NotShownYet,
    #[error("the rotation marker could not be written or removed: {0}")]
    Marker(String),
    #[error("the signing key is rotated, but the encryption key could not be replaced: {0}. Run rotate-key again to finish")]
    Encryption(String),
}

/// (#793): a rotation writes this marker before it adopts the next identity key, and removes it once the
/// encryption key and the ML-DSA seed have been replaced. A marker left at start means a rotation was stopped
/// in between.
///
/// It names the two keys to replace, by the hash of their public halves. A part is done when the file on disk
/// holds another key than the one named, so a restart replaces each of them once, wherever the last run stopped.
pub fn marker_path(key_path: &std::path::Path) -> std::path::PathBuf {
    let mut name = key_path.as_os_str().to_owned();
    name.push(".rotating");
    name.into()
}

const MARKER_TITLE: &str = "rotation in progress";
const MARKER_ENCRYPTION: &str = "replaces encryption key ";
const MARKER_MLDSA: &str = "replaces ML-DSA key ";

/// The keys a rotation replaces besides the identity key. `None` for a key that did not exist.
#[derive(Debug, PartialEq, Eq)]
struct ReplacedKeys {
    encryption: Option<[u8; 32]>,
    mldsa: Option<[u8; 32]>,
}

impl ReplacedKeys {
    fn on_disk(
        identity: &Ed25519IdentityManager,
        encryption_key_path: &std::path::Path,
    ) -> Result<Self, RotationError> {
        Ok(Self {
            encryption: crate::encryption::key_pair_id(encryption_key_path)
                .map_err(|error| RotationError::Encryption(error.to_string()))?,
            mldsa: identity.mldsa_key_id()?,
        })
    }

    fn to_text(&self) -> String {
        let name = |key: &Option<[u8; 32]>| key.map_or("none".to_owned(), hex::encode);
        format!(
            "{MARKER_TITLE}\n{MARKER_ENCRYPTION}{}\n{MARKER_MLDSA}{}\n",
            name(&self.encryption),
            name(&self.mldsa)
        )
    }

    /// `None` for the marker of an earlier version, which names no key.
    fn from_text(text: &str) -> Result<Option<Self>, RotationError> {
        let unreadable = || {
            RotationError::Marker(
                "it is not one this version wrote, and nothing was replaced".to_owned(),
            )
        };
        let name = |value: &str| -> Result<Option<[u8; 32]>, RotationError> {
            if value == "none" {
                return Ok(None);
            }
            let mut key = [0; 32];
            hex::decode_to_slice(value, &mut key).map_err(|_| unreadable())?;
            Ok(Some(key))
        };
        let lines: Vec<&str> = text.lines().collect();
        match lines.as_slice() {
            // An earlier version did not write it in one step: a power cut could leave it empty.
            [] | [MARKER_TITLE] => Ok(None),
            [MARKER_TITLE, encryption, mldsa] => Ok(Some(Self {
                encryption: name(
                    encryption
                        .strip_prefix(MARKER_ENCRYPTION)
                        .ok_or_else(unreadable)?,
                )?,
                mldsa: name(mldsa.strip_prefix(MARKER_MLDSA).ok_or_else(unreadable)?)?,
            })),
            _ => Err(unreadable()),
        }
    }
}

/// Whether a rotation was stopped part way.
pub fn marker_exists(key_path: &std::path::Path) -> bool {
    marker_path(key_path).exists()
}

/// Writes the marker, durably, before the identity key is adopted. A power cut leaves the old marker or the
/// new one.
fn write_marker(
    identity: &Ed25519IdentityManager,
    key_path: &std::path::Path,
    encryption_key_path: &std::path::Path,
) -> Result<ReplacedKeys, RotationError> {
    use std::io::Write;
    let replaced = ReplacedKeys::on_disk(identity, encryption_key_path)?;
    let path = marker_path(key_path);
    let mut staging = path.as_os_str().to_owned();
    staging.push(".new");
    std::fs::File::create(&staging)
        .and_then(|mut file| {
            file.write_all(replaced.to_text().as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&staging, &path))
        .and_then(|()| agent_core::keyfile::sync_directory_of(&path))
        .map_err(|error| RotationError::Marker(error.to_string()))?;
    Ok(replaced)
}

/// Makes the next key this Agent's identity key, and replaces the two keys that go with it, under the marker
/// (ADR-045 Amendment 9 §3, steps 3 to 5). Call it only once the finalized chain shows the next key.
pub fn adopt(
    identity: Ed25519IdentityManager,
    key_path: &std::path::Path,
    encryption_key_path: &std::path::Path,
) -> Result<Ed25519IdentityManager, RotationError> {
    write_marker(&identity, key_path, encryption_key_path)?;
    finish_adopted(identity.adopt_next_key()?, key_path, encryption_key_path)
}

/// Steps 4 and 5: replaces what the marker names and is not replaced yet, then removes the marker.
fn finish_adopted(
    mut identity: Ed25519IdentityManager,
    key_path: &std::path::Path,
    encryption_key_path: &std::path::Path,
) -> Result<Ed25519IdentityManager, RotationError> {
    let text = std::fs::read_to_string(marker_path(key_path))
        .map_err(|error| RotationError::Marker(error.to_string()))?;
    let replaced = match ReplacedKeys::from_text(&text)? {
        Some(replaced) => replaced,
        None => write_marker(&identity, key_path, encryption_key_path)?,
    };
    // Whoever had the old identity key may have had these two.
    let on_disk = ReplacedKeys::on_disk(&identity, encryption_key_path)?;
    if on_disk.encryption == replaced.encryption {
        crate::encryption::replace_key_pair(encryption_key_path)
            .map_err(|error| RotationError::Encryption(error.to_string()))?;
    }
    if on_disk.mldsa == replaced.mldsa {
        identity.replace_mldsa_seed()?;
    }
    clear_marker(key_path)?;
    Ok(identity)
}

/// Removes the marker once both keys are replaced. A marker already gone is not an error.
fn clear_marker(key_path: &std::path::Path) -> Result<(), RotationError> {
    let path = marker_path(key_path);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(RotationError::Marker(error.to_string())),
    }
    // the removal is on disk only once the folder is, or a power cut can bring the marker back.
    std::fs::File::open(agent_core::keyfile::folder_of(&path))
        .and_then(|folder| folder.sync_all())
        .map_err(|error| RotationError::Marker(error.to_string()))
}

/// How often a start re-reads the chain while a rotation may still land.
pub const FINISH_POLL: std::time::Duration = std::time::Duration::from_secs(5);

/// Finishes a rotation stopped part way (#793). Returns `Ok(true)` when it finished one
/// (a key of the Agent was replaced), `Ok(false)` when there was nothing to finish or the
/// rotation can no longer land and the Agent goes on with the key in force.
///
/// The chain is read head first, then the present key, so the deadline is judged at a head no later than
/// the key shown. A rotation the chain shows is finished. While this Agent's own key is shown and the
/// deadline has not passed, or while the chain source has not caught up yet, the call polls until the key lands or the deadline passes. Once it has passed,
/// nothing signed with the next key can land, and the files stay (rotate-key makes a new key). A chain that
/// shows neither key is refused.
pub async fn finish_unfinished<V: ChainVerifier + ?Sized>(
    verifier: &V,
    key_path: &std::path::Path,
    encryption_key_path: &std::path::Path,
    poll: std::time::Duration,
) -> Result<bool, RotationError> {
    let identity = Ed25519IdentityManager::new(key_path.to_path_buf())?;
    loop {
        let Some(next) = identity.next_key()? else {
            if !marker_exists(key_path) {
                return Ok(false);
            }
            finish_adopted(identity, key_path, encryption_key_path)?;
            return Ok(true);
        };
        let account = identity.account().await?;
        let read = async {
            let head = verifier.finalized_head().await?;
            Ok::<_, ChainError>((head, present_key(verifier, &account).await?))
        };
        let (head, present) = match read.await {
            Ok(read) => read,
            // A light client that is still syncing: which key is in force is not known yet. Giving up here
            // would start a new client from nothing at each try.
            Err(error @ (ChainError::NotSynced(_) | ChainError::Timeout)) => {
                tracing::warn!(%error, "a key rotation was stopped part way: waiting for the chain to be readable");
                tokio::time::sleep(poll).await;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        if present == next.public_key() {
            adopt(identity, key_path, encryption_key_path)?;
            return Ok(true);
        }
        if present != own_key(&identity).await? {
            return Err(RotationError::NotPresentKey);
        }
        let lapsed = match identity.next_key_deadline()? {
            Some(deadline) => head.number >= u64::from(deadline),
            None => true,
        };
        if lapsed {
            return Ok(false);
        }
        tokio::time::sleep(poll).await;
    }
}

/// This Agent's current identity key, as bytes.
async fn own_key(identity: &Ed25519IdentityManager) -> Result<[u8; 32], RotationError> {
    let mut own = [0; 32];
    hex::decode_to_slice(identity.get_public_key().await?, &mut own)
        .map_err(|_| IdentityError::InvalidKey)?;
    Ok(own)
}

/// Moves the provider to a new key: writes it to disk, submits the rotation
/// signed by both keys and returns once the finalized chain shows it. The
/// caller then makes it the identity key ([`adopt`]). A run that was interrupted
/// is finished by the next one.
pub async fn rotate_once(
    verifier: &dyn ChainVerifier,
    identity: &Ed25519IdentityManager,
    timing: &SubmitTiming,
) -> Result<(), RotationError> {
    verifier.readiness().await?;
    // Read before the present key: past a deadline at this head, a rotation
    // that is not visible below can no longer land.
    let head = verifier.finalized_head().await?;
    let account = identity.account().await?;
    let mut own = [0; 32];
    hex::decode_to_slice(identity.get_public_key().await?, &mut own)
        .map_err(|_| IdentityError::InvalidKey)?;
    let present = present_key(verifier, &account).await?;
    if let Some(next) = identity.next_key()? {
        if present == next.public_key() {
            return Ok(());
        }
    }
    if present != own {
        return Err(RotationError::NotPresentKey);
    }
    if verifier
        .read_storage_finalized(&providers_storage_key(&account))
        .await?
        .is_none()
    {
        return Err(RotationError::NotRegistered);
    }

    // The key of an earlier attempt is used again only while that attempt can
    // still land. After that it may have been read by whoever the rotation is
    // meant to shut out, so a new one is made.
    let (next, deadline) = match (identity.next_key()?, identity.next_key_deadline()?) {
        (Some(next), Some(deadline)) if head.number < u64::from(deadline) => (next, deadline),
        _ => {
            let deadline = u32::try_from(head.number + DEADLINE_BLOCKS)
                .map_err(|_| ChainError::Source("the block number is not a u32".to_owned()))?;
            (identity.generate_next_key(deadline)?, deadline)
        }
    };
    let new_key = next.public_key();
    let rotations = match verifier
        .read_storage_finalized(&map_storage_key("Keys", "Rotations", &account))
        .await?
    {
        None => 0,
        Some(bytes) => u32::from_le_bytes(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| ChainError::Source("Keys.Rotations is not a u32".to_owned()))?,
        ),
    };
    let message = rotation_message(
        &verifier.signing_genesis_hash().await?,
        &account,
        &present,
        &new_key,
        rotations,
        deadline,
    );
    let call = rotate_call(&new_key, deadline, &next.sign(&message));
    sign_and_submit(verifier, identity, &account, &call).await?;

    let until = tokio::time::Instant::now() + timing.finality_wait;
    loop {
        match present_key(verifier, &account).await {
            Ok(key) if key == new_key => return Ok(()),
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "reading the present key; still waiting"),
        }
        if tokio::time::Instant::now() >= until {
            return Err(RotationError::NotFinalized);
        }
        tokio::time::sleep(timing.poll_interval).await;
    }
}

/// The key that acts for `account` at the finalized head: its own until it has
/// rotated.
pub async fn present_key<V: ChainVerifier + ?Sized>(
    verifier: &V,
    account: &[u8; 32],
) -> Result<[u8; 32], ChainError> {
    match verifier
        .read_storage_finalized(&map_storage_key("Keys", "CurrentKey", account))
        .await?
    {
        None => Ok(*account),
        Some(bytes) => bytes
            .as_slice()
            .try_into()
            .map_err(|_| ChainError::Source("Keys.CurrentKey is not an account".to_owned())),
    }
}

/// The account that `key` was rotated in for and is in force for, if it is one.
pub async fn identity_of<V: ChainVerifier + ?Sized>(
    verifier: &V,
    key: &[u8; 32],
) -> Result<Option<[u8; 32]>, ChainError> {
    verifier
        .read_storage_finalized(&map_storage_key("Keys", "IdentityOfKey", key))
        .await?
        .map(|bytes| {
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| ChainError::Source("Keys.IdentityOfKey is not an account".to_owned()))
        })
        .transpose()
}

/// Whether `key` signed for an account and was replaced. An account's own
/// first key is not listed here: [`present_key`] says that it was.
pub async fn is_retired<V: ChainVerifier + ?Sized>(
    verifier: &V,
    key: &[u8; 32],
) -> Result<bool, ChainError> {
    Ok(verifier
        .read_storage_finalized(&map_storage_key("Keys", "RetiredKeys", key))
        .await?
        .is_some())
}

/// A key an account rotated away from, and the block at which it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PastKey {
    pub key: [u8; 32],
    pub replaced_at: u64,
}

/// The keys `account` rotated away from less than `window` blocks before
/// `finalized`, the latest first and at most `limit`, from `Keys::KeyHistory`.
/// An entry that is missing or does not decode is an error, never a key that
/// was not replaced.
pub async fn replaced_keys<V: ChainVerifier + ?Sized>(
    verifier: &V,
    account: &[u8; 32],
    finalized: u64,
    window: u64,
    limit: usize,
) -> Result<Vec<PastKey>, ChainError> {
    let rotations = u32::try_from(rotations_of(verifier, account).await?)
        .map_err(|_| ChainError::Source("Keys.Rotations is not a u32".to_owned()))?;
    let mut replaced = Vec::new();
    for rotation in (0..rotations).rev() {
        if replaced.len() == limit {
            break;
        }
        let bytes = verifier
            .read_storage_finalized(&key_history_storage_key(account, rotation))
            .await?
            .ok_or_else(|| ChainError::Source("Keys.KeyHistory has no entry".to_owned()))?;
        // `key`, `from`, `to`.
        if bytes.len() != 40 {
            return Err(ChainError::Source(
                "Keys.KeyHistory is not a past key".to_owned(),
            ));
        }
        let mut key = [0; 32];
        key.copy_from_slice(&bytes[..32]);
        let mut to = [0; 4];
        to.copy_from_slice(&bytes[36..]);
        let replaced_at = u64::from(u32::from_le_bytes(to));
        // The earlier ones were replaced earlier still.
        if finalized >= replaced_at.saturating_add(window) {
            break;
        }
        replaced.push(PastKey { key, replaced_at });
    }
    Ok(replaced)
}

/// `Keys::KeyHistory[account][rotation]` (`Blake2_128Concat`, then
/// `Twox64Concat`), as Go's `keyHistoryStorageKey` builds it.
pub fn key_history_storage_key(account: &[u8; 32], rotation: u32) -> Vec<u8> {
    let index = rotation.to_le_bytes();
    let mut key = map_storage_key("Keys", "KeyHistory", account);
    key.extend_from_slice(&twox_hash::XxHash64::oneshot(0, &index).to_le_bytes());
    key.extend_from_slice(&index);
    key
}

/// `Keys::Rotations[account]` at the finalized head: how many times the account has rotated, 0 before the first.
/// The key in force for `account` and its rotation counter, read at one finalized head: the head is read before
/// and after the two reads, and the reads are kept only when the head did not move. Three tries.
pub async fn key_in_force<V: ChainVerifier + ?Sized>(
    verifier: &V,
    account: &[u8; 32],
) -> Result<([u8; 32], u64), ChainError> {
    for _ in 0..3 {
        let before = verifier.finalized_head().await?;
        let present = present_key(verifier, account).await?;
        let rotations = rotations_of(verifier, account).await?;
        let after = verifier.finalized_head().await?;
        if before.number == after.number && before.hash == after.hash {
            return Ok((present, rotations));
        }
    }
    Err(ChainError::Source(
        "the finalized head kept moving while the key in force was read".to_owned(),
    ))
}

pub async fn rotations_of<V: ChainVerifier + ?Sized>(
    verifier: &V,
    account: &[u8; 32],
) -> Result<u64, ChainError> {
    match verifier
        .read_storage_finalized(&map_storage_key("Keys", "Rotations", account))
        .await?
    {
        None => Ok(0),
        Some(bytes) => {
            let counter = u32::from_le_bytes(
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| ChainError::Source("Keys.Rotations is not a u32".to_owned()))?,
            );
            Ok(u64::from(counter))
        }
    }
}

/// `Keys::act_as(identity, call)`: `call` dispatched as `identity`.
pub fn act_as_call(identity: &[u8; 32], call: &[u8]) -> Vec<u8> {
    let mut wrapped = Vec::with_capacity(2 + 32 + call.len());
    wrapped.extend_from_slice(&[KEYS_PALLET, ACT_AS]);
    wrapped.extend_from_slice(identity);
    wrapped.extend_from_slice(call);
    wrapped
}

/// What both keys of a rotation sign.
pub fn rotation_message(
    genesis: &[u8; 32],
    identity: &[u8; 32],
    present_key: &[u8; 32],
    new_key: &[u8; 32],
    rotations: u32,
    deadline: u32,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(DOMAIN.len() + 4 * 32 + 8);
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(genesis);
    message.extend_from_slice(identity);
    message.extend_from_slice(present_key);
    message.extend_from_slice(new_key);
    message.extend_from_slice(&rotations.to_le_bytes());
    message.extend_from_slice(&deadline.to_le_bytes());
    message
}

/// `Keys::rotate(new_key, deadline, signature)` with an Ed25519 new key.
pub fn rotate_call(new_key: &[u8; 32], deadline: u32, signature: &[u8; 64]) -> Vec<u8> {
    let mut call = vec![KEYS_PALLET, ROTATE];
    call.extend_from_slice(new_key);
    call.extend_from_slice(&deadline.to_le_bytes());
    call.push(ED25519);
    call.extend_from_slice(signature);
    call
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestChain;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use std::time::Duration;

    fn timing() -> SubmitTiming {
        SubmitTiming {
            finality_wait: Duration::from_millis(20),
            poll_interval: Duration::from_millis(5),
            ..SubmitTiming::default()
        }
    }

    /// The default key path is `identity.key`, with no directory part, so the marker's parent is empty. The
    /// directory sync must then use the current directory. It opened "" and failed with "No such file or
    /// directory" after the rotation had landed, which left the Agent between two keys.
    /// The same bytes as Go's `keyHistoryStorageKey` for that account and
    /// rotation.
    #[test]
    fn the_history_key_is_the_one_go_builds() {
        assert_eq!(
            hex::encode(key_history_storage_key(&[7; 32], 3)),
            "9f99a2ce711f3a31b2fc05604c93f17984e48c126dfa2f70b2e8f24fdc7ee797\
             ddd6249d8a7334cf5ea37d21811e66710707070707070707070707070707070707070707070707070707070707070707\
             bfb27f1eaef06bb903000000"
        );
    }

    #[tokio::test]
    async fn replaced_keys_are_the_ones_of_the_window_the_latest_first() {
        let chain = TestChain::new();
        let account = [1; 32];
        let entry = |key: u8, to: u32| {
            let mut bytes = vec![key; 32];
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&to.to_le_bytes());
            bytes
        };
        let set = |key: Vec<u8>, value: Vec<u8>| {
            chain.storage.lock().unwrap().insert(key, value);
        };
        assert!(replaced_keys(&chain, &account, 100, 50, 4)
            .await
            .unwrap()
            .is_empty());
        set(
            map_storage_key("Keys", "Rotations", &account),
            3u32.to_le_bytes().to_vec(),
        );
        set(key_history_storage_key(&account, 0), entry(1, 10));
        set(key_history_storage_key(&account, 1), entry(2, 60));
        set(key_history_storage_key(&account, 2), entry(3, 90));
        let past = |key: u8, replaced_at| PastKey {
            key: [key; 32],
            replaced_at,
        };
        assert_eq!(
            replaced_keys(&chain, &account, 100, 50, 4).await.unwrap(),
            vec![past(3, 90), past(2, 60)]
        );
        // The window of the key replaced at 60 ends at 110.
        assert_eq!(
            replaced_keys(&chain, &account, 110, 50, 4).await.unwrap(),
            vec![past(3, 90)]
        );
        assert_eq!(
            replaced_keys(&chain, &account, 100, 1_000, 2)
                .await
                .unwrap(),
            vec![past(3, 90), past(2, 60)]
        );
        set(key_history_storage_key(&account, 2), vec![3; 36]);
        assert!(replaced_keys(&chain, &account, 100, 50, 4).await.is_err());
        chain
            .storage
            .lock()
            .unwrap()
            .remove(&key_history_storage_key(&account, 2));
        assert!(replaced_keys(&chain, &account, 100, 50, 4).await.is_err());
    }

    #[test]
    fn a_marker_for_a_key_path_with_no_directory_part_is_written_and_cleared() {
        struct Removed(std::path::PathBuf);
        impl Drop for Removed {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let key_path =
            std::path::PathBuf::from(format!("marker-bare-key-{}.key", std::process::id()));
        let _cleanup = [Removed(marker_path(&key_path)), Removed(key_path.clone())];
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let encryption = std::path::PathBuf::from("marker-bare-key-no-encryption.key");
        write_marker(&identity, &key_path, &encryption)
            .expect("the marker is written for a bare key path");
        assert!(marker_exists(&key_path));
        clear_marker(&key_path).expect("the marker is cleared");
        assert!(!marker_exists(&key_path));
    }

    /// A chain source that has not caught up yet is waited for: giving up would start a new one from nothing.
    #[tokio::test]
    async fn a_stopped_rotation_waits_for_a_chain_that_is_not_readable_yet() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("identity.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let account = identity.account().await.expect("account");
        let next = identity.generate_next_key(300).expect("the next key");
        let chain = std::sync::Arc::new(TestChain::new());
        chain.storage.lock().unwrap().insert(
            map_storage_key("Keys", "CurrentKey", &account),
            next.public_key().to_vec(),
        );
        chain
            .fail_reads
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let caught_up = std::sync::Arc::clone(&chain);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            caught_up
                .fail_reads
                .store(false, std::sync::atomic::Ordering::SeqCst);
        });
        assert!(finish_unfinished(
            chain.as_ref(),
            &key_path,
            &dir.path().join("encryption.key"),
            std::time::Duration::from_millis(5)
        )
        .await
        .expect("finished once the chain is readable"));
    }

    /// An operator stuck between two keys: the chain shows the new key, the key file still holds the old one,
    /// and the `.next` key and the `.rotating` marker are on disk. The key path is a bare file name, as the
    /// default is. The next run finishes the rotation and does not make a new one.
    #[tokio::test]
    async fn an_operator_stuck_between_two_keys_on_a_bare_key_path_is_finished_without_a_new_rotation(
    ) {
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Ok(entries) = std::fs::read_dir(".") {
                    for entry in entries.flatten() {
                        if entry.file_name().to_string_lossy().starts_with(&self.0) {
                            let _ = std::fs::remove_file(entry.path());
                        }
                    }
                }
            }
        }
        let stem = format!("stuck-bare-{}", std::process::id());
        let _cleanup = Cleanup(stem.clone());
        let key_path = std::path::PathBuf::from(format!("{stem}.key"));
        let encryption = std::path::PathBuf::from(format!("{stem}-enc.key"));
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let account = identity.account().await.expect("account");
        let chain = TestChain::new();
        chain
            .storage
            .lock()
            .unwrap()
            .insert(providers_storage_key(&account), vec![0]);
        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotFinalized)
        ));
        let next = identity
            .next_key()
            .expect("next")
            .expect("kept")
            .public_key();
        chain.storage.lock().unwrap().insert(
            map_storage_key("Keys", "CurrentKey", &account),
            next.to_vec(),
        );
        write_marker(&identity, &key_path, &encryption).expect("the marker is written");
        let submitted = chain.submission_count();

        assert!(finish_unfinished(
            &chain,
            &key_path,
            &encryption,
            std::time::Duration::from_millis(5)
        )
        .await
        .expect("finished"));
        let adopted = Ed25519IdentityManager::new(key_path.clone()).expect("reload");
        assert_eq!(
            adopted.get_public_key().await.expect("key"),
            hex::encode(next)
        );
        assert!(!marker_exists(&key_path));
        assert_eq!(
            chain.submission_count(),
            submitted,
            "no new rotation was made"
        );
    }

    #[tokio::test]
    async fn a_rotation_is_signed_by_the_new_key_and_an_interrupted_one_is_finished() {
        let directory = tempfile::tempdir().expect("tempdir");
        let identity = Ed25519IdentityManager::generate(directory.path().join("identity.key"))
            .expect("generate");
        let account = identity.account().await.expect("account");
        let chain = TestChain::new();

        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotRegistered)
        ));
        assert!(identity.next_key().expect("next").is_none());

        chain
            .storage
            .lock()
            .unwrap()
            .insert(providers_storage_key(&account), vec![0]);
        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotFinalized)
        ));
        let new_key = identity
            .next_key()
            .expect("next")
            .expect("kept")
            .public_key();
        let extrinsic = chain.submitted_extrinsics().pop().expect("submitted");
        // rotate(new_key, head + 200, Ed25519 signature) is the extrinsic's tail.
        let call = &extrinsic[extrinsic.len() - 103..];
        assert_eq!(&call[..2], &[27, 1]);
        assert_eq!(&call[2..34], &new_key);
        assert_eq!(&call[34..38], &300u32.to_le_bytes());
        assert_eq!(call[38], 0);
        let message = rotation_message(&[0xaa; 32], &account, &account, &new_key, 0, 300);
        let signature = Signature::from_slice(&call[39..]).expect("signature");
        VerifyingKey::from_bytes(&new_key)
            .expect("new key")
            .verify(&message, &signature)
            .expect("the new key signed the message");

        // Run again while the first one can still land: the same key, and no
        // later deadline.
        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotFinalized)
        ));
        let again = chain.submitted_extrinsics().pop().expect("submitted");
        let again = &again[again.len() - 103..];
        assert_eq!(&again[2..38], &call[2..38]);

        // The chain took it after all: the next run submits nothing more.
        chain.storage.lock().unwrap().insert(
            map_storage_key("Keys", "CurrentKey", &account),
            new_key.to_vec(),
        );
        rotate_once(&chain, &identity, &timing())
            .await
            .expect("finished");
        assert_eq!(chain.submission_count(), 2);
    }

    #[tokio::test]
    async fn an_attempt_that_can_no_longer_land_is_given_a_new_key() {
        let directory = tempfile::tempdir().expect("tempdir");
        let identity = Ed25519IdentityManager::generate(directory.path().join("identity.key"))
            .expect("generate");
        let account = identity.account().await.expect("account");
        let chain = TestChain::new();
        chain
            .storage
            .lock()
            .unwrap()
            .insert(providers_storage_key(&account), vec![0]);
        // The chain is at block 100: a rotation due by then has expired.
        let stale = identity.generate_next_key(100).expect("stale").public_key();

        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotFinalized)
        ));
        let fresh = identity
            .next_key()
            .expect("next")
            .expect("kept")
            .public_key();
        assert_ne!(fresh, stale);
        assert_eq!(identity.next_key_deadline().expect("deadline"), Some(300));
        let extrinsic = chain.submitted_extrinsics().pop().expect("submitted");
        assert_eq!(&extrinsic[extrinsic.len() - 101..][..32], &fresh);
    }

    /// ADR-049 Amendment 6: the validator allowlist holds present keys.
    #[tokio::test]
    async fn a_rotated_validator_is_listed_by_its_present_key() {
        let chain = TestChain::new();
        // Two identities, the second rotated: a compact length, then the accounts.
        let mut set = vec![2 << 2];
        set.extend_from_slice(&[1; 32]);
        set.extend_from_slice(&[2; 32]);
        chain
            .storage
            .lock()
            .unwrap()
            .insert(crate::codec::active_validator_set_storage_key(), set);
        chain
            .storage
            .lock()
            .unwrap()
            .insert(map_storage_key("Keys", "CurrentKey", &[2; 32]), vec![3; 32]);
        assert_eq!(
            chain.read_active_validator_set().await.expect("read"),
            vec![[1; 32], [3; 32]]
        );
    }

    /// (#793): a rotation stopped after its submission is finished by the next start, once the chain shows the
    /// next key; the start then has nothing more to finish.
    #[tokio::test]
    async fn an_interrupted_rotation_is_finished_before_start_once_the_chain_shows_the_key() {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_path = directory.path().join("identity.key");
        let encryption = directory.path().join("encryption.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let account = identity.account().await.expect("account");
        let chain = TestChain::new();
        chain
            .storage
            .lock()
            .unwrap()
            .insert(providers_storage_key(&account), vec![0]);
        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotFinalized)
        ));
        let next = identity
            .next_key()
            .expect("next")
            .expect("kept")
            .public_key();
        chain.storage.lock().unwrap().insert(
            map_storage_key("Keys", "CurrentKey", &account),
            next.to_vec(),
        );

        assert!(finish_unfinished(
            &chain,
            &key_path,
            &encryption,
            std::time::Duration::from_millis(5)
        )
        .await
        .expect("finished"));
        let adopted = Ed25519IdentityManager::new(key_path.clone()).expect("reload");
        assert_eq!(
            adopted.get_public_key().await.expect("key"),
            hex::encode(next)
        );
        assert!(!marker_exists(&key_path));
        assert!(!finish_unfinished(
            &chain,
            &key_path,
            &encryption,
            std::time::Duration::from_millis(5)
        )
        .await
        .expect("nothing left"));
    }

    /// #793: a rotation that never reached the chain does not keep the Agent stopped. Once its
    /// deadline has passed at the finalized head, the start goes on with the key in force, and the files stay.
    #[tokio::test]
    async fn a_rotation_that_never_landed_starts_with_the_key_in_force_after_its_deadline() {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_path = directory.path().join("identity.key");
        let encryption = directory.path().join("encryption.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let account = identity.account().await.expect("account");
        let before = identity.get_public_key().await.expect("key");
        let chain = TestChain::new();
        chain
            .storage
            .lock()
            .unwrap()
            .insert(providers_storage_key(&account), vec![0]);
        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotFinalized)
        ));
        let deadline = identity
            .next_key_deadline()
            .expect("deadline")
            .expect("set");

        // Past the deadline at the finalized head: the start does not wait and goes on.
        chain
            .finalized_number
            .store(u64::from(deadline), std::sync::atomic::Ordering::SeqCst);
        assert!(!finish_unfinished(
            &chain,
            &key_path,
            &encryption,
            std::time::Duration::from_millis(5)
        )
        .await
        .expect("nothing to finish: the key in force is used"));
        assert!(
            identity.next_key().expect("next").is_some(),
            "the files stay"
        );
        assert!(identity.next_key_deadline().expect("deadline").is_some());
        assert!(!marker_exists(&key_path));
        assert_eq!(
            Ed25519IdentityManager::new(key_path.clone())
                .expect("reload")
                .get_public_key()
                .await
                .expect("key"),
            before
        );
    }

    /// #793: a next key with no deadline on disk does not keep the Agent stopped either.
    #[tokio::test]
    async fn a_rotation_without_a_deadline_on_disk_starts_with_the_key_in_force() {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_path = directory.path().join("identity.key");
        let encryption = directory.path().join("encryption.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let account = identity.account().await.expect("account");
        let chain = TestChain::new();
        chain
            .storage
            .lock()
            .unwrap()
            .insert(providers_storage_key(&account), vec![0]);
        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotFinalized)
        ));
        let mut deadline_file = key_path.clone().into_os_string();
        deadline_file.push(".next.deadline");
        std::fs::remove_file(std::path::PathBuf::from(deadline_file)).expect("remove");

        assert!(!finish_unfinished(
            &chain,
            &key_path,
            &encryption,
            std::time::Duration::from_millis(5)
        )
        .await
        .expect("starts with the key in force"));
        assert!(
            identity.next_key().expect("next").is_some(),
            "the files stay"
        );
    }

    /// (#793): a chain that shows neither this Agent's key nor the next one refuses the start, and
    /// nothing is adopted.
    #[tokio::test]
    async fn a_start_is_refused_while_the_chain_shows_neither_key() {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_path = directory.path().join("identity.key");
        let encryption = directory.path().join("encryption.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let account = identity.account().await.expect("account");
        let chain = TestChain::new();
        chain
            .storage
            .lock()
            .unwrap()
            .insert(providers_storage_key(&account), vec![0]);
        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotFinalized)
        ));
        let before = identity.get_public_key().await.expect("key");
        chain.storage.lock().unwrap().insert(
            map_storage_key("Keys", "CurrentKey", &account),
            [0x99; 32].to_vec(),
        );

        assert!(matches!(
            finish_unfinished(
                &chain,
                &key_path,
                &encryption,
                std::time::Duration::from_millis(5)
            )
            .await,
            Err(RotationError::NotPresentKey)
        ));
        assert!(
            identity.next_key().expect("next").is_some(),
            "the next key is kept"
        );
        assert!(!marker_exists(&key_path));
        assert_eq!(
            Ed25519IdentityManager::new(key_path.clone())
                .expect("reload")
                .get_public_key()
                .await
                .expect("key"),
            before
        );
    }

    /// (#793): while this Agent's key is shown and the deadline has not passed, the start waits, and
    /// goes on with the new key once the chain shows it.
    #[tokio::test]
    async fn a_start_waits_for_the_key_to_land_before_the_deadline() {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_path = directory.path().join("identity.key");
        let encryption = directory.path().join("encryption.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let account = identity.account().await.expect("account");
        let chain = TestChain::new();
        chain
            .storage
            .lock()
            .unwrap()
            .insert(providers_storage_key(&account), vec![0]);
        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotFinalized)
        ));
        let next = identity.next_key().expect("next").expect("present");
        let next_public = next.public_key();
        let landing = async {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            chain.storage.lock().unwrap().insert(
                map_storage_key("Keys", "CurrentKey", &account),
                next_public.to_vec(),
            );
        };
        let (finished, ()) = tokio::join!(
            finish_unfinished(
                &chain,
                &key_path,
                &encryption,
                std::time::Duration::from_millis(5)
            ),
            landing
        );
        assert!(finished.expect("finished"), "the rotation is finished");
        assert_eq!(
            Ed25519IdentityManager::new(key_path.clone())
                .expect("reload")
                .get_public_key()
                .await
                .expect("key"),
            hex::encode(next_public)
        );
        assert!(!marker_exists(&key_path));
    }

    /// (#793): a stop between the adoption and the replacement of the encryption key leaves the marker; the next
    /// start replaces the encryption key and removes the marker, and does not submit a new rotation.
    #[tokio::test]
    async fn a_stop_after_the_adoption_is_finished_by_the_next_start() {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_path = directory.path().join("identity.key");
        let encryption = directory.path().join("encryption.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let account = identity.account().await.expect("account");
        let chain = TestChain::new();
        chain
            .storage
            .lock()
            .unwrap()
            .insert(providers_storage_key(&account), vec![0]);
        assert!(matches!(
            rotate_once(&chain, &identity, &timing()).await,
            Err(RotationError::NotFinalized)
        ));
        let next = identity
            .next_key()
            .expect("next")
            .expect("kept")
            .public_key();
        chain.storage.lock().unwrap().insert(
            map_storage_key("Keys", "CurrentKey", &account),
            next.to_vec(),
        );
        let submitted = chain.submission_count();
        write_marker(&identity, &key_path, &encryption).expect("marker");
        identity.adopt_next_key().expect("adopted");

        assert!(finish_unfinished(
            &chain,
            &key_path,
            &encryption,
            std::time::Duration::from_millis(5)
        )
        .await
        .expect("finished"));
        assert!(!marker_exists(&key_path));
        assert_eq!(
            chain.submission_count(),
            submitted,
            "nothing is submitted again"
        );
    }

    /// An Agent with its three keys on disk, and a rotation the chain has taken.
    struct Rotating {
        _directory: tempfile::TempDir,
        chain: TestChain,
        key_path: std::path::PathBuf,
        encryption: std::path::PathBuf,
        identity: Ed25519IdentityManager,
        before: ReplacedKeys,
        composite: Vec<u8>,
        old_encryption_seed: Vec<u8>,
    }

    async fn rotating() -> Rotating {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_path = directory.path().join("identity.key");
        let encryption = directory.path().join("encryption.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let composite = identity
            .composite_identity()
            .expect("composite")
            .public_key();
        crate::encryption::load_or_generate_key_pair(&encryption).expect("encryption key");
        let next = identity.generate_next_key(100).expect("next").public_key();
        let account = identity.account().await.expect("account");
        let chain = TestChain::new();
        chain.storage.lock().unwrap().insert(
            map_storage_key("Keys", "CurrentKey", &account),
            next.to_vec(),
        );
        Rotating {
            before: ReplacedKeys::on_disk(&identity, &encryption).expect("keys"),
            old_encryption_seed: std::fs::read(&encryption).expect("seed"),
            _directory: directory,
            chain,
            key_path,
            encryption,
            identity,
            composite,
        }
    }

    /// Both keys are new, the replaced encryption seed is kept once, and the marker is gone.
    fn assert_each_key_replaced_once(
        after: &ReplacedKeys,
        before: &ReplacedKeys,
        encryption: &std::path::Path,
        old_encryption_seed: &[u8],
        key_path: &std::path::Path,
    ) {
        assert!(after.encryption.is_some() && after.encryption != before.encryption);
        assert!(after.mldsa.is_some() && after.mldsa != before.mldsa);
        assert_eq!(
            std::fs::read(crate::encryption::previous_key_path(encryption)).expect("previous"),
            old_encryption_seed,
            "only the seed in force before the rotation is kept"
        );
        assert!(!marker_exists(key_path));
    }

    #[tokio::test]
    async fn a_rotation_replaces_the_encryption_key_and_the_ml_dsa_seed() {
        let r = rotating().await;
        let identity = adopt(r.identity, &r.key_path, &r.encryption).expect("adopted");
        let after = ReplacedKeys::on_disk(&identity, &r.encryption).expect("keys");
        assert_each_key_replaced_once(
            &after,
            &r.before,
            &r.encryption,
            &r.old_encryption_seed,
            &r.key_path,
        );
        assert_eq!(
            identity.retired_composite_keys().expect("history"),
            vec![r.composite]
        );
    }

    /// Wherever the last run stopped, the next start replaces what is left, and nothing a second time.
    #[tokio::test]
    async fn a_stop_after_any_step_replaces_each_key_once() {
        for done in 0..=3 {
            let r = rotating().await;
            write_marker(&r.identity, &r.key_path, &r.encryption).expect("marker");
            let mut reached = None;
            if done >= 1 {
                let mut identity = r.identity.adopt_next_key().expect("adopted");
                if done >= 2 {
                    crate::encryption::replace_key_pair(&r.encryption).expect("encryption");
                }
                if done >= 3 {
                    identity.replace_mldsa_seed().expect("seed");
                }
                reached = Some(ReplacedKeys::on_disk(&identity, &r.encryption).expect("keys"));
            }
            assert!(finish_unfinished(
                &r.chain,
                &r.key_path,
                &r.encryption,
                std::time::Duration::from_millis(5)
            )
            .await
            .expect("finished"));

            let identity = Ed25519IdentityManager::new(r.key_path.clone()).expect("reload");
            let after = ReplacedKeys::on_disk(&identity, &r.encryption).expect("keys");
            assert_each_key_replaced_once(
                &after,
                &r.before,
                &r.encryption,
                &r.old_encryption_seed,
                &r.key_path,
            );
            assert_eq!(
                identity.retired_composite_keys().expect("history"),
                vec![r.composite],
                "stopped after step {done}"
            );
            if let Some(reached) = reached {
                assert!(done < 2 || after.encryption == reached.encryption);
                assert!(done < 3 || after.mldsa == reached.mldsa);
            }
        }
    }

    /// The marker of an earlier version names no key: both are replaced.
    #[tokio::test]
    async fn a_marker_that_names_no_key_replaces_both() {
        for text in ["rotation in progress\n", ""] {
            let r = rotating().await;
            std::fs::write(marker_path(&r.key_path), text).expect("marker");
            r.identity.adopt_next_key().expect("adopted");
            assert!(finish_unfinished(
                &r.chain,
                &r.key_path,
                &r.encryption,
                std::time::Duration::from_millis(5)
            )
            .await
            .expect("finished"));
            let identity = Ed25519IdentityManager::new(r.key_path.clone()).expect("reload");
            assert_each_key_replaced_once(
                &ReplacedKeys::on_disk(&identity, &r.encryption).expect("keys"),
                &r.before,
                &r.encryption,
                &r.old_encryption_seed,
                &r.key_path,
            );
        }
    }

    #[tokio::test]
    async fn a_marker_that_cannot_be_read_replaces_nothing_and_stays() {
        let r = rotating().await;
        std::fs::write(
            marker_path(&r.key_path),
            "rotation in progress\nreplaces encryption key 12\nreplaces ML-DSA key none\n",
        )
        .expect("marker");
        r.identity.adopt_next_key().expect("adopted");
        assert!(matches!(
            finish_unfinished(
                &r.chain,
                &r.key_path,
                &r.encryption,
                std::time::Duration::from_millis(5)
            )
            .await,
            Err(RotationError::Marker(_))
        ));
        let identity = Ed25519IdentityManager::new(r.key_path.clone()).expect("reload");
        assert_eq!(
            ReplacedKeys::on_disk(&identity, &r.encryption).expect("keys"),
            r.before
        );
        assert!(marker_exists(&r.key_path));
    }
}
