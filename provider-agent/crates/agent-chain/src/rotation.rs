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
         rotate-key again, and start the Agent once it has finished"
    )]
    NotShownYet,
    #[error("the rotation marker could not be written or removed: {0}")]
    Marker(String),
    #[error("the encryption key could not be replaced: {0}")]
    Encryption(String),
}

/// RA8 (#793): a rotation writes this marker before it adopts the next identity key, and removes it once the
/// encryption key has been replaced. A marker left at start means a rotation was stopped in between.
pub fn marker_path(key_path: &std::path::Path) -> std::path::PathBuf {
    let mut name = key_path.as_os_str().to_owned();
    name.push(".rotating");
    name.into()
}

/// Whether a rotation was stopped part way (RA8).
pub fn marker_exists(key_path: &std::path::Path) -> bool {
    marker_path(key_path).exists()
}

/// Writes the marker, durably, before the identity key is adopted (RA8).
pub fn write_marker(key_path: &std::path::Path) -> Result<(), RotationError> {
    let path = marker_path(key_path);
    std::fs::write(&path, b"rotation in progress\n")
        .and_then(|()| std::fs::File::open(&path)?.sync_all())
        .and_then(|()| match path.parent() {
            Some(dir) => std::fs::File::open(dir)?.sync_all(),
            None => Ok(()),
        })
        .map_err(|error| RotationError::Marker(error.to_string()))
}

/// Removes the marker once the encryption key is replaced (RA8). A marker already gone is not an error.
pub fn clear_marker(key_path: &std::path::Path) -> Result<(), RotationError> {
    match std::fs::remove_file(marker_path(key_path)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(RotationError::Marker(error.to_string())),
    }
}

/// RA8 (#793): finishes a rotation that was stopped part way, before the Agent starts. Until the chain shows the next
/// identity key as present, the Agent would sign with a key the chain no longer accepts, so the start is refused.
/// Once it shows it, the key is adopted (with the marker written first) and the encryption key is replaced, then
/// the marker is removed. Returns whether anything was finished, so the caller can ask for a fresh start.
pub async fn finish_unfinished<V: ChainVerifier + ?Sized>(
    verifier: &V,
    key_path: &std::path::Path,
    encryption_key_path: &std::path::Path,
) -> Result<bool, RotationError> {
    let identity = Ed25519IdentityManager::new(key_path.to_path_buf())?;
    let next = identity.next_key()?;
    if next.is_none() && !marker_exists(key_path) {
        return Ok(false);
    }
    if let Some(next) = next {
        let account = identity.account().await?;
        if present_key(verifier, &account).await? != next.public_key() {
            return Err(RotationError::NotShownYet);
        }
        write_marker(key_path)?;
        identity.adopt_next_key()?;
    }
    crate::encryption::replace_key_pair(encryption_key_path)
        .map_err(|error| RotationError::Encryption(error.to_string()))?;
    clear_marker(key_path)?;
    Ok(true)
}

/// Moves the provider to a new key: writes it to disk, submits the rotation
/// signed by both keys and returns once the finalized chain shows it. The
/// caller then makes it the identity key
/// ([`Ed25519IdentityManager::adopt_next_key`]). A run that was interrupted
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

    /// RA8 (#793): a rotation stopped after its submission is finished by the next start, once the chain shows the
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

        assert!(finish_unfinished(&chain, &key_path, &encryption)
            .await
            .expect("finished"));
        let adopted = Ed25519IdentityManager::new(key_path.clone()).expect("reload");
        assert_eq!(
            adopted.get_public_key().await.expect("key"),
            hex::encode(next)
        );
        assert!(!marker_exists(&key_path));
        assert!(!finish_unfinished(&chain, &key_path, &encryption)
            .await
            .expect("nothing left"));
    }

    /// RA8 (#793): while the chain does not show the next key, the start is refused and nothing is adopted.
    #[tokio::test]
    async fn a_start_is_refused_while_the_chain_does_not_show_the_interrupted_key() {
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

        assert!(matches!(
            finish_unfinished(&chain, &key_path, &encryption).await,
            Err(RotationError::NotShownYet)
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

    /// RA8 (#793): a stop between the adoption and the replacement of the encryption key leaves the marker; the next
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
        write_marker(&key_path).expect("marker");
        identity.adopt_next_key().expect("adopted");

        assert!(finish_unfinished(&chain, &key_path, &encryption)
            .await
            .expect("finished"));
        assert!(!marker_exists(&key_path));
        assert_eq!(
            chain.submission_count(),
            submitted,
            "nothing is submitted again"
        );
    }
}
