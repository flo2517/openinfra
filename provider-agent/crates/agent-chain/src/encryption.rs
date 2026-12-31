//! The Agent's dedicated encryption key (ADR-045 §3, issue #229 slice 2):
//! generate it, persist it, and publish its public half on chain through
//! pallet-provider-registry's `set_encryption_key` (#291) -- the key tenants
//! seal workload-spec envelopes to.
//!
//! **Why the Agent owns this.** ADR-045 §3: "The provider publishes an …
//! public key on-chain through a new provider-signed call in
//! pallet-provider-registry (`set_encryption_key`) … It is separate from the
//! Ed25519 identity key, so signing and encryption keys can be rotated
//! independently." The Agent IS the provider: it generates the X-Wing seed,
//! keeps it to itself (the file is the only copy -- ADR-045 §6: the private
//! half never leaves the Agent), and publishes the 1216-byte encapsulation
//! key provider-signed, exactly like the confirmation and abandonment
//! extrinsics (the same [`sign_and_submit`](crate::submit) machinery: nonce
//! from the source, genesis + runtime-version binding, the Agent's own
//! identity key, the source's own channel).
//!
//! **A provider without a published key is not eligible for v2 workloads**
//! (ADR-045 §3; the chain enforces it -- pallet-scheduling's
//! `EncryptionKeySource` seam, #291). Publishing is therefore load-bearing
//! for the pull path: this module publishes at startup and re-publishes on a
//! bounded retry cadence until the finalized chain carries the Agent's
//! current public key (the same restart-rescan shape the confirmation flow
//! uses -- the chain, not a local flag, is the source of truth).
//!
//! **Rotation is insert-overwrite** (#291's pallet doc): publishing a new
//! key overwrites the old one, and per ADR-045 §6 key rotation IS the
//! erasure mechanism -- after a rotation plus destruction of the old seed,
//! every envelope sealed to the old key becomes unreadable. This module
//! publishes the key whose seed the Agent holds. [`replace_key_pair`] (run by
//! `rotate-key`) takes a new one and keeps the replaced seed beside it, so
//! that running leases can still be opened. To erase them, delete that file,
//! then send the running Agent a SIGHUP (`docker kill -s HUP` in a container)
//! or restart it: the reload drops every replaced key the file no longer holds
//! ([`reload_previous_keys`]). A running Agent keeps the replaced keys in
//! memory until then.
//!
//! **Key file.** A 32-byte raw seed at the configured path (default
//! `encryption.key`, next to `identity.key` in the Agent's working
//! directory), written 0600. A missing file is generated once; a present
//! file of the wrong length is a loud refusal -- never an overwrite (an
//! accidental truncation must not silently rotate the key and orphan every
//! envelope sealed to the old one).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::codec;
use crate::hybridkem::{self, PrivateKey, PublicKey};
use crate::previous_keys::PreviousKeys;
use crate::submit::sign_and_submit;
use crate::verifier::{ChainError, ChainVerifier};
use agent_core::identity::IdentityManager;
use agent_core::keyfile;

/// `set_encryption_key`'s `call_index` in pallet-provider-registry (#291:
/// the pallet's call ordering -- the call rides the ProviderRegistry pallet
/// index, [`codec::PROVIDER_REGISTRY_PALLET_INDEX`]). Pinned by the same
/// exact-match runtime-version gate as the other call indices: a runtime
/// upgrade that reorders calls changes `spec_version` and is refused before
/// any call is encoded against it.
pub const SET_ENCRYPTION_KEY_CALL_INDEX: u8 = 6;

/// Builds the `set_encryption_key(encryption_key)` call bytes: pallet index
/// ++ call index ++ the 1216-byte encapsulation key. The pallet takes the
/// key as `Box<[u8; 1216]>`, whose SCALE wire format is IDENTICAL to an
/// inline fixed array (#291's pallet doc) -- no length prefix, no compact
/// encoding.
pub fn set_encryption_key_call(public_key: &PublicKey) -> Vec<u8> {
    let key = public_key.to_bytes();
    debug_assert_eq!(key.len(), codec::ENCRYPTION_KEY_LEN);
    let mut call = Vec::with_capacity(2 + codec::ENCRYPTION_KEY_LEN);
    call.push(codec::PROVIDER_REGISTRY_PALLET_INDEX);
    call.push(SET_ENCRYPTION_KEY_CALL_INDEX);
    call.extend_from_slice(&key);
    call
}

/// Loads the Agent's X-Wing key pair from the seed file, generating and
/// persisting a fresh seed when the file does not exist yet. A present file
/// whose length is not exactly 32 bytes is a refusal, never an overwrite.
pub fn load_or_generate_key_pair(path: &Path) -> Result<(PrivateKey, PublicKey), KeyFileError> {
    if path_exists(path)? {
        let seed =
            Zeroizing::new(
                keyfile::read_private_key(path).map_err(|error| KeyFileError::Io {
                    path: path.display().to_string(),
                    error: error.to_string(),
                })?,
            );
        let private = PrivateKey::from_seed(&seed).map_err(|error| KeyFileError::Invalid {
            path: path.display().to_string(),
            detail: error.to_string(),
        })?;
        return Ok((private.clone(), private.public_key()));
    }
    let (public, private) =
        hybridkem::generate_keypair().map_err(|error| KeyFileError::Invalid {
            path: path.display().to_string(),
            detail: error.to_string(),
        })?;
    write_seed_private(path, &private)?;
    info!(
        path = %path.display(),
        "generated the Agent's X-Wing encryption key pair (ADR-045 §3); \
         the 32-byte seed never leaves this host"
    );
    Ok((private, public))
}

/// Brings a running Agent's replaced keys in line with the key file: the
/// Agent reads the file first and replaces what it holds only after the whole list
/// has been read. A file that is gone (and only that: any other failure to look at
/// it is an error) drops every key the store holds, once the folder's entries are
/// synced, so the deletion survives a restart. A file that is there but cannot be
/// read, or is not a whole number of seeds, keeps the keys held, and the error says
/// that nothing was erased. Returns how many replaced keys are held afterwards.
pub fn reload_previous_keys(path: &Path, store: &PreviousKeys) -> Result<usize, KeyFileError> {
    reload_from_file(path, store).inspect_err(|error| {
        warn!(
            %error,
            held = store.len(),
            "reload: the replaced-keys file cannot be read; nothing was erased and the Agent still holds its replaced keys"
        );
    })
}

/// Whether a path exists. An error from looking is an error, never "absent".
fn path_exists(path: &Path) -> Result<bool, KeyFileError> {
    path.try_exists().map_err(|error| KeyFileError::Io {
        path: path.display().to_string(),
        error: error.to_string(),
    })
}

fn reload_from_file(path: &Path, store: &PreviousKeys) -> Result<usize, KeyFileError> {
    // The key file itself must still be in its folder. A folder that is no longer
    // mounted can look empty, and an empty folder must not read as deleted keys.
    if !path_exists(path)? {
        return Err(KeyFileError::Io {
            path: path.display().to_string(),
            error: "the key file is not in its folder; the replaced keys are kept".to_string(),
        });
    }
    let previous = previous_key_path(path);
    let present = path_exists(&previous)?;
    if !present {
        sync_folder_of(path)?;
        let dropped = store.len();
        store.replace(Vec::new());
        info!(
            dropped,
            "reload: the replaced-keys file is gone; the Agent holds no replaced key"
        );
        return Ok(0);
    }
    let keys = load_previous_keys(path)?;
    sync_folder_of(path)?;
    let held = keys.len();
    store.replace(keys);
    info!(held, "reload: the Agent holds {held} replaced key(s)");
    Ok(held)
}

/// Syncs the folder that holds the key file, so the entries the reload is about to act
/// on are on disk before the reload acts on them.
fn sync_folder_of(path: &Path) -> Result<(), KeyFileError> {
    let folder = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    std::fs::File::open(folder)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| KeyFileError::Io {
            path: folder.display().to_string(),
            error: error.to_string(),
        })
}

/// Where [`replace_key_pair`] keeps the seeds it replaced.
pub fn previous_key_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".previous");
    PathBuf::from(name)
}

/// The keys replaced by [`replace_key_pair`], newest first. They only open
/// what was sealed to them; they are never published again.
pub fn load_previous_keys(path: &Path) -> Result<Vec<PrivateKey>, KeyFileError> {
    let previous = previous_key_path(path);
    let mut keys = Vec::new();
    for seed in read_previous_seeds(&previous)?.chunks(SEED_LEN).rev() {
        keys.push(
            PrivateKey::from_seed(seed).map_err(|error| KeyFileError::Invalid {
                path: previous.display().to_string(),
                detail: error.to_string(),
            })?,
        );
    }
    Ok(keys)
}

/// Which key the seed file holds: the BLAKE2b-256 of its public key. `None` when there is no file yet. A
/// rotation compares it to know whether the pair was already replaced.
pub fn key_pair_id(path: &Path) -> Result<Option<[u8; 32]>, KeyFileError> {
    if !path_exists(path)? {
        return Ok(None);
    }
    let (_, public) = load_or_generate_key_pair(path)?;
    Ok(Some(crate::codec::blake2_256(&public.to_bytes())))
}

/// Takes a new key pair, published at the Agent's next start. The replaced
/// seed joins those kept in [`previous_key_path`]: none is dropped, because
/// the chain may still list any of them (the new one is published only once the
/// Agent has started).
pub fn replace_key_pair(path: &Path) -> Result<(), KeyFileError> {
    if path_exists(path)? {
        // A file that does not load is reported, not filed with the good ones.
        let (current, _) = load_or_generate_key_pair(path)?;
        let previous = previous_key_path(path);
        let mut seeds = read_previous_seeds(&previous)?;
        let seed = current.to_bytes();
        // Already there when an earlier run stopped half way.
        if !seeds.chunks(SEED_LEN).any(|kept| kept == &seed[..]) {
            seeds.extend_from_slice(&seed);
            replace_file(&previous, &seeds)?;
        }
    }
    let (_, private) = hybridkem::generate_keypair().map_err(|error| KeyFileError::Invalid {
        path: path.display().to_string(),
        detail: error.to_string(),
    })?;
    replace_file(path, &private.to_bytes())
}

/// The length of one X-Wing seed.
const SEED_LEN: usize = 32;

/// The content of the file of replaced seeds: empty when there is none.
fn read_previous_seeds(path: &Path) -> Result<Zeroizing<Vec<u8>>, KeyFileError> {
    // Only "not found" means there are no replaced keys; any other failure is an error.
    if !path_exists(path)? {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let seeds =
        Zeroizing::new(
            keyfile::read_private_key(path).map_err(|error| KeyFileError::Io {
                path: path.display().to_string(),
                error: error.to_string(),
            })?,
        );
    if seeds.len() % SEED_LEN != 0 {
        return Err(KeyFileError::Invalid {
            path: path.display().to_string(),
            detail: "not a list of 32-byte seeds".to_owned(),
        });
    }
    Ok(seeds)
}

/// Replaces a private file in one step: a power cut leaves the old content or
/// the new one.
fn replace_file(path: &Path, bytes: &[u8]) -> Result<(), KeyFileError> {
    let failed = |error: std::io::Error| KeyFileError::Io {
        path: path.display().to_string(),
        error: error.to_string(),
    };
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".new");
    let temporary = PathBuf::from(temporary);
    if temporary.exists() {
        std::fs::remove_file(&temporary).map_err(failed)?;
    }
    keyfile::write_private_key(&temporary, bytes).map_err(failed)?;
    std::fs::rename(&temporary, path).map_err(failed)?;
    keyfile::sync_directory_of(path).map_err(failed)
}

/// Writes the seed file 0600 (the seed is the whole secret: ADR-045 §6).
fn write_seed_private(path: &Path, private: &PrivateKey) -> Result<(), KeyFileError> {
    keyfile::write_private_key(path, &private.to_bytes()).map_err(|error| KeyFileError::Io {
        path: path.display().to_string(),
        error: error.to_string(),
    })
}

/// What one [`publish_until_finalized`] attempt concluded.
#[derive(Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    /// The finalized chain already carries this exact public key: nothing
    /// submitted (idempotent -- a restart never re-publishes).
    AlreadyPublished,
    /// The call was submitted AND the effect re-read from verified
    /// finalized state (the key now matches). The evidence rule is the
    /// confirmation flow's: a relay acknowledgement is never the proof.
    Published,
}

/// Publishes the Agent's public encryption key if -- and only if -- the
/// finalized chain does not already carry exactly it: reads
/// `EncryptionKeys[account]`, and on absence or a DIFFERENT key submits
/// `set_encryption_key` provider-signed, then waits (bounded) for the effect
/// to appear in verified finalized state.
///
/// A different on-chain key is re-published deliberately: the Agent's seed
/// file is the source of truth for what THIS Agent can decrypt, and a stale
/// or foreign on-chain key would make tenants seal envelopes this Agent
/// cannot open (fail-closed at delivery -- but a silent failure; the loud
/// fix is to republish). The pallet's insert-overwrite semantics (#291) make
/// this a rotation, which ADR-045 §6 names as the erasure mechanism's
/// driver.
///
/// Bounded wait: [`submit::SubmitTiming`](crate::submit::SubmitTiming)'s
/// finality window; a timeout returns the error (the caller's retry cadence
/// resumes -- the effect may still land, and the next attempt's read-first
/// check makes the whole operation idempotent).
pub async fn publish_if_needed(
    verifier: &dyn ChainVerifier,
    identity: &dyn IdentityManager,
    account: &[u8; 32],
    public_key: &PublicKey,
    timing: &crate::submit::SubmitTiming,
) -> Result<PublishOutcome, ChainError> {
    let want = public_key.to_bytes();
    if let Some(onchain) = read_onchain_key(verifier, account).await? {
        if onchain.as_slice() == want.as_slice() {
            return Ok(PublishOutcome::AlreadyPublished);
        }
        warn!(
            "the finalized chain carries a DIFFERENT encryption key for this account; \
             republishing the Agent's current key (a rotation -- ADR-045 §6; envelopes \
             sealed to the old key stop being openable by this Agent)"
        );
    }
    sign_and_submit(
        verifier,
        identity,
        account,
        &set_encryption_key_call(public_key),
    )
    .await?;

    // The evidence is the re-read effect from verified finalized state,
    // never the relay's acknowledgement (design §4.4's rule, unchanged).
    let deadline = tokio::time::Instant::now() + timing.finality_wait;
    loop {
        if let Some(onchain) = read_onchain_key(verifier, account).await? {
            if onchain.as_slice() == want.as_slice() {
                return Ok(PublishOutcome::Published);
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(ChainError::Timeout);
        }
        tokio::time::sleep(timing.poll_interval).await;
    }
}

/// Reads `EncryptionKeys[account]` at the verified finalized head: `None` =
/// the key has no entry (the provider is not eligible for v2 workloads
/// until one exists -- ADR-045 §3).
pub async fn read_onchain_key(
    verifier: &dyn ChainVerifier,
    account: &[u8; 32],
) -> Result<Option<Vec<u8>>, ChainError> {
    let value = verifier
        .read_storage_finalized(&codec::encryption_keys_storage_key(account))
        .await?;
    value
        .map(|bytes| codec::decode_encryption_key(&bytes).map(Vec::from))
        .transpose()
        .map_err(ChainError::Decode)
}

/// Spawns the startup publication loop: publish until the finalized chain
/// carries this Agent's current public key, retrying on a bounded cadence
/// (30 s -- the restart-rescan loop's shape), logging every failure loudly.
/// Runs for the process's lifetime; a successful publication ends it.
///
/// Must be constructed from within a Tokio runtime context.
pub fn spawn_publish_loop(
    verifier: Arc<dyn ChainVerifier>,
    identity: Arc<dyn IdentityManager>,
    account: [u8; 32],
    public_key: PublicKey,
) {
    tokio::spawn(async move {
        let timing = crate::submit::SubmitTiming::default();
        let mut attempt: u32 = 0;
        loop {
            attempt += 1;
            match publish_if_needed(&*verifier, &*identity, &account, &public_key, &timing).await {
                Ok(PublishOutcome::AlreadyPublished) => {
                    info!(
                        "the finalized chain already carries this Agent's encryption key; \
                         v2 tenant-signed workloads are eligible (ADR-045 §3)"
                    );
                    return;
                }
                Ok(PublishOutcome::Published) => {
                    info!(
                        "encryption key published on chain (set_encryption_key, effect re-read \
                         from verified finalized state); this Agent is eligible for v2 \
                         tenant-signed workloads (ADR-045 §3)"
                    );
                    return;
                }
                Err(error) => {
                    warn!(
                        attempt,
                        %error,
                        "encryption key publication failed; retrying in 30s (the provider is \
                         not eligible for v2 workloads until the finalized chain carries the key)"
                    );
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    });
}

/// The key file's failures. Every one is a loud refusal: a secret material
/// error is never papered over with a regenerated key.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    #[error("encryption key file {path}: {error}")]
    Io { path: String, error: String },
    #[error("encryption key file {path}: {detail}")]
    Invalid { path: String, detail: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_key_still_opens_what_was_sealed_to_it() {
        use crate::secret_opener::ProviderEnvelopeOpener;
        use agent_core::secret_rotation::EnvelopeOpener;

        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("encryption.key");
        let (_, first) = load_or_generate_key_pair(&path).expect("first");
        assert!(load_previous_keys(&path).expect("none yet").is_empty());
        let sealed = hybridkem::seal(&first, b"info", b"spec").expect("seal");

        replace_key_pair(&path).expect("replace");
        let (current, second) = load_or_generate_key_pair(&path).expect("second");
        assert_ne!(first.to_bytes(), second.to_bytes());
        assert!(hybridkem::open(&current, b"info", &sealed).is_err());

        // A second rotation before the Agent published anything: the key the
        // chain still lists is kept too.
        replace_key_pair(&path).expect("replace again");
        let (current, _) = load_or_generate_key_pair(&path).expect("third");
        let previous = load_previous_keys(&path).expect("kept");
        assert_eq!(previous.len(), 2);
        let opener =
            ProviderEnvelopeOpener::new(current).with_previous(PreviousKeys::new(previous));
        assert_eq!(opener.open(b"info", &sealed).expect("opens"), b"spec");
    }

    /// ADR-045 §6 and test 9: a rotation erases what was sealed to the old key
    /// once the old seed is gone. A new spec sealed to the new key opens, and an
    /// old envelope opens only while the previous-keys file holds its seed.
    #[test]
    fn deleting_the_previous_keys_erases_what_was_sealed_to_them() {
        use crate::secret_opener::ProviderEnvelopeOpener;
        use agent_core::secret_rotation::EnvelopeOpener;

        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("encryption.key");
        let (_, first) = load_or_generate_key_pair(&path).expect("first");
        let old_envelope = hybridkem::seal(&first, b"info", b"old spec").expect("seal old");

        replace_key_pair(&path).expect("replace");
        let (current, second) = load_or_generate_key_pair(&path).expect("second");
        let new_envelope = hybridkem::seal(&second, b"info", b"new spec").expect("seal new");

        // The new spec opens with the current key alone.
        let alone = ProviderEnvelopeOpener::new(current.clone());
        assert_eq!(
            alone.open(b"info", &new_envelope).expect("opens"),
            b"new spec"
        );

        // The old spec opens while the replaced seed is kept.
        let kept = ProviderEnvelopeOpener::new(current.clone())
            .with_previous(PreviousKeys::new(load_previous_keys(&path).expect("kept")));
        assert_eq!(
            kept.open(b"info", &old_envelope).expect("opens"),
            b"old spec"
        );

        // Deleting the previous-keys file is the erasure step: the old envelope
        // then opens with nothing, and the current key does not open it either.
        std::fs::remove_file(previous_key_path(&path)).expect("delete previous keys");
        assert!(load_previous_keys(&path).expect("none left").is_empty());
        let erased = ProviderEnvelopeOpener::new(current);
        assert!(erased.open(b"info", &old_envelope).is_err());
        assert_eq!(
            erased.open(b"info", &new_envelope).expect("opens"),
            b"new spec"
        );
    }

    #[test]
    fn a_reload_drops_an_erased_key_without_a_restart() {
        use crate::secret_opener::ProviderEnvelopeOpener;
        use agent_core::secret_rotation::EnvelopeOpener;

        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("encryption.key");
        let (_, first) = load_or_generate_key_pair(&path).expect("first");
        let sealed = hybridkem::seal(&first, b"info", b"spec").expect("seal");
        replace_key_pair(&path).expect("replace");
        let (current, _) = load_or_generate_key_pair(&path).expect("second");
        let store = PreviousKeys::new(load_previous_keys(&path).expect("kept"));
        let opener = ProviderEnvelopeOpener::new(current).with_previous(store.clone());
        assert_eq!(
            opener.open(b"info", &sealed).expect("opens while kept"),
            b"spec"
        );

        // The operator erases the replaced seed and signals the running Agent.
        std::fs::remove_file(previous_key_path(&path)).expect("erase");
        assert_eq!(reload_previous_keys(&path, &store).expect("reload"), 0);
        assert!(store.is_empty());
        assert!(
            opener.open(b"info", &sealed).is_err(),
            "the erased key opens nothing, with the Agent still running"
        );
    }

    #[test]
    fn a_reload_keeps_every_key_when_the_file_cannot_be_read() {
        use crate::secret_opener::ProviderEnvelopeOpener;
        use agent_core::secret_rotation::EnvelopeOpener;

        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("encryption.key");
        let (_, first) = load_or_generate_key_pair(&path).expect("first");
        let sealed = hybridkem::seal(&first, b"info", b"spec").expect("seal");
        replace_key_pair(&path).expect("replace");
        let (current, _) = load_or_generate_key_pair(&path).expect("second");
        let store = PreviousKeys::new(load_previous_keys(&path).expect("kept"));

        // The file is there but is not a whole number of seeds.
        std::fs::remove_file(previous_key_path(&path)).expect("take the file away");
        agent_core::keyfile::write_private_key(&previous_key_path(&path), b"short")
            .expect("corrupt");
        assert!(reload_previous_keys(&path, &store).is_err());
        assert_eq!(store.len(), 1, "nothing was erased");
        let opener = ProviderEnvelopeOpener::new(current).with_previous(store);
        assert_eq!(opener.open(b"info", &sealed).expect("still opens"), b"spec");
    }

    #[test]
    fn a_reload_that_cannot_tell_whether_the_file_exists_keeps_every_key() {
        use crate::secret_opener::ProviderEnvelopeOpener;
        use agent_core::secret_rotation::EnvelopeOpener;

        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("encryption.key");
        let (_, first) = load_or_generate_key_pair(&path).expect("first");
        let sealed = hybridkem::seal(&first, b"info", b"spec").expect("seal");
        replace_key_pair(&path).expect("replace");
        let (current, _) = load_or_generate_key_pair(&path).expect("second");
        let store = PreviousKeys::new(load_previous_keys(&path).expect("kept"));

        // A regular file stands where a folder should be: the file cannot be looked
        // up at all, which is not the same as the file being gone.
        let blocker = directory.path().join("blocker");
        std::fs::write(&blocker, b"not a folder").expect("blocker");
        let unreachable = blocker.join("encryption.key");
        assert!(
            load_previous_keys(&unreachable).is_err(),
            "a file that cannot be looked up is not an empty list"
        );
        assert!(reload_previous_keys(&unreachable, &store).is_err());
        assert_eq!(store.len(), 1, "nothing was erased");
        let opener = ProviderEnvelopeOpener::new(current).with_previous(store);
        assert_eq!(opener.open(b"info", &sealed).expect("still opens"), b"spec");
    }

    #[test]
    fn a_reload_keeps_every_key_when_the_key_file_itself_is_gone() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("encryption.key");
        load_or_generate_key_pair(&path).expect("first");
        replace_key_pair(&path).expect("replace");
        let store = PreviousKeys::new(load_previous_keys(&path).expect("kept"));

        // The folder came back empty: neither file is there, so this is not a deletion.
        std::fs::remove_file(&path).expect("take the key file away");
        std::fs::remove_file(previous_key_path(&path)).expect("take the replaced file away");
        assert!(reload_previous_keys(&path, &store).is_err());
        assert_eq!(store.len(), 1, "nothing was erased from an empty folder");
    }

    #[test]
    fn a_reload_holds_exactly_the_seeds_the_file_lists() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("encryption.key");
        let (first_private, _) = load_or_generate_key_pair(&path).expect("first");
        replace_key_pair(&path).expect("replace");
        replace_key_pair(&path).expect("replace again");
        let store = PreviousKeys::new(load_previous_keys(&path).expect("two kept"));
        assert_eq!(store.len(), 2);

        // The operator keeps only the first replaced seed in the file.
        std::fs::remove_file(previous_key_path(&path)).expect("take the file away");
        agent_core::keyfile::write_private_key(
            &previous_key_path(&path),
            &first_private.to_bytes(),
        )
        .expect("rewrite");
        assert_eq!(reload_previous_keys(&path, &store).expect("reload"), 1);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn a_key_file_that_does_not_load_is_left_in_place() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("encryption.key");
        agent_core::keyfile::write_private_key(&path, b"short").expect("write");
        assert!(replace_key_pair(&path).is_err());
        assert!(!previous_key_path(&path).exists());
    }

    #[test]
    fn set_encryption_key_call_is_pallet_10_call_index_6_plus_the_raw_key() {
        // The call shape: [ProviderRegistry index, call index, 1216 raw
        // bytes] -- Box<[u8; 1216]> encodes as the inline array (#291's
        // pallet doc: "the SCALE wire format is IDENTICAL").
        let (_, private) = hybridkem::generate_keypair().expect("keygen");
        let public = private.public_key();
        let call = set_encryption_key_call(&public);
        assert_eq!(call.len(), 2 + 1216);
        assert_eq!(call[0], 10, "ProviderRegistry's runtime pallet index");
        assert_eq!(call[1], 6, "set_encryption_key's call_index");
        assert_eq!(&call[2..], &public.to_bytes()[..]);
    }

    #[test]
    fn key_file_round_trips_and_a_wrong_length_file_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("encryption.key");

        // Missing file: generated once, 32 bytes on disk, and a second load
        // derives the SAME pair (the seed is the whole secret).
        let (private_a, public_a) = load_or_generate_key_pair(&path).expect("generate");
        assert_eq!(std::fs::read(&path).expect("read seed").len(), 32);
        let (private_b, public_b) = load_or_generate_key_pair(&path).expect("reload");
        assert_eq!(private_a.to_bytes(), private_b.to_bytes());
        assert_eq!(public_a.to_bytes(), public_b.to_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "the seed file is owner-only");
        }

        // A wrong-length file is a refusal, never an overwrite.
        let bad = dir.path().join("bad.key");
        agent_core::keyfile::write_private_key(&bad, &[0u8; 31]).expect("write bad seed");
        let error = load_or_generate_key_pair(&bad).expect_err("wrong length must refuse");
        assert!(
            matches!(error, KeyFileError::Invalid { .. }),
            "got {error:?}"
        );
        assert_eq!(std::fs::read(&bad).expect("read").len(), 31, "untouched");

        // A seed that other users can access is a refusal too.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for mode in [0o640, 0o604, 0o666] {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                    .expect("loosen");
                let error = load_or_generate_key_pair(&path).expect_err("exposed seed");
                assert!(error.to_string().contains("chmod 600"), "{error}");
            }
        }
    }

    #[tokio::test]
    async fn publish_is_idempotent_on_the_finalized_chain() {
        use crate::testutil::TestChain;
        use agent_core::identity::Ed25519IdentityManager;

        let seed = [0x31; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("identity.key");
        agent_core::keyfile::write_private_key(&key_path, &seed).expect("write seed");
        let identity = Ed25519IdentityManager::new(key_path).expect("identity");
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let account = signing_key.verifying_key().to_bytes();

        let (_, private) = hybridkem::generate_keypair().expect("keygen");
        let public = private.public_key();

        let chain = Arc::new(TestChain::new());
        let timing = crate::submit::SubmitTiming {
            finality_wait: std::time::Duration::from_millis(120),
            poll_interval: std::time::Duration::from_millis(5),
            ..Default::default()
        };

        // Absent key: published, and the effect is made to land (the test
        // double simulates the runtime accepting the transaction: the key
        // appears once the extrinsic was relayed).
        let chain_for_effect = Arc::clone(&chain);
        let public_for_effect = public.clone();
        let account_for_effect = account;
        tokio::spawn(async move {
            for _ in 0..200 {
                if chain_for_effect.submission_count() > 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            chain_for_effect.storage.lock().unwrap().insert(
                codec::encryption_keys_storage_key(&account_for_effect),
                public_for_effect.to_bytes(),
            );
        });
        let outcome = publish_if_needed(&*chain, &identity, &account, &public, &timing)
            .await
            .expect("publish");
        assert_eq!(outcome, PublishOutcome::Published);
        assert_eq!(chain.submission_count(), 1, "exactly one extrinsic");
        // The call is the extrinsic's tail (1218 bytes: pallet + index +
        // the 1216-byte key -- TestChain's 10-byte submitted_calls tail is
        // the abandon/confirm call's shape, not this call's).
        let extrinsic = &chain.submitted_extrinsics()[0];
        let call = set_encryption_key_call(&public);
        assert!(
            extrinsic.ends_with(&call[..]),
            "the extrinsic must carry the set_encryption_key call as its tail"
        );

        // Already published: no second extrinsic (a restart never
        // re-publishes -- idempotence on the finalized state).
        let outcome = publish_if_needed(&*chain, &identity, &account, &public, &timing)
            .await
            .expect("republish check");
        assert_eq!(outcome, PublishOutcome::AlreadyPublished);
        assert_eq!(chain.submission_count(), 1, "still exactly one extrinsic");
    }

    #[tokio::test]
    async fn a_foreign_onchain_key_is_republished_loudly() {
        use crate::testutil::TestChain;
        use agent_core::identity::Ed25519IdentityManager;

        let seed = [0x41; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("identity.key");
        agent_core::keyfile::write_private_key(&key_path, &seed).expect("write seed");
        let identity = Ed25519IdentityManager::new(key_path).expect("identity");
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let account = signing_key.verifying_key().to_bytes();

        let (_, private) = hybridkem::generate_keypair().expect("keygen");
        let public = private.public_key();

        let chain = Arc::new(TestChain::new());
        // A STALE/FOREIGN key on chain (a previous rotation's public half).
        let (_, old_private) = hybridkem::generate_keypair().expect("keygen");
        chain.storage.lock().unwrap().insert(
            codec::encryption_keys_storage_key(&account),
            old_private.public_key().to_bytes(),
        );

        let chain_for_effect = Arc::clone(&chain);
        let public_for_effect = public.clone();
        let account_for_effect = account;
        tokio::spawn(async move {
            for _ in 0..200 {
                if chain_for_effect.submission_count() > 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            chain_for_effect.storage.lock().unwrap().insert(
                codec::encryption_keys_storage_key(&account_for_effect),
                public_for_effect.to_bytes(),
            );
        });
        let timing = crate::submit::SubmitTiming {
            finality_wait: std::time::Duration::from_millis(200),
            poll_interval: std::time::Duration::from_millis(5),
            ..Default::default()
        };
        let outcome = publish_if_needed(&*chain, &identity, &account, &public, &timing)
            .await
            .expect("republish");
        assert_eq!(outcome, PublishOutcome::Published);
        assert_eq!(chain.submission_count(), 1);
    }
}
