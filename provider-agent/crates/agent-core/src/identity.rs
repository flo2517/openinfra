use crate::composite::{CompositeKeyPair, ParamSet, SEED_SIZE};
use crate::errors::IdentityError;
use crate::keyfile::{self, KeyFileError};
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use std::path::{Path, PathBuf};

#[async_trait]
pub trait IdentityManager: Send + Sync {
    async fn get_public_key(&self) -> Result<String, IdentityError>;
    /// The public keys this identity held before its current one, each once.
    /// Their signatures on earlier entries still verify (#793). None by default.
    async fn retired_public_keys(&self) -> Result<Vec<[u8; 32]>, IdentityError> {
        Ok(Vec::new())
    }
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError>;
    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, IdentityError>;

    /// ADR-049 Amendment 6: the identity this key acts for, when the key is
    /// not the identity's own, as after a rotation. `None` for a key that
    /// signs for itself.
    async fn acts_for(&self) -> Result<Option<[u8; 32]>, IdentityError> {
        Ok(None)
    }

    /// The chain account the provider's records are keyed by: the identity
    /// this key acts for, else the key's own public half.
    async fn account(&self) -> Result<[u8; 32], IdentityError> {
        if let Some(identity) = self.acts_for().await? {
            return Ok(identity);
        }
        let public_key =
            hex::decode(self.get_public_key().await?).map_err(|_| IdentityError::InvalidKey)?;
        public_key.try_into().map_err(|_| IdentityError::InvalidKey)
    }

    /// ADR-050 stage 1: a composite Ed25519 + ML-DSA-65 signature over
    /// `message` under the surface context `ctx`, by the composite identity
    /// built on this identity key. `Ok(None)` means this manager has no
    /// composite identity (dual-accept: the caller then sends the legacy
    /// signature alone).
    async fn sign_composite(
        &self,
        _ctx: &str,
        _message: &[u8],
    ) -> Result<Option<Vec<u8>>, IdentityError> {
        Ok(None)
    }
}

pub struct Ed25519IdentityManager {
    signing_key: SigningKey,
    key_path: PathBuf,
    /// The identity this key was rotated in for, from [`account_path`].
    acts_for: Option<[u8; 32]>,
    /// The composite identity, loaded (or created) on first use.
    composite: std::sync::OnceLock<CompositeKeyPair>,
}

impl Ed25519IdentityManager {
    pub fn new(key_path: PathBuf) -> Result<Self, IdentityError> {
        if key_path.exists() {
            let key_data = keyfile::read_private_key(&key_path).map_err(load_error)?;
            let signing_key = SigningKey::from_bytes(
                key_data
                    .as_slice()
                    .try_into()
                    .map_err(|_| IdentityError::InvalidKey)?,
            );
            let acts_for = read_acts_for(&key_path, &signing_key)?;
            let identity = Self {
                signing_key,
                acts_for,
                key_path,
                composite: std::sync::OnceLock::new(),
            };
            // The ML-DSA seed is only read at the first composite signature:
            // check it now, so that the Agent refuses at start-up.
            let seed_path = identity.mldsa_seed_path();
            if seed_path.exists() {
                keyfile::check_private_key(&seed_path).map_err(load_error)?;
            }
            Ok(identity)
        } else {
            Err(IdentityError::KeyNotFound)
        }
    }

    pub fn generate(key_path: PathBuf) -> Result<Self, IdentityError> {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let bytes = signing_key.to_bytes();
        write_private_key(&key_path, &bytes)?;

        Ok(Self {
            signing_key,
            key_path,
            acts_for: None,
            composite: std::sync::OnceLock::new(),
        })
    }

    /// Signs synchronously with the identity key, for the TLS handshake of the
    /// storage node (ADR-068 §3): a TLS stack cannot await, and the key stays
    /// here instead of being copied into it.
    pub fn sign_tls(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    /// Path of the ML-DSA seed that completes this identity into the
    /// ADR-050 composite key: the Ed25519 key file's path plus `.mldsa`.
    /// The Ed25519 seed of the provider key. The tenant listener builds its
    /// certificate from it (ADR-067 §1); nothing else reads it.
    pub fn ed25519_seed(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// The key file's path plus `.account`: the identity account, once the
    /// key has been rotated (ADR-049 Amendment 6).
    pub fn account_path(&self) -> PathBuf {
        with_suffix(&self.key_path, ".account")
    }

    /// The key file's path plus `.next`: the key a rotation is moving to,
    /// kept there until the chain has taken it.
    pub fn next_key_path(&self) -> PathBuf {
        with_suffix(&self.key_path, ".next")
    }

    /// The key of a rotation in progress, if one is on disk.
    pub fn next_key(&self) -> Result<Option<NextKey>, IdentityError> {
        let path = self.next_key_path();
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(NextKey(read_signing_key(&path)?)))
    }

    /// The key file's path plus `.next.deadline`: the last block at which a
    /// rotation signed with the next key can still land.
    fn next_deadline_path(&self) -> PathBuf {
        with_suffix(&self.key_path, ".next.deadline")
    }

    /// The deadline of the rotation in progress. `None` when none was written:
    /// nothing was signed with that key.
    pub fn next_key_deadline(&self) -> Result<Option<u32>, IdentityError> {
        let path = self.next_deadline_path();
        if !path.exists() {
            return Ok(None);
        }
        let data = keyfile::read_private_key(&path).map_err(load_error)?;
        Ok(data.as_slice().try_into().ok().map(u32::from_le_bytes))
    }

    /// A new next key for a rotation that is valid until `deadline`, written
    /// to disk before anything is signed with it. It replaces the key of an
    /// earlier attempt: call it only once that one can no longer land.
    pub fn generate_next_key(&self, deadline: u32) -> Result<NextKey, IdentityError> {
        for path in [self.next_deadline_path(), self.next_key_path()] {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(IdentityError::KeyGenFailure),
            }
        }
        let key = SigningKey::generate(&mut OsRng);
        write_private_key(&self.next_key_path(), &key.to_bytes())?;
        write_private_key(&self.next_deadline_path(), &deadline.to_le_bytes())?;
        Ok(NextKey(key))
    }

    /// Makes the next key this identity's key. Call it only once the chain
    /// shows that key as the present key: it replaces the key file.
    pub fn adopt_next_key(self) -> Result<Self, IdentityError> {
        let identity = match self.acts_for {
            Some(identity) => identity,
            None => self.signing_key.verifying_key().to_bytes(),
        };
        // The key being replaced stays known: the entries it signed still verify.
        self.record_retired(&self.signing_key.verifying_key().to_bytes())?;
        // Written first: stopped between the two steps, the old key still
        // reads its own account and the next run finishes the rotation.
        let account_path = self.account_path();
        if !account_path.exists() {
            write_private_key(&account_path, &identity)?;
        }
        std::fs::rename(self.next_key_path(), &self.key_path)
            .and_then(|()| keyfile::sync_directory_of(&self.key_path))
            .map_err(|_| IdentityError::KeyGenFailure)?;
        // Left behind, it would only describe a key that is no longer "next".
        let _ = std::fs::remove_file(self.next_deadline_path());
        Self::new(self.key_path)
    }

    fn history_path(&self) -> PathBuf {
        with_suffix(&self.key_path, ".history")
    }

    /// The public keys this identity held before its current one, oldest first, each once.
    pub fn retired_keys(&self) -> Result<Vec<[u8; 32]>, IdentityError> {
        let text = match std::fs::read_to_string(self.history_path()) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(IdentityError::KeyGenFailure),
        };
        // A line that does not parse (a write cut short by a power loss) is skipped: a key lost that way
        // parks the heads it signed, and never blocks the Agent (#793).
        let mut keys: Vec<[u8; 32]> = Vec::new();
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let mut key = [0; 32];
            if hex::decode_to_slice(line, &mut key).is_err() {
                continue;
            }
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        Ok(keys)
    }

    /// Adds a key to the history, durably. The whole file is written to a new file and renamed over the old
    /// one, so a power loss leaves either the old history or the new one (#793). A key already there
    /// is not added twice.
    fn record_retired(&self, key: &[u8; 32]) -> Result<(), IdentityError> {
        let mut keys = self.retired_keys()?;
        if keys.contains(key) {
            return Ok(());
        }
        keys.push(*key);
        write_history(&self.history_path(), &keys)
    }

    /// The composite public keys this identity held before its current one. They are public data: the logs
    /// stored before a rotation verify under them only (ADR-045 Amendment 9 §4).
    fn composite_history_path(&self) -> PathBuf {
        with_suffix(&self.key_path, ".composite.history")
    }

    /// The composite public keys held before the current one, oldest first, each once. A line that does not
    /// parse is skipped, as in [`Self::retired_keys`].
    pub fn retired_composite_keys(&self) -> Result<Vec<Vec<u8>>, IdentityError> {
        let text = match std::fs::read_to_string(self.composite_history_path()) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(IdentityError::KeyGenFailure),
        };
        let size = ParamSet::Composite65.public_key_size();
        let mut keys: Vec<Vec<u8>> = Vec::new();
        for line in text.lines() {
            match hex::decode(line.trim()) {
                Ok(key) if key.len() == size && !keys.contains(&key) => keys.push(key),
                _ => {}
            }
        }
        Ok(keys)
    }

    /// Which ML-DSA key the seed file holds: the BLAKE2b-256 of its public key. `None` when there is no
    /// seed yet. A rotation compares it to know whether the seed was already replaced.
    pub fn mldsa_key_id(&self) -> Result<Option<[u8; 32]>, IdentityError> {
        if !self.mldsa_seed_path().exists() {
            return Ok(None);
        }
        let public = self.composite_identity()?.public_key();
        Ok(Some(crate::composite::short_id_of_bytes(&public[32..])))
    }

    /// Replaces the ML-DSA seed after the identity key was rotated (ADR-045 Amendment 9 §3). The composite
    /// public key it leaves is recorded first, as public data; the replaced seed is not kept. An identity
    /// with no seed yet gets its own at the first composite signature.
    pub fn replace_mldsa_seed(&mut self) -> Result<(), IdentityError> {
        use rand::RngCore;
        let path = self.mldsa_seed_path();
        if !path.exists() {
            return Ok(());
        }
        // The Ed25519 half in force before the rotation is the last one retired.
        if let Some(replaced) = self.retired_keys()?.last() {
            let mut public = self.composite_identity()?.public_key();
            public[..32].copy_from_slice(replaced);
            let mut keys = self.retired_composite_keys()?;
            if !keys.contains(&public) {
                keys.push(public);
                write_history(&self.composite_history_path(), &keys)?;
            }
        }
        let staging = with_suffix(&path, ".new");
        match std::fs::remove_file(&staging) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(IdentityError::KeyGenFailure)
            }
            _ => {}
        }
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut seed[..]);
        write_private_key(&staging, &seed[..])?;
        std::fs::rename(&staging, &path)
            .and_then(|()| keyfile::sync_directory_of(&path))
            .map_err(|_| IdentityError::KeyGenFailure)?;
        self.composite = std::sync::OnceLock::new();
        Ok(())
    }

    pub fn mldsa_seed_path(&self) -> PathBuf {
        with_suffix(&self.key_path, ".mldsa")
    }

    /// The ADR-050 composite Ed25519 + ML-DSA-65 identity built on this
    /// Ed25519 key. Its Ed25519 half IS this identity key, so the provider id
    /// and the on-chain account do not change; the ML-DSA seed is created on
    /// first use (mode 0600) and reused until a key rotation replaces it
    /// ([`Self::replace_mldsa_seed`]).
    pub fn composite_identity(&self) -> Result<CompositeKeyPair, IdentityError> {
        let ml_seed = self.load_or_create_mldsa_seed()?;
        let mut seed = [0u8; SEED_SIZE];
        seed[..32].copy_from_slice(&self.signing_key.to_bytes());
        seed[32..].copy_from_slice(&ml_seed);
        CompositeKeyPair::from_seed(ParamSet::Composite65, &seed)
            .map_err(|_| IdentityError::InvalidKey)
    }

    fn load_or_create_mldsa_seed(&self) -> Result<[u8; 32], IdentityError> {
        use rand::RngCore;
        let path = self.mldsa_seed_path();
        let read = |path: &PathBuf| -> Result<[u8; 32], IdentityError> {
            let data = keyfile::read_private_key(path).map_err(load_error)?;
            data.as_slice()
                .try_into()
                .map_err(|_| IdentityError::InvalidKey)
        };
        if path.exists() {
            return read(&path);
        }
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        match write_private_key(&path, &seed) {
            Ok(()) => Ok(seed),
            // Another process created it between exists() and create_new():
            // use theirs, never overwrite an existing identity.
            Err(_) if path.exists() => read(&path),
            Err(error) => Err(error),
        }
    }
}

/// A key that a rotation is moving the identity to.
pub struct NextKey(SigningKey);

impl NextKey {
    pub fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(suffix);
    PathBuf::from(path)
}

/// Writes public keys as hex lines to a new file, then renames it over the old one: a power loss leaves the
/// old list or the new one.
fn write_history<K: AsRef<[u8]>>(path: &Path, keys: &[K]) -> Result<(), IdentityError> {
    use std::io::Write;
    let mut text = String::new();
    for key in keys {
        text.push_str(&hex::encode(key));
        text.push('\n');
    }
    let staging = with_suffix(path, ".new");
    let mut file = std::fs::File::create(&staging).map_err(|_| IdentityError::KeyGenFailure)?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| IdentityError::KeyGenFailure)?;
    std::fs::rename(&staging, path)
        .and_then(|()| keyfile::sync_directory_of(path))
        .map_err(|_| IdentityError::KeyGenFailure)
}

fn read_signing_key(path: &Path) -> Result<SigningKey, IdentityError> {
    let data = keyfile::read_private_key(path).map_err(load_error)?;
    Ok(SigningKey::from_bytes(
        data.as_slice()
            .try_into()
            .map_err(|_| IdentityError::InvalidKey)?,
    ))
}

fn read_acts_for(key_path: &Path, key: &SigningKey) -> Result<Option<[u8; 32]>, IdentityError> {
    let path = with_suffix(key_path, ".account");
    if !path.exists() {
        return Ok(None);
    }
    let data = keyfile::read_private_key(&path).map_err(load_error)?;
    let identity: [u8; 32] = data
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::InvalidKey)?;
    Ok((identity != key.verifying_key().to_bytes()).then_some(identity))
}

fn write_private_key(path: &Path, bytes: &[u8]) -> Result<(), IdentityError> {
    keyfile::write_private_key(path, bytes).map_err(|_| IdentityError::KeyGenFailure)
}

fn load_error(error: KeyFileError) -> IdentityError {
    match error {
        exposed @ KeyFileError::Exposed { .. } => {
            IdentityError::ExposedKeyFile(exposed.to_string())
        }
        KeyFileError::Io(_) => IdentityError::KeyNotFound,
    }
}

#[async_trait]
impl IdentityManager for Ed25519IdentityManager {
    async fn retired_public_keys(&self) -> Result<Vec<[u8; 32]>, IdentityError> {
        self.retired_keys()
    }
    async fn get_public_key(&self) -> Result<String, IdentityError> {
        let verifying_key = VerifyingKey::from(&self.signing_key);
        Ok(hex::encode(verifying_key.to_bytes()))
    }

    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let signature = self.signing_key.sign(message);
        Ok(signature.to_bytes().to_vec())
    }

    async fn acts_for(&self) -> Result<Option<[u8; 32]>, IdentityError> {
        Ok(self.acts_for)
    }

    async fn sign_composite(
        &self,
        ctx: &str,
        message: &[u8],
    ) -> Result<Option<Vec<u8>>, IdentityError> {
        let composite = match self.composite.get() {
            Some(composite) => composite,
            None => {
                let built = self.composite_identity()?;
                // A concurrent first use may have set it already: keep theirs
                // (same seed files, so the same key).
                let _ = self.composite.set(built);
                self.composite.get().ok_or(IdentityError::InvalidKey)?
            }
        };
        composite
            .sign(ctx, message)
            .map(Some)
            .map_err(|_| IdentityError::SigningFailure)
    }

    async fn verify(
        &self,
        message: &[u8],
        signature_bytes: &[u8],
        public_key_bytes: &[u8],
    ) -> Result<bool, IdentityError> {
        let verifying_key = VerifyingKey::from_bytes(
            public_key_bytes
                .try_into()
                .map_err(|_| IdentityError::InvalidKey)?,
        )
        .map_err(|_| IdentityError::InvalidKey)?;

        let signature =
            Signature::from_slice(signature_bytes).map_err(|_| IdentityError::InvalidKey)?;

        Ok(verifying_key.verify(message, &signature).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// (#793): a power loss while the history is written leaves a half line. The rotation still goes
    /// through, the replaced key stays known, and the half line is skipped.
    #[tokio::test]
    async fn a_cut_short_history_line_does_not_block_a_rotation() {
        let directory = tempfile::tempdir().expect("tempdir");
        let key_path = directory.path().join("identity.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).expect("generate");
        let old = identity.get_public_key().await.expect("key");
        let next = identity.generate_next_key(100).expect("next");
        let mut history = key_path.clone().into_os_string();
        history.push(".history");
        std::fs::write(std::path::PathBuf::from(history), "abcd").expect("half line");

        let adopted = identity
            .adopt_next_key()
            .expect("the rotation goes through");
        assert_eq!(
            adopted.get_public_key().await.expect("key"),
            hex::encode(next.public_key())
        );
        assert!(
            adopted
                .retired_keys()
                .expect("history")
                .contains(&hex::decode(old).unwrap().try_into().unwrap()),
            "the replaced key stays known"
        );
    }

    #[tokio::test]
    async fn generated_identity_signs_and_verifies() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let key_path = directory.path().join("identity.key");
        let identity =
            Ed25519IdentityManager::generate(key_path.clone()).expect("generate identity");
        let signature = identity.sign(b"openinfra").await.expect("sign message");
        let key = fs::read(key_path).expect("read generated key");
        let signing_key = SigningKey::from_bytes(key.as_slice().try_into().expect("32-byte key"));

        assert!(identity
            .verify(
                b"openinfra",
                &signature,
                signing_key.verifying_key().as_bytes()
            )
            .await
            .expect("verify signature"));
        assert!(!identity
            .verify(
                b"different",
                &signature,
                signing_key.verifying_key().as_bytes()
            )
            .await
            .expect("reject mismatched message"));
    }

    #[tokio::test]
    async fn composite_identity_extends_the_ed25519_identity_and_is_stable() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let key_path = directory.path().join("identity.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).unwrap();
        let composite = identity.composite_identity().unwrap();

        // The Ed25519 half of the composite public key IS the identity key,
        // so the provider id and the on-chain account do not change.
        let identity_pk = hex::decode(identity.get_public_key().await.unwrap()).unwrap();
        assert_eq!(&composite.public_key()[..32], identity_pk.as_slice());
        assert_eq!(composite.public_key().len(), 32 + 1952);

        // Reloading (a restart) yields the same composite key.
        let reloaded = Ed25519IdentityManager::new(key_path)
            .unwrap()
            .composite_identity()
            .unwrap();
        assert_eq!(reloaded.public_key(), composite.public_key());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(identity.mldsa_seed_path())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "ML-DSA seed must be private");
        }
    }

    #[tokio::test]
    async fn a_corrupt_mldsa_seed_is_an_error_not_a_silent_regeneration() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let key_path = directory.path().join("identity.key");
        let identity = Ed25519IdentityManager::generate(key_path).unwrap();
        keyfile::write_private_key(&identity.mldsa_seed_path(), b"short").unwrap();
        assert!(matches!(
            identity.composite_identity(),
            Err(IdentityError::InvalidKey)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn an_exposed_identity_key_or_seed_is_refused_at_load() {
        use std::os::unix::fs::PermissionsExt;

        let set_mode = |path: &Path, mode: u32| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap()
        };
        let directory = tempfile::tempdir().expect("temporary directory");
        let key_path = directory.path().join("identity.key");
        let identity = Ed25519IdentityManager::generate(key_path.clone()).unwrap();
        identity.composite_identity().unwrap();
        let seed_path = identity.mldsa_seed_path();

        for exposed in [&key_path, &seed_path] {
            for mode in [0o640, 0o604, 0o620, 0o666] {
                set_mode(exposed, mode);
                let error = Ed25519IdentityManager::new(key_path.clone())
                    .err()
                    .expect("refused");
                assert!(
                    matches!(error, IdentityError::ExposedKeyFile(_)),
                    "{error:?}"
                );
                assert!(error.to_string().contains("chmod 600"), "{error}");
            }
            set_mode(exposed, 0o600);
        }
        assert!(Ed25519IdentityManager::new(key_path).is_ok());
    }

    #[tokio::test]
    async fn a_rotated_key_acts_for_the_first_keys_account() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.key");
        let identity = Ed25519IdentityManager::generate(path.clone()).unwrap();
        let first = identity.account().await.unwrap();
        assert_eq!(identity.acts_for().await.unwrap(), None);
        assert!(identity.next_key().unwrap().is_none());

        let dropped = identity.generate_next_key(7).unwrap().public_key();
        // Another attempt replaces the key and its deadline.
        let next = identity.generate_next_key(9).unwrap().public_key();
        assert_ne!(next, dropped);
        assert_eq!(identity.next_key().unwrap().unwrap().public_key(), next);
        assert_eq!(identity.next_key_deadline().unwrap(), Some(9));
        let rotated = identity.adopt_next_key().unwrap();
        assert_eq!(rotated.get_public_key().await.unwrap(), hex::encode(next));
        assert_eq!(rotated.acts_for().await.unwrap(), Some(first));
        assert!(rotated.next_key().unwrap().is_none());
        assert!(rotated.next_key_deadline().unwrap().is_none());

        // A second rotation keeps the account.
        rotated.generate_next_key(11).unwrap();
        let again = rotated.adopt_next_key().unwrap();
        assert_eq!(again.account().await.unwrap(), first);
        let reloaded = Ed25519IdentityManager::new(path).unwrap();
        assert_eq!(reloaded.account().await.unwrap(), first);
    }

    #[tokio::test]
    async fn an_account_file_written_before_the_key_changed_is_ignored() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.key");
        let identity = Ed25519IdentityManager::generate(path.clone()).unwrap();
        let own = identity.account().await.unwrap();
        write_private_key(&identity.account_path(), &own).unwrap();
        let reloaded = Ed25519IdentityManager::new(path).unwrap();
        assert_eq!(reloaded.acts_for().await.unwrap(), None);
    }

    /// A rotation gives a new ML-DSA seed: nothing of the old composite key is left but its public half,
    /// and the identity already loaded signs with the new one.
    #[tokio::test]
    async fn a_rotation_replaces_the_ml_dsa_seed_and_keeps_the_old_public_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.key");
        let identity = Ed25519IdentityManager::generate(path.clone()).unwrap();
        let before = identity.composite_identity().unwrap().public_key();
        let old_seed = fs::read(identity.mldsa_seed_path()).unwrap();
        identity.generate_next_key(9).unwrap();
        let mut identity = identity.adopt_next_key().unwrap();
        // Loaded with the old seed, and a file left by a run that stopped.
        identity.sign_composite("test", b"m").await.unwrap();
        fs::write(with_suffix(&identity.mldsa_seed_path(), ".new"), b"cut").unwrap();
        identity.replace_mldsa_seed().unwrap();

        let after = identity.composite_identity().unwrap().public_key();
        assert_ne!(after[..32], before[..32]);
        assert_ne!(after[32..], before[32..], "the ML-DSA half changed too");
        assert_eq!(identity.retired_composite_keys().unwrap(), vec![before]);
        let signature = identity.sign_composite("test", b"m").await.unwrap();
        crate::composite::verify(&after, "test", b"m", &signature.unwrap()).unwrap();
        keyfile::check_private_key(&identity.mldsa_seed_path()).unwrap();
        for entry in fs::read_dir(directory.path()).unwrap() {
            let kept = entry.unwrap().path();
            let bytes = fs::read(&kept).unwrap();
            assert!(
                !bytes.windows(32).any(|part| part == old_seed),
                "{} still holds the replaced seed",
                kept.display()
            );
        }
        assert_eq!(
            Ed25519IdentityManager::new(path)
                .unwrap()
                .composite_identity()
                .unwrap()
                .public_key(),
            after
        );
    }

    #[tokio::test]
    async fn an_identity_without_an_ml_dsa_seed_has_none_to_replace() {
        let directory = tempfile::tempdir().unwrap();
        let mut identity =
            Ed25519IdentityManager::generate(directory.path().join("identity.key")).unwrap();
        assert_eq!(identity.mldsa_key_id().unwrap(), None);
        identity.replace_mldsa_seed().unwrap();
        assert!(!identity.mldsa_seed_path().exists());
        assert!(identity.retired_composite_keys().unwrap().is_empty());
    }
}
