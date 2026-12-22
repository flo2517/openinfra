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
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError>;
    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, IdentityError>;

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
            let identity = Self {
                signing_key,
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

    pub fn mldsa_seed_path(&self) -> PathBuf {
        let mut path = self.key_path.clone().into_os_string();
        path.push(".mldsa");
        PathBuf::from(path)
    }

    /// The ADR-050 composite Ed25519 + ML-DSA-65 identity built on this
    /// Ed25519 key. Its Ed25519 half IS this identity key, so the provider id
    /// and the on-chain account do not change; the ML-DSA seed is created on
    /// first use (mode 0600, never overwritten) and reused afterwards.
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
    async fn get_public_key(&self) -> Result<String, IdentityError> {
        let verifying_key = VerifyingKey::from(&self.signing_key);
        Ok(hex::encode(verifying_key.to_bytes()))
    }

    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let signature = self.signing_key.sign(message);
        Ok(signature.to_bytes().to_vec())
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
}
