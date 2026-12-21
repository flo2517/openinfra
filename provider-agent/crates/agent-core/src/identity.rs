use crate::composite::{CompositeKeyPair, ParamSet, SEED_SIZE};
use crate::errors::IdentityError;
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use zeroize::Zeroizing;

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
            let key_data = fs::read(&key_path).map_err(|_| IdentityError::KeyNotFound)?;
            let signing_key = SigningKey::from_bytes(
                key_data
                    .as_slice()
                    .try_into()
                    .map_err(|_| IdentityError::InvalidKey)?,
            );
            Ok(Self {
                signing_key,
                key_path,
                composite: std::sync::OnceLock::new(),
            })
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

    /// The Ed25519 identity key as PKCS#8 v1 DER (RFC 8410 §7), for a TLS
    /// certificate over this identity (ADR-068 §3). It is the private key:
    /// the buffer wipes itself and must not be logged or written out.
    pub fn tls_private_key_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        // SEQUENCE { version 0, AlgorithmIdentifier { id-Ed25519 },
        // OCTET STRING { OCTET STRING (32-byte seed) } }
        const PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut der = Zeroizing::new(Vec::with_capacity(PREFIX.len() + 32));
        der.extend_from_slice(&PREFIX);
        der.extend_from_slice(&Zeroizing::new(self.signing_key.to_bytes())[..]);
        der
    }

    /// Path of the ML-DSA seed that completes this identity into the
    /// ADR-050 composite key: the Ed25519 key file's path plus `.mldsa`.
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
            let data = fs::read(path).map_err(|_| IdentityError::KeyNotFound)?;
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

#[cfg(unix)]
fn write_private_key(path: &PathBuf, bytes: &[u8]) -> Result<(), IdentityError> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| IdentityError::KeyGenFailure)?;
    file.write_all(bytes)
        .map_err(|_| IdentityError::KeyGenFailure)
}

#[cfg(not(unix))]
fn write_private_key(path: &PathBuf, bytes: &[u8]) -> Result<(), IdentityError> {
    fs::write(path, bytes).map_err(|_| IdentityError::KeyGenFailure)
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
        fs::write(identity.mldsa_seed_path(), b"short").unwrap();
        assert!(identity.composite_identity().is_err());
    }
}
