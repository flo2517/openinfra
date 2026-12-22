//! Composite Ed25519 + ML-DSA signatures (ADR-050 §1, stage 1, issue #262).
//!
//! This is the Rust mirror of the Go package `control-plane/internal/compositesig`;
//! the two share one byte layout and are pinned together by the committed
//! cross-language vector file `testdata/composite-signature-crosslang.json`.
//!
//! A signature is valid only if BOTH components verify. Both sign the same
//! domain-separated message:
//!
//! ```text
//! M' = "openinfra-composite-v1\0" || paramset (1 byte) || len(ctx) (u16 BE) || ctx || message
//! ```
//!
//! so a half cannot be stripped and replayed as a stand-alone signature, a
//! signature for one parameter set never verifies under the other, and a
//! signature for one surface (join challenge, metering, ...) never verifies on
//! another when the caller passes distinct contexts.
//!
//! Layout: public key `ed25519_pk(32) || mldsa_pk`, signature
//! `ed25519_sig(64) || mldsa_sig`, seed `ed25519_seed(32) || mldsa_seed(32)`,
//! short id `blake2b-256(public key)`. The parameter set is implied by the
//! public-key length (1984 bytes = Composite65, 2624 = Composite87).
//!
//! Library choice (ADR-050 §3): ML-DSA via `aws-lc-rs` (already in the
//! workspace through rustls), Ed25519 via `ed25519-dalek`.

use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, PqdsaSigningAlgorithm, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
    ML_DSA_87, ML_DSA_87_SIGNING,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// The composite domain prefix (ADR-050 §1), including its NUL.
pub const DOMAIN: &[u8] = b"openinfra-composite-v1\0";
/// Maximum caller-context length.
pub const MAX_CONTEXT_LEN: usize = 255;
/// Size of a composite private-key seed.
pub const SEED_SIZE: usize = 64;

const ED_PK: usize = 32;
const ED_SIG: usize = 64;

/// A composite parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ParamSet {
    /// Ed25519 + ML-DSA-65 (NIST category 3): the default.
    Composite65 = 1,
    /// Ed25519 + ML-DSA-87 (NIST category 5): validator, governance and CA keys.
    Composite87 = 2,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CompositeError {
    #[error("invalid composite signature")]
    InvalidSignature,
    #[error("invalid composite public key")]
    InvalidPublicKey,
    #[error("composite context must be 1..=255 bytes")]
    InvalidContext,
    #[error("invalid composite seed")]
    InvalidSeed,
    #[error("composite signing failed")]
    SigningFailed,
}

impl ParamSet {
    fn mldsa_pk_len(self) -> usize {
        match self {
            ParamSet::Composite65 => 1952,
            ParamSet::Composite87 => 2592,
        }
    }
    fn mldsa_sig_len(self) -> usize {
        match self {
            ParamSet::Composite65 => 3309,
            ParamSet::Composite87 => 4627,
        }
    }
    fn signing_alg(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            ParamSet::Composite65 => &ML_DSA_65_SIGNING,
            ParamSet::Composite87 => &ML_DSA_87_SIGNING,
        }
    }
    /// Composite public-key size in bytes.
    pub fn public_key_size(self) -> usize {
        ED_PK + self.mldsa_pk_len()
    }
    /// Composite signature size in bytes.
    pub fn signature_size(self) -> usize {
        ED_SIG + self.mldsa_sig_len()
    }
    /// Derive the parameter set from a public key's length.
    pub fn of_public_key(public_key: &[u8]) -> Result<Self, CompositeError> {
        [ParamSet::Composite65, ParamSet::Composite87]
            .into_iter()
            .find(|p| p.public_key_size() == public_key.len())
            .ok_or(CompositeError::InvalidPublicKey)
    }
}

/// `blake2b-256` of a composite public key (ADR-050 §1 short id).
/// BLAKE2b-256 of arbitrary bytes, the digest `short_id` uses.
pub fn short_id_of_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = blake2_rfc::blake2b::blake2b(32, &[], bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

pub fn short_id(public_key: &[u8]) -> [u8; 32] {
    let digest = blake2_rfc::blake2b::blake2b(32, &[], public_key);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

fn framed(ps: ParamSet, ctx: &str, msg: &[u8]) -> Result<Vec<u8>, CompositeError> {
    if ctx.is_empty() || ctx.len() > MAX_CONTEXT_LEN {
        return Err(CompositeError::InvalidContext);
    }
    let mut m = Vec::with_capacity(DOMAIN.len() + 3 + ctx.len() + msg.len());
    m.extend_from_slice(DOMAIN);
    m.push(ps as u8);
    m.extend_from_slice(&(ctx.len() as u16).to_be_bytes());
    m.extend_from_slice(ctx.as_bytes());
    m.extend_from_slice(msg);
    Ok(m)
}

/// A composite signing key.
pub struct CompositeKeyPair {
    ps: ParamSet,
    ed: SigningKey,
    ml: PqdsaKeyPair,
    seed: [u8; SEED_SIZE],
}

impl Drop for CompositeKeyPair {
    fn drop(&mut self) {
        // Best-effort wipe of the seed copy (the Ed25519 key zeroizes itself).
        for b in self.seed.iter_mut() {
            // black_box keeps the compiler from eliding the wipe.
            *b = std::hint::black_box(0);
        }
    }
}

impl CompositeKeyPair {
    /// Derive a key from its 64-byte seed (`ed25519_seed || mldsa_seed`).
    pub fn from_seed(ps: ParamSet, seed: &[u8]) -> Result<Self, CompositeError> {
        let seed_arr: [u8; SEED_SIZE] = seed.try_into().map_err(|_| CompositeError::InvalidSeed)?;
        let ed_seed: [u8; 32] = seed_arr[..32].try_into().expect("32 bytes");
        let ml = PqdsaKeyPair::from_seed(ps.signing_alg(), &seed_arr[32..])
            .map_err(|_| CompositeError::InvalidSeed)?;
        Ok(Self {
            ps,
            ed: SigningKey::from_bytes(&ed_seed),
            ml,
            seed: seed_arr,
        })
    }

    /// Generate a fresh key from the OS CSPRNG.
    pub fn generate(ps: ParamSet) -> Result<Self, CompositeError> {
        use rand::RngCore;
        let mut seed = [0u8; SEED_SIZE];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self::from_seed(ps, &seed)
    }

    pub fn param_set(&self) -> ParamSet {
        self.ps
    }

    /// The 64-byte seed. Treat as secret.
    pub fn seed(&self) -> [u8; SEED_SIZE] {
        self.seed
    }

    /// `ed25519_pk || mldsa_pk`.
    pub fn public_key(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.ps.public_key_size());
        out.extend_from_slice(self.ed.verifying_key().as_bytes());
        out.extend_from_slice(self.ml.public_key().as_ref());
        out
    }

    pub fn short_id(&self) -> [u8; 32] {
        short_id(&self.public_key())
    }

    /// Sign `msg` under the surface context `ctx`.
    pub fn sign(&self, ctx: &str, msg: &[u8]) -> Result<Vec<u8>, CompositeError> {
        let m = framed(self.ps, ctx, msg)?;
        let mut ml_sig = vec![0u8; self.ps.mldsa_sig_len()];
        let n = self
            .ml
            .sign(&m, &mut ml_sig)
            .map_err(|_| CompositeError::SigningFailed)?;
        ml_sig.truncate(n);
        let ed_sig: Signature = self.ed.sign(&m);
        let mut out = Vec::with_capacity(self.ps.signature_size());
        out.extend_from_slice(&ed_sig.to_bytes());
        out.extend_from_slice(&ml_sig);
        Ok(out)
    }
}

/// Verify a composite signature. Both halves must verify; every failure of
/// either half returns [`CompositeError::InvalidSignature`].
pub fn verify(
    public_key: &[u8],
    ctx: &str,
    msg: &[u8],
    signature: &[u8],
) -> Result<(), CompositeError> {
    let ps = ParamSet::of_public_key(public_key)?;
    let m = framed(ps, ctx, msg)?;
    if signature.len() != ps.signature_size() {
        return Err(CompositeError::InvalidSignature);
    }
    let (ed_pk, ml_pk) = public_key.split_at(ED_PK);
    let (ed_sig, ml_sig) = signature.split_at(ED_SIG);

    let vk = VerifyingKey::from_bytes(ed_pk.try_into().expect("32 bytes"))
        .map_err(|_| CompositeError::InvalidPublicKey)?;
    let ed_sig = Signature::from_slice(ed_sig).map_err(|_| CompositeError::InvalidSignature)?;
    let ed_ok = vk.verify_strict(&m, &ed_sig).is_ok();

    let alg = match ps {
        ParamSet::Composite65 => &ML_DSA_65,
        ParamSet::Composite87 => &ML_DSA_87,
    };
    let ml_ok = UnparsedPublicKey::new(alg, ml_pk)
        .verify(&m, ml_sig)
        .is_ok();

    if ed_ok && ml_ok {
        Ok(())
    } else {
        Err(CompositeError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use std::path::PathBuf;

    const CTX: &str = "openinfra/test/v1";

    fn key(ps: ParamSet, fill: u8) -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ps, &[fill; SEED_SIZE]).unwrap()
    }

    #[test]
    fn sizes_and_round_trip() {
        for (ps, pk, sig) in [
            (ParamSet::Composite65, 32 + 1952, 64 + 3309),
            (ParamSet::Composite87, 32 + 2592, 64 + 4627),
        ] {
            let k = CompositeKeyPair::generate(ps).unwrap();
            assert_eq!(k.public_key().len(), pk);
            let s = k.sign(CTX, b"hello").unwrap();
            assert_eq!(s.len(), sig);
            assert_eq!(verify(&k.public_key(), CTX, b"hello", &s), Ok(()));
        }
    }

    #[test]
    fn both_halves_are_required() {
        let k = key(ParamSet::Composite65, 1);
        let pk = k.public_key();
        let sig = k.sign(CTX, b"m").unwrap();

        let mut bad_ed = sig.clone();
        bad_ed[0] ^= 1;
        assert_eq!(
            verify(&pk, CTX, b"m", &bad_ed),
            Err(CompositeError::InvalidSignature)
        );
        let mut bad_ml = sig.clone();
        bad_ml[ED_SIG + 10] ^= 1;
        assert_eq!(
            verify(&pk, CTX, b"m", &bad_ml),
            Err(CompositeError::InvalidSignature)
        );
        assert_eq!(
            verify(&pk, CTX, b"m", &sig[..ED_SIG]),
            Err(CompositeError::InvalidSignature)
        );
        assert_eq!(
            verify(&pk, CTX, b"m", &sig[ED_SIG..]),
            Err(CompositeError::InvalidSignature)
        );
        assert_eq!(
            verify(&pk, CTX, b"other", &sig),
            Err(CompositeError::InvalidSignature)
        );
        assert_eq!(
            verify(&pk, "openinfra/other/v1", b"m", &sig),
            Err(CompositeError::InvalidSignature)
        );
        assert_eq!(
            verify(&key(ParamSet::Composite65, 2).public_key(), CTX, b"m", &sig),
            Err(CompositeError::InvalidSignature)
        );
    }

    #[test]
    fn mixed_halves_rejected() {
        let a = key(ParamSet::Composite65, 1);
        let b = key(ParamSet::Composite65, 2);
        let (sa, sb) = (a.sign(CTX, b"x").unwrap(), b.sign(CTX, b"x").unwrap());
        let mut mixed = sa[..ED_SIG].to_vec();
        mixed.extend_from_slice(&sb[ED_SIG..]);
        assert!(verify(&a.public_key(), CTX, b"x", &mixed).is_err());
        assert!(verify(&b.public_key(), CTX, b"x", &mixed).is_err());
    }

    #[test]
    fn standalone_halves_do_not_compose() {
        // Ed25519 half over the RAW message + ML-DSA half over the RAW message.
        let k = key(ParamSet::Composite65, 3);
        let raw_ed = k.ed.sign(b"raw").to_bytes();
        let mut raw_ml = vec![0u8; 3309];
        let n = k.ml.sign(b"raw", &mut raw_ml).unwrap();
        raw_ml.truncate(n);
        let forged = [raw_ed.as_slice(), raw_ml.as_slice()].concat();
        assert!(verify(&k.public_key(), CTX, b"raw", &forged).is_err());
    }

    #[test]
    fn param_sets_do_not_cross() {
        let k65 = key(ParamSet::Composite65, 4);
        let k87 = key(ParamSet::Composite87, 4);
        let s65 = k65.sign(CTX, b"c").unwrap();
        let s87 = k87.sign(CTX, b"c").unwrap();
        assert!(verify(&k87.public_key(), CTX, b"c", &s65).is_err());
        assert!(verify(&k65.public_key(), CTX, b"c", &s87).is_err());
        assert_ne!(
            framed(ParamSet::Composite65, CTX, b"c").unwrap(),
            framed(ParamSet::Composite87, CTX, b"c").unwrap()
        );
    }

    #[test]
    fn context_and_input_validation() {
        let k = key(ParamSet::Composite65, 5);
        assert_eq!(
            k.sign("", b"x").unwrap_err(),
            CompositeError::InvalidContext
        );
        assert_eq!(
            k.sign(&"a".repeat(256), b"x").unwrap_err(),
            CompositeError::InvalidContext
        );
        assert_eq!(
            verify(&[0u8; 100], CTX, b"", b""),
            Err(CompositeError::InvalidPublicKey)
        );
        assert!(CompositeKeyPair::from_seed(ParamSet::Composite65, &[0u8; 31]).is_err());
        assert_ne!(
            framed(ParamSet::Composite65, "ab", b"c").unwrap(),
            framed(ParamSet::Composite65, "a", b"bc").unwrap()
        );
    }

    // ---- cross-language vectors (ADR-050 test 2) ----

    #[derive(Serialize, Deserialize)]
    struct Row {
        name: String,
        param_set: u8,
        seed: String,
        context: String,
        message_hex: String,
        public_key: String,
        short_id: String,
        signature_go: String,
        signature_rust: String,
    }
    #[derive(Serialize, Deserialize)]
    struct File {
        comment: String,
        rows: Vec<Row>,
    }

    fn vector_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/composite-signature-crosslang.json")
    }
    fn load() -> File {
        serde_json::from_slice(&std::fs::read(vector_path()).unwrap()).unwrap()
    }
    fn ps_of(n: u8) -> ParamSet {
        match n {
            1 => ParamSet::Composite65,
            2 => ParamSet::Composite87,
            _ => panic!("bad param set"),
        }
    }

    #[test]
    fn cross_language_vectors() {
        let f = load();
        assert!(f.rows.len() >= 3);
        for r in &f.rows {
            let seed = hex::decode(&r.seed).unwrap();
            let msg = hex::decode(&r.message_hex).unwrap();
            let k = CompositeKeyPair::from_seed(ps_of(r.param_set), &seed).unwrap();
            assert_eq!(
                hex::encode(k.public_key()),
                r.public_key,
                "{}: public key",
                r.name
            );
            assert_eq!(
                hex::encode(k.short_id()),
                r.short_id,
                "{}: short id",
                r.name
            );
            let pk = hex::decode(&r.public_key).unwrap();
            for (who, sig_hex) in [("go", &r.signature_go), ("rust", &r.signature_rust)] {
                assert!(!sig_hex.is_empty(), "{}: {who} signature missing", r.name);
                let sig = hex::decode(sig_hex).unwrap();
                assert_eq!(
                    verify(&pk, &r.context, &msg, &sig),
                    Ok(()),
                    "{}: {who} signature",
                    r.name
                );
                let mut other = msg.clone();
                other.push(0);
                assert!(
                    verify(&pk, &r.context, &other, &sig).is_err(),
                    "{}: {who} other msg",
                    r.name
                );
            }
        }
    }

    /// Regenerates the `signature_rust` column of the vector file. Run, after
    /// the Go side regenerated its half, with:
    /// `cargo test -p agent-core composite::tests::regenerate_rust_signatures -- --ignored`
    #[test]
    #[ignore]
    fn regenerate_rust_signatures() {
        let mut f = load();
        for r in &mut f.rows {
            let seed = hex::decode(&r.seed).unwrap();
            let msg = hex::decode(&r.message_hex).unwrap();
            let k = CompositeKeyPair::from_seed(ps_of(r.param_set), &seed).unwrap();
            r.signature_rust = hex::encode(k.sign(&r.context, &msg).unwrap());
        }
        let mut out = serde_json::to_string_pretty(&f).unwrap();
        out.push('\n');
        std::fs::write(vector_path(), out).unwrap();
    }
}
