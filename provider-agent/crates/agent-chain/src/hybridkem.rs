//! The Agent side of ADR-045 §3's workload-spec envelope: HPKE (RFC 9180)
//! base mode over the X-Wing hybrid post-quantum KEM -- the Rust mirror of
//! `control-plane/internal/hybridkem` (merged via #266), issue #229 slice 2.
//!
//! # Construction (identical to the Go side, by specification AND vectors)
//!
//! The suite is the one ADR-050 §2 stage 0 fixes:
//!
//! - KEM: `0x647a` -- X-Wing (MLKEM768-X25519), draft-connolly-cfrg-xwing-kem
//!   / draft-ietf-hpke-pq. Public key 1216 bytes
//!   (`ML-KEM-768 ek ‖ X25519 pk`), decapsulation key 32 bytes (the seed),
//!   encapsulation 1120 bytes (`ML-KEM-768 ct ‖ X25519 ephemeral pk`),
//!   shared secret 32 bytes (the draft's SHA3-256 combiner).
//! - KDF: `0x0001` -- HKDF-SHA256 (RFC 9180).
//! - AEAD: `0x0003` -- ChaCha20-Poly1305 (RFC 9180).
//! - Mode: base (RFC 9180), `info` bound into the key schedule.
//!
//! The envelope is the encapsulation (1120 bytes) followed by the ChaCha20-
//! Poly1305 ciphertext (plaintext + 16-byte tag) -- byte-for-byte the Go
//! package's `Seal`/`Open` layout.
//!
//! The `info` binds the envelope to its context (ADR-045 §3): per
//! [`envelope_info`], `"openinfra-spec-envelope-v2\0" || genesis_hash ||
//! lease_id(u64 LE)`. An envelope encrypted for one lease cannot be replayed
//! into another lease or another chain: both halves of the context are in the
//! key schedule, so `Open` fails on any mismatch.
//!
//! # Library choice (named per ADR-050 §2)
//!
//! [`hpke`](https://crates.io/crates/hpke) 0.15.2 (rozbb/rust-hpke, dual
//! Apache-2.0/MIT), built on RustCrypto's `ml-kem` (FIPS 203), `x-wing` and
//! `x25519-dalek`. No audited library offered the hybrid HPKE KEM when this
//! slice landed, which is ADR-050 §2's named case: the PR names the library
//! and the construction is pinned by cross-language known-answer vectors
//! instead -- the Go standard library's `crypto/hpke` MLKEM768X25519 (the
//! same implementation `control-plane/internal/hybridkem` wraps and Go's CI
//! checks against the official draft vectors) seals and opens on both sides
//! against the committed fixtures in
//! `testdata/spec-envelope-crosslang.json`. A drift in either stack fails
//! those tests first.
//!
//! ADR-048 compliance: X25519 + ML-KEM-768 only; the crate's `nistp` feature
//! (P-256/P-384/P-521 DHKEMs) is not enabled, so no NIST-curve code path
//! exists in this module's dependency closure.
//!
//! # What this module is NOT
//!
//! It does not decide eligibility: a provider without a published key is not
//! eligible for v2 workloads (ADR-045 §3), which [`crate::encryption`]
//! publishes and the chain enforces. The one composition it DOES own is
//! [`envelope_info`] -- the repository's single pinned info construction,
//! mirrored byte-for-byte by the Go tenant client.

use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::XWing, setup_receiver, setup_sender,
    single_shot_open, single_shot_seal, Deserializable, Kem as KemTrait, OpModeR, OpModeS,
    Serializable,
};

/// The suite's KEM key types, named once (the `XWing` KEM's associated
/// types -- the crate has no standalone `XWingPublicKey`-style names).
type HpkePublicKey = <XWing as KemTrait>::PublicKey;
type HpkePrivateKey = <XWing as KemTrait>::PrivateKey;
type HpkeEncappedKey = <XWing as KemTrait>::EncappedKey;

/// The X-Wing public (encapsulation) key size: ML-KEM-768 ek (1184) ‖ X25519
/// pk (32) -- draft-connolly-cfrg-xwing-kem §5.1, the format
/// pallet-provider-registry's `set_encryption_key` stores (#291) and the Go
/// package's `PublicKeySize`.
pub const PUBLIC_KEY_LEN: usize = 1216;

/// The X-Wing decapsulation (private) key size: the 32-byte seed from which
/// both component keys derive (SHAKE256, §5.2). The Go package's
/// `PrivateKeySize`.
pub const PRIVATE_KEY_LEN: usize = 32;

/// The X-Wing encapsulation (ciphertext) size: ML-KEM-768 ct (1088) ‖ X25519
/// ephemeral pk (32). The Go package's `EncapsulationSize`.
pub const ENCAPSULATION_LEN: usize = 1120;

/// The ChaCha20-Poly1305 tag the AEAD appends to the plaintext. The Go
/// package's `TagSize`.
pub const TAG_LEN: usize = 16;

/// ADR-045 §3's envelope context domain: `"openinfra-spec-envelope-v2\0" ||
/// genesis_hash || lease_id`. The NUL is part of the domain. The `lease_id`
/// is the chain's fixed 8-byte little-endian u64 (the same encoding the
/// storage keys and extrinsic arguments use) -- both halves bind the envelope
/// to ONE lease on ONE chain.
pub const ENVELOPE_INFO_DOMAIN: &[u8] = b"openinfra-spec-envelope-v2\0";

/// Encrypts `plaintext` to `public_key` under `info` (base mode, the one
/// suite): returns the envelope -- the 1120-byte encapsulation followed by
/// the ChaCha20-Poly1305 ciphertext (plaintext + 16-byte tag). Byte-identical
/// layout to the Go package's `Seal`.
pub fn seal(
    public_key: &PublicKey,
    info: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, HybridKemError> {
    let (enc, ciphertext) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &public_key.0,
        info,
        plaintext,
        &[],
    )
    .map_err(|error| HybridKemError::Seal(error.to_string()))?;
    let mut envelope = Vec::with_capacity(ENCAPSULATION_LEN + ciphertext.len());
    envelope.extend_from_slice(enc.to_bytes().as_slice());
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Decrypts an envelope produced by [`seal`] (or by the Go package's `Seal`
/// -- the committed vectors prove the two are the same construction), given
/// the recipient's seed and the same `info` the sender used. Fails with
/// [`HybridKemError::Open`] on any tampering, wrong key, or `info` mismatch
/// (another lease's or another chain's envelope).
pub fn open(
    private_key: &PrivateKey,
    info: &[u8],
    envelope: &[u8],
) -> Result<Vec<u8>, HybridKemError> {
    if envelope.len() < ENCAPSULATION_LEN + TAG_LEN {
        return Err(HybridKemError::Open(format!(
            "envelope too short: expected at least {} bytes, got {}",
            ENCAPSULATION_LEN + TAG_LEN,
            envelope.len()
        )));
    }
    let (enc_bytes, ciphertext) = envelope.split_at(ENCAPSULATION_LEN);
    let enc = <HpkeEncappedKey as Deserializable>::from_bytes(enc_bytes)
        .map_err(|error| HybridKemError::Open(format!("malformed encapsulation: {error}")))?;
    single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &private_key.0,
        &enc,
        info,
        ciphertext,
        &[],
    )
    .map_err(|error| HybridKemError::Open(error.to_string()))
}

/// A parsed X-Wing encapsulation (public) key: the key a provider publishes
/// on-chain through `set_encryption_key` (#291) and tenants encrypt to.
#[derive(Clone)]
pub struct PublicKey(HpkePublicKey);

/// A parsed X-Wing decapsulation (secret) key: the Agent's own, held as the
/// 32-byte seed. It never leaves the Agent (ADR-045 §6: only the public half
/// is published; key rotation is the erasure mechanism -- rotating the seed
/// renders every envelope sealed to the old key unreadable).
#[derive(Clone)]
pub struct PrivateKey(HpkePrivateKey);

// Debug is hand-written (not derived) so neither key type can ever leak key
// material into a log line, a panic message, or a `{:?}` of a surrounding
// struct: the PUBLIC half is public by design but printing 1216 bytes of it
// is noise, and the PRIVATE half must never be printable, full stop.
impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublicKey(<redacted X-Wing encapsulation key>)")
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey(<redacted X-Wing decapsulation seed>)")
    }
}

/// Why an envelope operation failed. Every variant is a refusal, never a
/// silent fallback (AGENTS.md).
#[derive(Debug, thiserror::Error)]
pub enum HybridKemError {
    /// A key was not the exact wire size, or an encoding the KEM rejects.
    #[error("hybridkem: invalid key: {0}")]
    InvalidKey(String),
    /// An envelope was too short, malformed, or failed to open: the AEAD
    /// authentication failed, the encapsulation does not decapsulate to the
    /// same secret, or the `info` does not match. Any of these means the
    /// envelope was tampered with, was made for another key or another
    /// context (another lease, another chain), or is corrupt.
    #[error("hybridkem: open failed: {0}")]
    Open(String),
    /// Sealing failed (only reachable on an out-of-memory-class error: the
    /// suite itself has no failure mode for well-formed inputs).
    #[error("hybridkem: seal failed: {0}")]
    Seal(String),
}

impl PublicKey {
    /// Parses a 1216-byte X-Wing encapsulation key. Note the KEM does not
    /// content-validate the ML-KEM-768 half (same as the Go side): a
    /// right-length garbage key parses, and the envelope's AEAD is the real
    /// gate at open time -- exactly the Go package's documented posture.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridKemError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(HybridKemError::InvalidKey(format!(
                "expected {PUBLIC_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        <HpkePublicKey as Deserializable>::from_bytes(bytes)
            .map(PublicKey)
            .map_err(|error| HybridKemError::InvalidKey(error.to_string()))
    }

    /// The wire-format public key (1216 bytes) -- what goes on chain through
    /// `set_encryption_key` and what the tenant client encrypts to.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().as_slice().to_vec()
    }
}

impl PrivateKey {
    /// Parses the 32-byte X-Wing decapsulation seed. Both component keys
    /// derive from it per the draft (§5.2), so this is the whole secret.
    pub fn from_seed(seed: &[u8]) -> Result<Self, HybridKemError> {
        if seed.len() != PRIVATE_KEY_LEN {
            return Err(HybridKemError::InvalidKey(format!(
                "expected {PRIVATE_KEY_LEN} bytes, got {}",
                seed.len()
            )));
        }
        <HpkePrivateKey as Deserializable>::from_bytes(seed)
            .map(PrivateKey)
            .map_err(|error| HybridKemError::InvalidKey(error.to_string()))
    }

    /// The 32-byte decapsulation seed (fresh copy). Wiped when the caller drops it.
    pub fn to_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(self.0.to_bytes().as_slice().to_vec())
    }

    /// The encapsulation key corresponding to this seed.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(<XWing as KemTrait>::sk_to_pk(&self.0))
    }
}

/// Generates a fresh X-Wing key pair from the system RNG.
pub fn generate_keypair() -> Result<(PublicKey, PrivateKey), HybridKemError> {
    let (sk, pk) = <XWing as KemTrait>::gen_keypair();
    Ok((PublicKey(pk), PrivateKey(sk)))
}

/// A 32-byte secret for the holder of `public_key`, by RFC 9180 secret export
/// under `info` and `context`, with the encapsulation that gives it to them.
pub fn export_to(
    public_key: &PublicKey,
    info: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), HybridKemError> {
    let (enc, sender) =
        setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeS::Base, &public_key.0, info)
            .map_err(|error| HybridKemError::Seal(error.to_string()))?;
    let mut secret = [0u8; 32];
    sender
        .export(context, &mut secret)
        .map_err(|error| HybridKemError::Seal(error.to_string()))?;
    Ok((enc.to_bytes().as_slice().to_vec(), secret))
}

/// The recipient's side of [`export_to`].
pub fn export_from(
    private_key: &PrivateKey,
    info: &[u8],
    context: &[u8],
    encapsulation: &[u8],
) -> Result<[u8; 32], HybridKemError> {
    let enc = <HpkeEncappedKey as Deserializable>::from_bytes(encapsulation)
        .map_err(|error| HybridKemError::Open(format!("malformed encapsulation: {error}")))?;
    let receiver = setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &private_key.0,
        &enc,
        info,
    )
    .map_err(|error| HybridKemError::Open(error.to_string()))?;
    let mut secret = [0u8; 32];
    receiver
        .export(context, &mut secret)
        .map_err(|error| HybridKemError::Open(error.to_string()))?;
    Ok(secret)
}

/// Composes ADR-045 §3's envelope `info`:
/// `"openinfra-spec-envelope-v2\0" || genesis_hash || lease_id(u64 LE)`.
/// The single pinned composition both the tenant client (Go) and this Agent
/// use -- an envelope sealed under one composition fails to open under
/// another (the key schedule binds every byte).
pub fn envelope_info(genesis_hash: &[u8; 32], lease_id: u64) -> Vec<u8> {
    let mut info = Vec::with_capacity(ENVELOPE_INFO_DOMAIN.len() + 32 + 8);
    info.extend_from_slice(ENVELOPE_INFO_DOMAIN);
    info.extend_from_slice(genesis_hash);
    info.extend_from_slice(&lease_id.to_le_bytes());
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed seed for the deterministic tests (NOT a real key: the vectors
    /// are public by construction).
    fn fixed_seed(byte: u8) -> [u8; PRIVATE_KEY_LEN] {
        [byte; PRIVATE_KEY_LEN]
    }

    fn fixed_keypair(byte: u8) -> (PublicKey, PrivateKey) {
        let sk = PrivateKey::from_seed(&fixed_seed(byte)).expect("seed parses");
        (sk.public_key(), sk)
    }

    #[test]
    fn key_sizes_are_the_drafts_fixed_sizes() {
        let (pk, sk) = fixed_keypair(0x11);
        assert_eq!(pk.to_bytes().len(), PUBLIC_KEY_LEN);
        assert_eq!(sk.to_bytes().len(), PRIVATE_KEY_LEN);
        assert_eq!(
            &sk.to_bytes()[..],
            &fixed_seed(0x11)[..],
            "the seed round-trips"
        );
    }

    #[test]
    fn seed_derivation_is_deterministic_and_public_key_follows() {
        // Same seed -> same key pair (the draft's key expansion is a pure
        // function of the seed); this is what lets the Agent persist only the
        // 32-byte seed and re-derive everything on restart.
        let (pk_a, _) = fixed_keypair(0x22);
        let (pk_b, _) = fixed_keypair(0x22);
        let (pk_c, _) = fixed_keypair(0x23);
        assert_eq!(pk_a.to_bytes(), pk_b.to_bytes());
        assert_ne!(pk_a.to_bytes(), pk_c.to_bytes());
    }

    #[test]
    fn generated_key_pairs_open_their_own_seals() {
        let (pk, sk) = generate_keypair().expect("keygen");
        let info = envelope_info(&[0xaa; 32], 7);
        let plaintext = b"openinfra spec bytes, salted and committed";
        let envelope = seal(&pk, &info, plaintext).expect("seal");
        assert_eq!(
            envelope.len(),
            ENCAPSULATION_LEN + plaintext.len() + TAG_LEN,
            "envelope = enc(1120) || plaintext || tag(16)"
        );
        assert_eq!(open(&sk, &info, &envelope).expect("open"), plaintext);
    }

    #[test]
    fn wrong_info_is_refused_lease_and_chain_binding() {
        // ADR-045 §3's replay protection: the same envelope opens under its
        // own (genesis, lease) info and under NOTHING else -- another lease's
        // info, another chain's genesis, or a truncated domain all fail.
        let (pk, sk) = fixed_keypair(0x33);
        let genesis = [0xaa; 32];
        let info = envelope_info(&genesis, 42);
        let envelope = seal(&pk, &info, b"payload").expect("seal");

        assert!(open(&sk, &info, &envelope).is_ok());
        // Another lease on the same chain.
        assert!(open(&sk, &envelope_info(&genesis, 43), &envelope).is_err());
        // Another chain, same lease.
        let mut other_genesis = genesis;
        other_genesis[0] ^= 0x01;
        assert!(open(&sk, &envelope_info(&other_genesis, 42), &envelope).is_err());
        // Truncated info (a domain typo) fails too.
        assert!(open(&sk, &info[..info.len() - 1], &envelope).is_err());
    }

    #[test]
    fn wrong_key_is_refused() {
        let (pk, _) = fixed_keypair(0x44);
        let (_, sk_other) = fixed_keypair(0x55);
        let info = envelope_info(&[0xbb; 32], 1);
        let envelope = seal(&pk, &info, b"payload").expect("seal");
        assert!(open(&sk_other, &info, &envelope).is_err());
    }

    #[test]
    fn tampering_is_refused() {
        let (pk, sk) = fixed_keypair(0x66);
        let info = envelope_info(&[0xcc; 32], 2);
        let mut envelope = seal(&pk, &info, b"payload").expect("seal");
        // Flip a ciphertext byte.
        let last = envelope.len() - 1;
        envelope[last] ^= 0x01;
        assert!(open(&sk, &info, &envelope).is_err());
        // Flip an encapsulation byte.
        envelope[0] ^= 0x01;
        assert!(open(&sk, &info, &envelope).is_err());
        // Truncated and empty envelopes are refusals, never guesses.
        assert!(open(&sk, &info, &envelope[..envelope.len() - 1]).is_err());
        assert!(open(&sk, &info, &[]).is_err());
    }

    #[test]
    fn malformed_keys_are_refused() {
        assert!(PublicKey::from_bytes(&[0u8; PUBLIC_KEY_LEN - 1]).is_err());
        assert!(PublicKey::from_bytes(&[0u8; PUBLIC_KEY_LEN + 1]).is_err());
        assert!(PrivateKey::from_seed(&[0u8; PRIVATE_KEY_LEN - 1]).is_err());
        assert!(PrivateKey::from_seed(&[0u8; PRIVATE_KEY_LEN + 1]).is_err());
        // Right-length garbage parses (the KEM does not content-validate the
        // ML-KEM half -- the Go package documents the same posture); the AEAD
        // is the gate, proven by wrong_key_is_refused above.
        assert!(PublicKey::from_bytes(&[0xab; PUBLIC_KEY_LEN]).is_ok());
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let (pk, sk) = fixed_keypair(0x77);
        let info = envelope_info(&[0xdd; 32], 3);
        let envelope = seal(&pk, &info, b"").expect("seal");
        assert_eq!(envelope.len(), ENCAPSULATION_LEN + TAG_LEN);
        assert!(open(&sk, &info, &envelope).expect("open").is_empty());
    }

    // --- cross-language known-answer vectors (ADR-050 §2's pin) ------------
    //
    // PROVENANCE: testdata/spec-envelope-crosslang.json is generated by BOTH
    // stacks -- the Go side (control-plane/internal/hybridkem, the standard
    // library's crypto/hpke MLKEM768X25519) seals each row's `envelope_go`,
    // and this Rust side seals its own `envelope_rust` -- and both test
    // suites open each other's output against the committed fixtures. A
    // drift in either stack's KEM, key schedule, AEAD, or layout fails the
    // committed vectors here first. Regeneration: see the JSON's header note.

    /// The committed cross-language fixture file (read via CARGO_MANIFEST_DIR
    /// the same way verifier.rs's drift guard reads the runtime source).
    fn crosslang_fixtures() -> serde_json::Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/spec-envelope-crosslang.json");
        let contents = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!(
                "could not read the cross-language vector file {}: {error}",
                path.display()
            )
        });
        serde_json::from_str(&contents).expect("the vector file is valid JSON")
    }

    #[test]
    fn go_sealed_envelopes_open_with_the_rust_side() {
        // The Go standard library (crypto/hpke MLKEM768X25519 -- the
        // implementation Go's CI checks against the official X-Wing and
        // HPKE-PQ vectors) sealed these; the Rust side must open every one.
        let fixtures = crosslang_fixtures();
        let rows = fixtures["rows"].as_array().expect("rows array");
        assert!(!rows.is_empty(), "the vector file must carry rows");
        for (index, row) in rows.iter().enumerate() {
            let seed = hex::decode(row["seed"].as_str().expect("seed hex")).expect("seed hex");
            let info = hex::decode(row["info"].as_str().expect("info hex")).expect("info hex");
            let plaintext =
                hex::decode(row["plaintext_hex"].as_str().expect("plaintext")).expect("plaintext");
            let public_key_hex = row["public_key"].as_str().expect("public key");
            let envelope = hex::decode(row["envelope_go"].as_str().expect("envelope_go"))
                .expect("envelope_go hex");

            // Composition parity: the row's info IS this side's composition
            // of the row's (genesis, lease_id) -- the Go side's test pins
            // the same equality with its own composition function.
            let genesis: [u8; 32] = hex::decode(row["genesis"].as_str().expect("genesis"))
                .expect("genesis hex")
                .try_into()
                .expect("genesis is 32 bytes");
            let lease_id = row["lease_id"].as_u64().expect("lease_id");
            assert_eq!(
                &info[..],
                &envelope_info(&genesis, lease_id)[..],
                "row {index}: info composition drifted from envelope_info"
            );

            let sk = PrivateKey::from_seed(&seed).expect("row seed parses");
            // Key-derivation parity: the Rust side derives the SAME public
            // key the Go side committed for this seed.
            assert_eq!(
                hex::encode(sk.public_key().to_bytes()),
                public_key_hex,
                "row {index}: derived public key differs from the Go side's"
            );
            let opened = open(&sk, &info, &envelope).unwrap_or_else(|error| {
                panic!("row {index}: Go-sealed envelope must open: {error}")
            });
            assert_eq!(opened, plaintext, "row {index}: plaintext mismatch");
        }
    }

    #[test]
    fn rust_sealed_envelopes_open_with_the_rust_side_too() {
        // The inverse direction (Go opening the Rust-sealed envelopes) lives
        // in the Go suite against the same file; here the Rust side proves it
        // opens its OWN committed envelopes. Sealing is randomized (a fresh
        // ephemeral key pair per seal), so byte-reproducing an envelope is
        // not the check -- opening the committed ones with the row's seed IS.
        let fixtures = crosslang_fixtures();
        let rows = fixtures["rows"].as_array().expect("rows array");
        for (index, row) in rows.iter().enumerate() {
            let seed = hex::decode(row["seed"].as_str().expect("seed hex")).expect("seed hex");
            let info = hex::decode(row["info"].as_str().expect("info hex")).expect("info hex");
            let plaintext =
                hex::decode(row["plaintext_hex"].as_str().expect("plaintext")).expect("plaintext");
            let envelope = hex::decode(row["envelope_rust"].as_str().expect("envelope_rust"))
                .expect("envelope_rust hex");
            let sk = PrivateKey::from_seed(&seed).expect("row seed parses");
            let opened = open(&sk, &info, &envelope).unwrap_or_else(|error| {
                panic!("row {index}: Rust-sealed envelope must open: {error}")
            });
            assert_eq!(opened, plaintext, "row {index}: plaintext mismatch");
        }
    }

    #[test]
    fn envelope_info_is_the_pinned_composition() {
        // The composition both sides share, pinned byte-for-byte: domain ‖
        // genesis ‖ lease_id LE. A change here changes every envelope's key
        // schedule -- the Go side's composition must move in lockstep (its
        // own test pins the same bytes).
        let info = envelope_info(&[0xab; 32], 0x0102030405060708);
        assert_eq!(info.len(), ENVELOPE_INFO_DOMAIN.len() + 40);
        assert_eq!(&info[..ENVELOPE_INFO_DOMAIN.len()], ENVELOPE_INFO_DOMAIN);
        assert_eq!(&info[ENVELOPE_INFO_DOMAIN.len()..][..32], &[0xab; 32][..]);
        assert_eq!(
            &info[ENVELOPE_INFO_DOMAIN.len() + 32..],
            &0x0102030405060708u64.to_le_bytes()[..]
        );
        assert_eq!(ENVELOPE_INFO_DOMAIN, b"openinfra-spec-envelope-v2\0");
    }

    // --- the official specification vectors (third-party pin) --------------
    //
    // The cross-language file proves the two stacks agree with EACH OTHER;
    // these two tests prove they agree with the OFFICIAL vectors -- the same
    // constants control-plane/internal/hybridkem/vectors_data_test.go carries
    // (draft-connolly-cfrg-xwing-kem spec/test-vectors.txt vector 1, and the
    // draft-ietf-hpke-pq base-mode vector for our exact suite, shipped with
    // Go 1.26 as crypto/hpke/testdata/hpke-pq.json). A drift in the Rust
    // stack's KEM or key derivation fails here even if both stacks drifted
    // together.

    /// draft-connolly-cfrg-xwing-kem spec/test-vectors.txt, vector 1: the
    /// seed derives exactly this encapsulation key (the file cloudflare/circl
    /// checksums). Machine-extracted from the Go vector file.
    const XWING_VECTOR_1_SEED: &str =
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26";
    const XWING_VECTOR_1_PK: &str = concat!(
        "e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5",
        "b19cfc3da5fa1a92c49f25513e0fd30d6b1611c9ab9635d7086727a4b7d21d34",
        "244e66969cf15b3b2a785329f61b096b277ea037383479a6b556de7231fe4b7f",
        "a9c9ac24c0699a0018a5253401bacfa905ca816573e56a2d2e067e9b7287533b",
        "a13a937dedb31fa44baced40769923610034ae31e619a170245199b3c5c39864",
        "859fe1b4c9717a07c30495bdfb98a0a002ccf56c1286cef5041dede3c44cf16b",
        "f562c7448518026b3d8b9940680abd38a1575fd27b58da063bfac32c39c30869",
        "374c05c1aeb1898b6b303cc68be455346ee0af699636224a148ca2aea1046311",
        "1c709f69b69c70ce8538746698c4c60a9aef0030c7924ceec42a5d36816f545e",
        "ae13293460b3acb37ea0e13d70e4aa78686da398a8397c08eaf96882113fe4f7",
        "bad4da40b0501e1c753efe73053c87014e8661c33099afe8bede414a5b1aa27d",
        "8392b3e131e9a70c1055878240cad0f40d5fe3cdf85236ead97e2a97448363b2",
        "808caafd516cd25052c5c362543c2517e4acd0e60ec07163009b6425fc32277a",
        "cee71c24bab53ed9f29e74c66a0a3564955998d76b96a9a8b50d1635a4d7a67e",
        "b42df5644d330457293a8042f53cc7a69288f17ed55827e82b28e82665a86a14",
        "fbd96645eca8172c044f83bc0d8c0b4c8626985631ca87af829068f1358963cb",
        "333664ca482763ba3b3bb208577f9ba6ac62c25f76592743b64be519317714cb",
        "4102cb7b2f9a25b2b4f0615de31decd9ca55026d6da0b65111b16fe52feed8a4",
        "87e144462a6dba93728f500b6ffc49e515569ef25fed17aff520507368253525",
        "860f58be3be61c964604a6ac814e6935596402a520a4670b3d284318866593d1",
        "5a4bb01c35e3e587ee0c67d2880d6f2407fb7a70712b838deb96c5d7bf2b44bc",
        "f6038ccbe33fbcf51a54a584fe90083c91c7a6d43d4fb15f48c60c2fd66e0a8a",
        "ad4ad64e5c42bb8877c0ebec2b5e387c8a988fdc23beb9e16c8757781e0a1499",
        "c61e138c21f216c29d076979871caa6942bafc090544bee99b54b16cb9a9a364",
        "d6246d9f42cce53c66b59c45c8f9ae9299a75d15180c3c952151a91b7a107724",
        "29dc4cbae6fcc622fa8018c63439f890630b9928db6bb7f9438ae4065ed34d73",
        "d486f3f52f90f0807dc88dfdd8c728e954f1ac35c06c000ce41a0582580e3bb5",
        "7b672972890ac5e7988e7850657116f1b57d0809aaedec0bede1ae148148311c",
        "6f7e317346e5189fb8cd635b986f8c0bdd27641c584b778b3a911a80be1c9692",
        "ab8e1bbb12839573cce19df183b45835bbb55052f9fc66a1678ef2a36dea7841",
        "1e6c8d60501b4e60592d13698a943b509185db912e2ea10be06171236b327c71",
        "716094c964a68b03377f513a05bcd99c1f346583bb052977a10a12adfc758034",
        "e5617da4c1276585e5774e1f3b9978b09d0e9c44d3bc86151c43aad185712717",
        "340223ac381d21150a04294e97bb13bbda21b5a182b6da969e19a7fd072737fa",
        "8e880a53c2428e3d049b7d2197405296ddb361912a7bcf4827ced611d0c7a7da",
        "104dde4322095339f64a61d5bb108ff0bf4d780cae509fb22c256914193ff734",
        "9042581237d522828824ee3bdfd07fb03f1f942d2ea179fe722f06cc03de5b69",
        "859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534"
    );
    const PQ_VECTOR_SK_RM: &str =
        "b3f98b03126a431ccecc62ae0f68e102c2d8e1cc7b21ba85d821d8e31761e0f8";
    const PQ_VECTOR_PK_RM: &str = concat!(
        "3c282de306815eb40990929aeee0839bb37a71a052a9e5242cf15f4c4aa366e5",
        "142da0bb8da49e83840972355000288edfacce195826d1da5fff509dc5694d8a",
        "e6590fa763bd7213ece64e74c82134e3b8bb571c841967e44a500c2acfc7c1ab",
        "a59273a5bb326ef52aa43471a9ecb54ad5c12d19bc05797d59980ae788039c26",
        "5978586bbf92ce4c4b9013f3853f501a0a7b834f4843324b9bd3a07ff7f954d9",
        "7aadb7d8621c58c75bc47995d02a2f70cc3d2bc519a8606fc0c9eca0b30a998b",
        "d237297dbc0298b106dc00c2a541bdfa9a26c95ba67167acb81ac705f1952fd1",
        "73e6e23331c56db6913305384d52c51ef7facb92c08024a69e26437e1c289f77",
        "d455d08a1500c4a703acb376f424d57234fccaae84b3ae8d000ea8b128c4e259",
        "b6a976ffe650a5d9063c83996cbb00b30220ae43170eda370d623f481b24e469",
        "2e07a10777ab703d4b4a73c71e7a33a6f52b2aae7a4423aa5b69f58480b7acb0",
        "4a6dac780a345317b40b171ae0264fb057810bce9c6b5a58027e3ef851e02cce",
        "85718c396824e3986a35e12873ba1ee6ec4c2cf0a767234baa61367af5a85f44",
        "3272fc1e8c338769b8c2b9f1c58859cf920a9c26f71da71a60abf1c3e1824775",
        "b12e9608c711938475801036281e8d45a06942ba1164573ee1077b7a40ec213f",
        "e79575556bcab9f6823cab8c23297d67897bbec17b4ba6752c8913d0b781b993",
        "2a6df03505e3aa25fb6f75c20286b08b375bced9613cad18cbd42ac4063827af",
        "e5680e3cacaa96ba8f6c523236ca69da4475999abf18a25a433c94792988945d",
        "dfbb8413d367d3ac1315705797aa74632704b936cc96e689969118fac11b4f4c",
        "927a66aa670b4d8147a23a42aa6a309dc5f204902726c7ea6f1c6231a2623081",
        "48c2d2ac81123050188b44a80aa8153bc5915aa8c207b22895a8339549d281c0",
        "14162200d63cb2015a265ac48f0a3c93b9c71e05986e780c18f38c8fc5734fb7",
        "b22f34cc851413a3d17090021eef6b7019b5b93012753b150ffec031a038602f",
        "f62ffc6713c290a33ef86dbce641d579aa92c5aa1b4a6520b921efbc3c95156b",
        "34658dd14a7cead366a351c7a173907bd403c0cbc9b562281ed3712a4b6233d6",
        "0f09d80e38e67a01c1660bc02a31303560632db6c63bdbb0bdda46b4faa77ba4",
        "cabfdf0789185c295c40220f65689675882fcc452b802a4baa895ebc50a93117",
        "8d442c857ccfd503b678864a83565fec19c7ab782484877144745fc7227d5822",
        "37498916a03a4ada6321b62abda04674f39338078ac087b1a52b77781d5574d4",
        "1a2d320802b9d9bda34c8e356a5725fbae10599b83b97114c6cefca08f8d0480",
        "9b8a79f9f0a26f2b9007f501a81679f0104c67f244cf514067e04f1aac0c823a",
        "6e2cb9517d5722eb3a8326a7b23ed62266f04acca740adb142bac5ba66c5a6b1",
        "22a3180b97ccd6cf9bfc77a639515bb861a5cbbcc7f53d19b0cd66a0b64df56a",
        "15a98bff77182b7751ecc703bc947f516279a3b566485931415c4a9264bd7fcc",
        "36f1c4a1e15c3c8c17cab12805d9f585f4cba9bd496805f04c2d930a8e25248c",
        "02a362f8a56109cf263a0591ec4bb8bc6604d30dec4c71510626696865368628",
        "9d7ff82e53d504f85fae5d4f64210866450ad272b3e4849b83de72a2e3b9fcf1",
        "5ff88bc7348a401a95215ca1b16cbbfe5e082dd66029e768dadf2e52e283ce5d"
    );

    #[test]
    fn official_xwing_spec_vector_key_derivation() {
        // draft-connolly-cfrg-xwing-kem spec/test-vectors.txt vector 1: the
        // seed IS the decapsulation key; its expansion derives exactly this
        // encapsulation key.
        let seed = hex::decode(XWING_VECTOR_1_SEED).expect("vector seed hex");
        let sk = PrivateKey::from_seed(&seed).expect("vector seed parses");
        assert_eq!(
            hex::encode(sk.public_key().to_bytes()),
            XWING_VECTOR_1_PK,
            "Rust X-Wing key derivation drifted from the official spec vector"
        );
    }

    #[test]
    fn official_hpke_pq_vector_key_derivation() {
        // The draft-ietf-hpke-pq base-mode vector for our exact suite
        // (0x647a/0x0001/0x0003): skRm derives pkRm. The Go side runs the
        // same vector's key schedule (suite ID, key, base nonce, exporter
        // secret) in its own suite -- together the two pin the full stack.
        let sk = hex::decode(PQ_VECTOR_SK_RM).expect("pq skRm hex");
        let sk = PrivateKey::from_seed(&sk).expect("pq skRm parses");
        assert_eq!(
            hex::encode(sk.public_key().to_bytes()),
            PQ_VECTOR_PK_RM,
            "Rust X-Wing key derivation drifted from the official HPKE-PQ vector"
        );
    }

    // --- regeneration (the repo's OPENINFRA_REGENERATE idiom) --------------

    /// Regenerates the `envelope_rust` column of the committed vector file
    /// (`OPENINFRA_REGENERATE_SPEC_ENVELOPE_VECTORS=1 cargo test
    /// regenerate_rust_sealed_envelopes`). The Go column is NOT touched here
    /// (its regeneration lives with the Go generator); every row's Go column
    /// must still open afterwards, so a regeneration run can never silently
    /// bless a broken file. Sealing is randomized, so the regenerated bytes
    /// differ from any previous run -- that is expected; the committed file
    /// is the snapshot both suites verify against.
    #[test]
    fn regenerate_rust_sealed_envelopes() {
        if std::env::var("OPENINFRA_REGENERATE_SPEC_ENVELOPE_VECTORS").is_err() {
            return;
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/spec-envelope-crosslang.json");
        let contents = std::fs::read_to_string(&path).expect("read the vector file");
        let mut fixtures: serde_json::Value = serde_json::from_str(&contents).expect("parse");
        let row_count = fixtures["rows"].as_array().expect("rows array").len();
        let rows = fixtures["rows"].as_array_mut().expect("rows array");
        for (index, row) in rows.iter_mut().enumerate() {
            let seed = hex::decode(row["seed"].as_str().expect("seed hex")).expect("seed hex");
            let info = hex::decode(row["info"].as_str().expect("info hex")).expect("info hex");
            let sk = PrivateKey::from_seed(&seed).expect("row seed parses");
            // The Go column must still open: regeneration never blesses a
            // file whose Go half is broken.
            let go_envelope =
                hex::decode(row["envelope_go"].as_str().expect("envelope_go")).expect("hex");
            open(&sk, &info, &go_envelope).unwrap_or_else(|error| {
                panic!("row {index}: the committed Go envelope no longer opens: {error}")
            });
            let plaintext =
                hex::decode(row["plaintext_hex"].as_str().expect("plaintext")).expect("hex");
            let envelope = seal(&sk.public_key(), &info, &plaintext)
                .unwrap_or_else(|error| panic!("row {index}: seal failed: {error}"));
            row["envelope_rust"] = serde_json::Value::String(hex::encode(&envelope));
        }
        let updated = serde_json::to_string_pretty(&fixtures).expect("serialize");
        std::fs::write(&path, format!("{updated}\n")).expect("write the vector file");
        panic!(
            "regenerated {row_count} rows' envelope_rust -- review the diff and commit it \
             (this test exists to regenerate, never to pass silently)"
        );
    }
}
