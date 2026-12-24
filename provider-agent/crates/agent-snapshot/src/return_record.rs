//! The manifest return record (ADR-057 Amendment 8, rules 2 to 3 and the changes
//! that follow them): the sealed manifest the Agent returns to the tenant through
//! the lease's mailboxes, and the signed record that names it.
//!
//! The Agent signs the record with its provider composite key. That signature
//! lets a mailbox refuse a record that is not from the lease's provider. It is not
//! the tenant's evidence: only the tenant's TSI signature on the manifest makes a
//! snapshot valid (§3.3).
//!
//! Sealing: the manifest plaintext is prefixed with its true length (u64 LE),
//! padded with zeros to the smallest bucket that holds it, and sealed with
//! ChaCha20-Poly1305. The sealed bytes are `nonce (12) || ciphertext || tag (16)`.
//! The key is `HKDF-SHA256(ikm = DEK, salt = empty, info = seal-info || genesis ||
//! snapshot_id)`. The associated data is `lease_id (u64 LE) || snapshot_id ||
//! order_sequence (u64 LE)`.

use agent_core::composite::{self, CompositeKeyPair, ParamSet};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// The record format version. A decoder refuses any other value.
pub const FORMAT_VERSION: u16 = 1;
/// Domain prefix of the signed digest (ADR-057 Amendment 8, "Signature checked before storing").
pub const RECORD_DOMAIN: &[u8] = b"openinfra-snapshot-manifest-return-v1\0";
/// The composite context the record's signature is made under.
pub const RECORD_CONTEXT: &str = "openinfra-snapshot-manifest-return-v1";
const SEAL_INFO: &[u8] = b"openinfra-snapshot-manifest-seal-v1";
/// Length of the nonce that prefixes the sealed bytes.
pub const NONCE_LEN: usize = 12;
/// Length of the AEAD tag that follows the ciphertext.
pub const TAG_LEN: usize = 16;
/// The length prefix of the sealed plaintext.
const LEN_PREFIX: usize = 8;
/// Length of a composite signature under the Composite65 parameter set, which is the
/// only set a v1 record is signed under.
pub fn signature_len() -> usize {
    ParamSet::Composite65.signature_size()
}
/// The padding buckets, in bytes of plaintext. The bucket is a class of four-fold steps.
pub const BUCKETS: [u32; 8] = [
    4 << 10,
    16 << 10,
    64 << 10,
    256 << 10,
    1 << 20,
    4 << 20,
    16 << 20,
    64 << 20,
];
/// Bytes of the fixed part of a record, before the signature.
pub const FIXED_LEN: usize = 2 + 32 + 8 + 32 + 8 + 32 + 4 + 1 + 32 + 8 + 32;
const STORAGE_INLINE: u8 = 0;
const STORAGE_BLOB: u8 = 1;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReturnError {
    #[error("the return record is not {FIXED_LEN} bytes plus a signature")]
    Truncated,
    #[error("unknown return record format version")]
    Version,
    #[error("unknown storage tag")]
    Storage,
    #[error("the blob fields must be zero when the sealed manifest is inline")]
    InlineFields,
    #[error("the record does not name this lease, snapshot, sequence or genesis")]
    Identity,
    #[error("the record names another provider key")]
    ProviderKey,
    #[error("the record signature does not verify")]
    Signature,
    #[error("the sealed manifest does not match the record's hash")]
    SealedHash,
    #[error("the sealed manifest is not the bucket its record names")]
    SealedSize,
    #[error("the manifest is larger than the largest bucket")]
    TooLarge,
    #[error("the manifest does not open under this DEK and identity")]
    Open,
    #[error("the padded plaintext is malformed")]
    Padding,
    #[error("the composite signing failed")]
    Sign,
    #[error("the entry is not the record, its signature and, when inline, its sealed bytes")]
    EntryLength,
    #[error("the bucket is not one of the listed sizes")]
    BucketSize,
    #[error("the record does not name the identity the caller expects")]
    Expected,
    #[error("the manifest could not be sealed")]
    Seal,
}

/// The identity a sealed manifest is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub chain_genesis: [u8; 32],
    pub lease_id: u64,
    pub snapshot_id: [u8; 32],
    pub order_sequence: u64,
}

/// Where the sealed manifest is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Storage {
    /// The sealed bytes travel inside the record.
    Inline,
    /// The sealed bytes are a blob with this id and size, stored with the chunks.
    Blob { blob_id: [u8; 32], blob_size: u64 },
}

/// The fields a record names, which the signature covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fields {
    pub identity: Identity,
    pub sealed_manifest_hash: [u8; 32],
    pub bucket: u32,
    pub storage: Storage,
    pub provider_key_id: [u8; 32],
}

/// A signed return record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub fields: Fields,
    pub signature: Vec<u8>,
}

/// The smallest bucket that holds `manifest_len` bytes of manifest plus its length prefix.
pub fn bucket_for(manifest_len: usize) -> Result<u32, ReturnError> {
    let need = manifest_len
        .checked_add(LEN_PREFIX)
        .ok_or(ReturnError::TooLarge)?;
    BUCKETS
        .iter()
        .copied()
        .find(|&b| need <= b as usize)
        .ok_or(ReturnError::TooLarge)
}

/// Seals a manifest under the DEK and the identity it belongs to.
pub fn seal_manifest(
    dek: &[u8; 32],
    identity: &Identity,
    manifest: &[u8],
) -> Result<(Vec<u8>, u32), ReturnError> {
    let bucket = bucket_for(manifest.len())?;
    let mut plain = vec![0u8; bucket as usize];
    plain[..LEN_PREFIX].copy_from_slice(&(manifest.len() as u64).to_le_bytes());
    plain[LEN_PREFIX..LEN_PREFIX + manifest.len()].copy_from_slice(manifest);
    let sealed = seal_padded(dek, identity, &plain);
    plain.zeroize();
    Ok((sealed?, bucket))
}

fn seal_padded(dek: &[u8; 32], identity: &Identity, plain: &[u8]) -> Result<Vec<u8>, ReturnError> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut key = manifest_key(dek, identity);
    let aead = ChaCha20Poly1305::new((&key).into());
    let ad = associated_data(identity);
    let ct = aead
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: &ad,
            },
        )
        .map_err(|_| ReturnError::Seal);
    key.zeroize();
    let mut out = Vec::with_capacity(NONCE_LEN + plain.len() + TAG_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct?);
    Ok(out)
}

/// Opens a sealed manifest for the identity the caller expects, under the lease's provider key.
/// The record's signature and key are checked first, and its identity must be the expected one;
/// only then is the sealed manifest hashed, opened and unpadded. This is the one way to open.
pub fn open_verified(
    record: &Record,
    provider_public_key: &[u8],
    expected: &Identity,
    dek: &[u8; 32],
    sealed: &[u8],
) -> Result<Vec<u8>, ReturnError> {
    verify(record, provider_public_key)?;
    if record.fields.identity != *expected {
        return Err(ReturnError::Expected);
    }
    open_sealed(&record.fields, dek, sealed)
}

/// Opens a sealed manifest against fields that were not checked. Private: only
/// [`open_verified`] calls it.
fn open_sealed(fields: &Fields, dek: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, ReturnError> {
    if !BUCKETS.contains(&fields.bucket) {
        return Err(ReturnError::BucketSize);
    }
    let hash: [u8; 32] = Sha256::digest(sealed).into();
    if hash != fields.sealed_manifest_hash {
        return Err(ReturnError::SealedHash);
    }
    if sealed.len() != NONCE_LEN + fields.bucket as usize + TAG_LEN {
        return Err(ReturnError::SealedSize);
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let mut key = manifest_key(dek, &fields.identity);
    let aead = ChaCha20Poly1305::new((&key).into());
    let ad = associated_data(&fields.identity);
    let plain = aead.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &ad });
    key.zeroize();
    let mut plain = plain.map_err(|_| ReturnError::Open)?;
    let result = unpad(&plain, fields.bucket);
    plain.zeroize();
    result
}

fn unpad(plain: &[u8], bucket: u32) -> Result<Vec<u8>, ReturnError> {
    if plain.len() != bucket as usize || plain.len() < LEN_PREFIX {
        return Err(ReturnError::Padding);
    }
    let len = u64::from_le_bytes(plain[..LEN_PREFIX].try_into().expect("8 bytes")) as usize;
    if len > plain.len() - LEN_PREFIX {
        return Err(ReturnError::Padding);
    }
    // The bucket must be the smallest one that holds the manifest.
    if bucket_for(len)? != bucket {
        return Err(ReturnError::Padding);
    }
    let body_end = LEN_PREFIX + len;
    if plain[body_end..].iter().any(|&b| b != 0) {
        return Err(ReturnError::Padding);
    }
    Ok(plain[LEN_PREFIX..body_end].to_vec())
}

fn manifest_key(dek: &[u8; 32], identity: &Identity) -> [u8; 32] {
    let mut info = Vec::with_capacity(SEAL_INFO.len() + 64);
    info.extend_from_slice(SEAL_INFO);
    info.extend_from_slice(&identity.chain_genesis);
    info.extend_from_slice(&identity.snapshot_id);
    let hk = Hkdf::<Sha256>::new(Some(&[]), dek);
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out)
        .expect("32 bytes is a valid HKDF length");
    out
}

fn associated_data(identity: &Identity) -> Vec<u8> {
    let mut ad = Vec::with_capacity(8 + 32 + 8);
    ad.extend_from_slice(&identity.lease_id.to_le_bytes());
    ad.extend_from_slice(&identity.snapshot_id);
    ad.extend_from_slice(&identity.order_sequence.to_le_bytes());
    ad
}

/// The fixed bytes of a record: everything the signature covers.
pub fn fields_bytes(f: &Fields) -> [u8; FIXED_LEN] {
    let mut out = [0u8; FIXED_LEN];
    let mut at = 0;
    let mut put = |src: &[u8]| {
        out[at..at + src.len()].copy_from_slice(src);
        at += src.len();
    };
    put(&FORMAT_VERSION.to_le_bytes());
    put(&f.identity.chain_genesis);
    put(&f.identity.lease_id.to_le_bytes());
    put(&f.identity.snapshot_id);
    put(&f.identity.order_sequence.to_le_bytes());
    put(&f.sealed_manifest_hash);
    put(&f.bucket.to_le_bytes());
    match f.storage {
        Storage::Inline => {
            put(&[STORAGE_INLINE]);
            put(&[0u8; 32]);
            put(&0u64.to_le_bytes());
        }
        Storage::Blob { blob_id, blob_size } => {
            put(&[STORAGE_BLOB]);
            put(&blob_id);
            put(&blob_size.to_le_bytes());
        }
    }
    put(&f.provider_key_id);
    debug_assert_eq!(at, FIXED_LEN);
    out
}

/// The digest the record's signature is made over.
pub fn signed_digest(f: &Fields) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(RECORD_DOMAIN);
    h.update(fields_bytes(f));
    h.finalize().into()
}

/// Signs the fields with the provider's composite key. The key id is taken from the key.
pub fn sign(
    identity: Identity,
    sealed_manifest_hash: [u8; 32],
    bucket: u32,
    storage: Storage,
    key: &CompositeKeyPair,
) -> Result<Record, ReturnError> {
    let fields = Fields {
        identity,
        sealed_manifest_hash,
        bucket,
        storage,
        provider_key_id: composite::short_id(&key.public_key()),
    };
    let signature = key
        .sign(RECORD_CONTEXT, &signed_digest(&fields))
        .map_err(|_| ReturnError::Sign)?;
    Ok(Record { fields, signature })
}

/// The mailbox entry: the fixed fields, the signature, then the sealed manifest when
/// it is inline. A blob record has no sealed bytes after its signature.
pub fn encode_entry(record: &Record, sealed_inline: Option<&[u8]>) -> Result<Vec<u8>, ReturnError> {
    if record.signature.len() != signature_len() {
        return Err(ReturnError::Signature);
    }
    let mut out = fields_bytes(&record.fields).to_vec();
    out.extend_from_slice(&record.signature);
    match (record.fields.storage, sealed_inline) {
        (Storage::Inline, Some(sealed)) => out.extend_from_slice(sealed),
        (Storage::Blob { .. }, None) => {}
        _ => return Err(ReturnError::EntryLength),
    }
    Ok(out)
}

/// Decodes a mailbox entry into its record and, when the record is inline, its sealed
/// bytes. The sealed bytes must be the bucket the record names. The signature is
/// checked by [`verify`], not here.
pub fn decode_entry(bytes: &[u8]) -> Result<(Record, Option<Vec<u8>>), ReturnError> {
    let sig_len = signature_len();
    if bytes.len() < FIXED_LEN + sig_len {
        return Err(ReturnError::Truncated);
    }
    let (record, rest) = decode_record(bytes)?;
    match record.fields.storage {
        Storage::Blob { .. } => {
            if !rest.is_empty() {
                return Err(ReturnError::EntryLength);
            }
            Ok((record, None))
        }
        Storage::Inline => {
            let sealed_len = NONCE_LEN + record.fields.bucket as usize + TAG_LEN;
            if rest.len() != sealed_len {
                return Err(ReturnError::EntryLength);
            }
            let sealed = rest.to_vec();
            Ok((record, Some(sealed)))
        }
    }
}

fn decode_record(bytes: &[u8]) -> Result<(Record, &[u8]), ReturnError> {
    let sig_len = signature_len();
    if bytes.len() < FIXED_LEN + sig_len {
        return Err(ReturnError::Truncated);
    }
    let (fixed, rest) = bytes.split_at(FIXED_LEN);
    let (signature, rest) = rest.split_at(sig_len);
    let version = u16::from_le_bytes([fixed[0], fixed[1]]);
    if version != FORMAT_VERSION {
        return Err(ReturnError::Version);
    }
    let read32 = |at: usize| -> [u8; 32] { fixed[at..at + 32].try_into().expect("32 bytes") };
    let read64 =
        |at: usize| -> u64 { u64::from_le_bytes(fixed[at..at + 8].try_into().expect("8 bytes")) };
    let identity = Identity {
        chain_genesis: read32(2),
        lease_id: read64(34),
        snapshot_id: read32(42),
        order_sequence: read64(74),
    };
    let sealed_manifest_hash = read32(82);
    let bucket = u32::from_le_bytes(fixed[114..118].try_into().expect("4 bytes"));
    if !BUCKETS.contains(&bucket) {
        return Err(ReturnError::BucketSize);
    }
    let tag = fixed[118];
    let blob_id = read32(119);
    let blob_size = read64(151);
    let storage = match tag {
        STORAGE_INLINE => {
            if blob_id != [0u8; 32] || blob_size != 0 {
                return Err(ReturnError::InlineFields);
            }
            Storage::Inline
        }
        STORAGE_BLOB => Storage::Blob { blob_id, blob_size },
        _ => return Err(ReturnError::Storage),
    };
    let provider_key_id = read32(159);
    Ok((
        Record {
            fields: Fields {
                identity,
                sealed_manifest_hash,
                bucket,
                storage,
                provider_key_id,
            },
            signature: signature.to_vec(),
        },
        rest,
    ))
}

/// Checks the record's signature under the lease's provider public key, read from
/// the finalized chain, and that the record names that key.
pub fn verify(record: &Record, provider_public_key: &[u8]) -> Result<(), ReturnError> {
    if composite::short_id(provider_public_key) != record.fields.provider_key_id {
        return Err(ReturnError::ProviderKey);
    }
    composite::verify(
        provider_public_key,
        RECORD_CONTEXT,
        &signed_digest(&record.fields),
        &record.signature,
    )
    .map_err(|_| ReturnError::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; 32] = [0x41; 32];
    const SNAP: [u8; 32] = [0x51; 32];
    const DEK: [u8; 32] = [0x11; 32];

    fn identity() -> Identity {
        Identity {
            chain_genesis: GENESIS,
            lease_id: 7,
            snapshot_id: SNAP,
            order_sequence: 3,
        }
    }

    fn key() -> CompositeKeyPair {
        CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x44; 64]).unwrap()
    }

    /// Seals and signs a manifest, the way the pass returns it.
    fn returned(manifest: &[u8]) -> (Record, Vec<u8>) {
        let (sealed, bucket) = seal_manifest(&DEK, &identity(), manifest).unwrap();
        let hash: [u8; 32] = Sha256::digest(&sealed).into();
        let rec = sign(identity(), hash, bucket, Storage::Inline, &key()).unwrap();
        (rec, sealed)
    }

    #[test]
    fn a_returned_manifest_opens_with_its_dek_and_identity() {
        let manifest = b"the unsigned manifest, a few bytes".to_vec();
        let (rec, sealed) = returned(&manifest);
        verify(&rec, &key().public_key()).expect("the record verifies");
        let opened = open_verified(&rec, &key().public_key(), &identity(), &DEK, &sealed).unwrap();
        assert_eq!(opened, manifest);
    }

    #[test]
    fn an_inline_entry_round_trips_with_its_sealed_bytes() {
        let (rec, sealed) = returned(b"m");
        let entry = encode_entry(&rec, Some(&sealed)).unwrap();
        let (back, back_sealed) = decode_entry(&entry).unwrap();
        assert_eq!(back, rec);
        assert_eq!(back_sealed.as_deref(), Some(&sealed[..]));
        verify(&back, &key().public_key()).unwrap();
    }

    #[test]
    fn an_inline_entry_must_carry_exactly_its_sealed_bytes() {
        let (rec, sealed) = returned(b"m");
        let mut longer = sealed.clone();
        longer.push(0);
        assert_eq!(
            decode_entry(&encode_entry(&rec, Some(&longer)).unwrap()),
            Err(ReturnError::EntryLength)
        );
        let entry = encode_entry(&rec, Some(&sealed)).unwrap();
        assert_eq!(
            decode_entry(&entry[..entry.len() - 1]),
            Err(ReturnError::EntryLength)
        );
        assert_eq!(encode_entry(&rec, None), Err(ReturnError::EntryLength));
    }

    #[test]
    fn a_record_that_names_another_lease_fails_the_signature() {
        let (mut rec, _) = returned(b"m");
        rec.fields.identity.lease_id = 8;
        assert_eq!(
            verify(&rec, &key().public_key()),
            Err(ReturnError::Signature)
        );
    }

    #[test]
    fn a_record_from_another_key_is_refused_before_the_signature() {
        let (rec, _) = returned(b"m");
        let other = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x55; 64]).unwrap();
        assert_eq!(
            verify(&rec, &other.public_key()),
            Err(ReturnError::ProviderKey)
        );
    }

    #[test]
    fn the_padding_buckets_are_the_smallest_that_hold_the_manifest() {
        assert_eq!(bucket_for(0).unwrap(), 4096);
        assert_eq!(bucket_for(4096 - LEN_PREFIX).unwrap(), 4096);
        assert_eq!(bucket_for(4096 - LEN_PREFIX + 1).unwrap(), 16384);
        assert_eq!(bucket_for(5000).unwrap(), 16384);
        assert_eq!(
            bucket_for((64 << 20) - LEN_PREFIX + 1),
            Err(ReturnError::TooLarge)
        );
    }

    #[test]
    fn a_sealed_manifest_is_the_size_of_its_bucket_not_of_its_manifest() {
        let (_, small) = returned(&[1u8; 10]);
        let (_, bigger) = returned(&[1u8; 3000]);
        assert_eq!(small.len(), NONCE_LEN + 4096 + TAG_LEN);
        assert_eq!(small.len(), bigger.len());
    }

    #[test]
    fn a_wrong_dek_or_a_changed_identity_does_not_open_the_manifest() {
        let (rec, sealed) = returned(b"secret manifest");
        let pk = key().public_key();
        assert_eq!(
            open_verified(&rec, &pk, &identity(), &[0x12; 32], &sealed),
            Err(ReturnError::Open)
        );
        // The identity the caller expects must be the record's own.
        let mut other = identity();
        other.lease_id = 8;
        assert_eq!(
            open_verified(&rec, &pk, &other, &DEK, &sealed),
            Err(ReturnError::Expected)
        );
        // Under a changed identity the key and associated data differ, so the AEAD refuses.
        let mut changed = rec.fields;
        changed.identity.lease_id = 8;
        assert_eq!(open_sealed(&changed, &DEK, &sealed), Err(ReturnError::Open));
        let mut wrong_seq = rec.fields;
        wrong_seq.identity.order_sequence = 4;
        assert_eq!(
            open_sealed(&wrong_seq, &DEK, &sealed),
            Err(ReturnError::Open)
        );
    }

    /// MN15: an unverified record's sealed manifest is never opened.
    #[test]
    fn an_unverified_record_is_not_opened() {
        let (mut rec, sealed) = returned(b"secret manifest");
        rec.signature[0] ^= 1;
        assert_eq!(
            open_verified(&rec, &key().public_key(), &identity(), &DEK, &sealed),
            Err(ReturnError::Signature)
        );
        let (rec, sealed) = returned(b"secret manifest");
        let other = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x55; 64]).unwrap();
        assert_eq!(
            open_verified(&rec, &other.public_key(), &identity(), &DEK, &sealed),
            Err(ReturnError::ProviderKey)
        );
    }

    /// MN16: a bucket outside the listed sizes is refused before any sealed byte is read.
    #[test]
    fn a_bucket_outside_the_listed_sizes_is_refused() {
        let (rec, sealed) = returned(b"m");
        let entry = encode_entry(&rec, Some(&sealed)).unwrap();
        let mut odd = entry.clone();
        odd[114..118].copy_from_slice(&8192u32.to_le_bytes());
        assert_eq!(decode_entry(&odd).map(|_| ()), Err(ReturnError::BucketSize));
        let mut fields = rec.fields;
        fields.bucket = 8192;
        assert_eq!(
            open_sealed(&fields, &DEK, &sealed),
            Err(ReturnError::BucketSize)
        );
    }

    /// MN17: after a key rotation, a record under the previous key is refused and one under the
    /// present key is accepted.
    #[test]
    fn a_record_under_a_rotated_key_is_refused_and_the_present_key_is_accepted() {
        let previous = key();
        let present = CompositeKeyPair::from_seed(ParamSet::Composite65, &[0x66; 64]).unwrap();
        let (sealed, bucket) = seal_manifest(&DEK, &identity(), b"m").unwrap();
        let hash: [u8; 32] = Sha256::digest(&sealed).into();
        let old = sign(identity(), hash, bucket, Storage::Inline, &previous).unwrap();
        let new = sign(identity(), hash, bucket, Storage::Inline, &present).unwrap();
        assert_eq!(
            verify(&old, &present.public_key()),
            Err(ReturnError::ProviderKey)
        );
        verify(&new, &present.public_key()).unwrap();
        assert_eq!(
            open_verified(&old, &present.public_key(), &identity(), &DEK, &sealed),
            Err(ReturnError::ProviderKey)
        );
    }

    #[test]
    fn a_changed_sealed_byte_fails_the_hash_check() {
        let (rec, mut sealed) = returned(b"m");
        sealed[NONCE_LEN] ^= 1;
        assert_eq!(
            open_sealed(&rec.fields, &DEK, &sealed),
            Err(ReturnError::SealedHash)
        );
    }

    #[test]
    fn a_bucket_that_is_not_the_smallest_is_refused() {
        // A manifest of 10 bytes sealed into the 16 KiB bucket: it opens, but the
        // bucket is not the smallest that holds it.
        let mut plain = vec![0u8; 16384];
        plain[..8].copy_from_slice(&10u64.to_le_bytes());
        plain[8..18].copy_from_slice(&[9u8; 10]);
        let sealed = seal_padded(&DEK, &identity(), &plain).unwrap();
        let hash: [u8; 32] = Sha256::digest(&sealed).into();
        let fields = Fields {
            identity: identity(),
            sealed_manifest_hash: hash,
            bucket: 16384,
            storage: Storage::Inline,
            provider_key_id: [0; 32],
        };
        assert_eq!(
            open_sealed(&fields, &DEK, &sealed),
            Err(ReturnError::Padding)
        );
    }

    #[test]
    fn non_zero_padding_is_refused() {
        let mut plain = vec![0u8; 4096];
        plain[..8].copy_from_slice(&4u64.to_le_bytes());
        plain[8..12].copy_from_slice(&[1u8; 4]);
        plain[4095] = 1;
        let sealed = seal_padded(&DEK, &identity(), &plain).unwrap();
        let hash: [u8; 32] = Sha256::digest(&sealed).into();
        let fields = Fields {
            identity: identity(),
            sealed_manifest_hash: hash,
            bucket: 4096,
            storage: Storage::Inline,
            provider_key_id: [0; 32],
        };
        assert_eq!(
            open_sealed(&fields, &DEK, &sealed),
            Err(ReturnError::Padding)
        );
    }

    #[test]
    fn a_decoder_refuses_another_version_storage_tag_or_inline_blob_fields() {
        let (rec, sealed) = returned(b"m");
        let good = encode_entry(&rec, Some(&sealed)).unwrap();

        let mut v2 = good.clone();
        v2[0] = 2;
        assert_eq!(decode_entry(&v2).map(|_| ()), Err(ReturnError::Version));

        let mut bad_tag = good.clone();
        bad_tag[118] = 2;
        assert_eq!(
            decode_entry(&bad_tag).map(|_| ()),
            Err(ReturnError::Storage)
        );

        let mut inline_blob = good.clone();
        inline_blob[119] = 1;
        assert_eq!(
            decode_entry(&inline_blob).map(|_| ()),
            Err(ReturnError::InlineFields)
        );

        assert_eq!(
            decode_entry(&good[..FIXED_LEN]).map(|_| ()),
            Err(ReturnError::Truncated)
        );
    }

    #[test]
    fn a_blob_record_carries_its_blob_id_and_size() {
        let (sealed, bucket) = seal_manifest(&DEK, &identity(), b"m").unwrap();
        let hash: [u8; 32] = Sha256::digest(&sealed).into();
        let storage = Storage::Blob {
            blob_id: [0x77; 32],
            blob_size: sealed.len() as u64,
        };
        let rec = sign(identity(), hash, bucket, storage, &key()).unwrap();
        let entry = encode_entry(&rec, None).unwrap();
        let (back, no_sealed) = decode_entry(&entry).unwrap();
        assert_eq!(no_sealed, None);
        assert_eq!(back.fields.storage, storage);
        verify(&back, &key().public_key()).unwrap();
    }
}
