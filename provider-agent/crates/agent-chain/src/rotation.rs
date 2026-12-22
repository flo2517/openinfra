//! Key rotation (ADR-049 Amendment 6): the call bytes of `pallet-keys`, and
//! the submission of this Agent's own rotation.
//!
//! The provider's records stay keyed by its first account. After a rotation
//! the present key signs for it through `act_as`, which
//! [`crate::submit::sign_and_submit`] adds by itself.

/// `pallet-keys`' index in the runtime's `construct_runtime!`.
const KEYS_PALLET: u8 = 27;
const ACT_AS: u8 = 0;
const ROTATE: u8 = 1;
/// The `KeySignature::Ed25519` variant.
const ED25519: u8 = 0;
const DOMAIN: &[u8; 25] = b"openinfra/key-rotation/v1";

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
