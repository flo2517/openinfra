"""HPKE envelopes to a provider's X-Wing key (RFC 9180 base mode, OpenInfra suite).

The suite is the one Go's hybridkem.Seal and Open use: KEM 0x647a (X-Wing, cryptography's
MLKEM768_X25519), KDF HKDF-SHA256, AEAD ChaCha20-Poly1305, no AAD. The info string is bound into
the key schedule, so the caller must pass the same info to open (the spec envelope composes it from
the genesis hash and the lease id). The envelope is the 1120-byte encapsulation followed by the
ciphertext and its 16-byte tag.

All of the KEM, the combiner and the key schedule come from cryptography's HPKE module, which needs
cryptography 48 or later. This module only derives the X-Wing keys from a 32-byte seed (SHAKE256, as
Go's crypto/hpke does) and wraps seal and open. The interop with Go is checked in both directions by
tests/test_hpke_interop.py against sdk/vectors/hpke-interop-*.json.
"""

from __future__ import annotations

import hashlib

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hpke
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives import serialization

    from cryptography.hazmat.backends.openssl.backend import backend as _openssl

    _SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)
    _MLKEM_OK = _openssl.mlkem_supported()
except (ImportError, AttributeError):
    _MLKEM_OK = False
if not _MLKEM_OK:
    import cryptography

    raise ImportError(
        "the OpenInfra tenant SDK needs cryptography 48 or later, with ML-KEM-768 in its bundled OpenSSL "
        f"(HPKE with the X-Wing KEM); this is cryptography {cryptography.__version__}. "
        "Upgrade with: pip install 'cryptography>=48'"
    )

MLKEM768_PUBLIC_KEY_SIZE = 1184
X25519_SIZE = 32
PUBLIC_KEY_SIZE = MLKEM768_PUBLIC_KEY_SIZE + X25519_SIZE  # 1216
ENCAPSULATION_SIZE = 1088 + X25519_SIZE  # 1120
TAG_SIZE = 16


class HpkeError(ValueError):
    pass


def _keys(seed: bytes):
    """The X-Wing private keys for a 32-byte seed: ML-KEM-768 (64 bytes of SHAKE256) then X25519."""
    if len(seed) != 32:
        raise HpkeError("the X-Wing seed is 32 bytes")
    stream = hashlib.shake_256(seed).digest(64 + X25519_SIZE)
    return MLKEM768PrivateKey.from_seed_bytes(stream[:64]), X25519PrivateKey.from_private_bytes(stream[64:])


def public_key(seed: bytes) -> bytes:
    """The 1216-byte X-Wing public key for a 32-byte seed."""
    sk_pq, sk_x = _keys(seed)
    raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
    return sk_pq.public_key().public_bytes_raw() + sk_x.public_key().public_bytes(*raw)


def _public_key(public_key_bytes: bytes) -> hpke.MLKEM768X25519PublicKey:
    if len(public_key_bytes) != PUBLIC_KEY_SIZE:
        raise HpkeError(f"the public key is {len(public_key_bytes)} bytes, expected {PUBLIC_KEY_SIZE}")
    try:
        pq = MLKEM768PublicKey.from_public_bytes(public_key_bytes[:MLKEM768_PUBLIC_KEY_SIZE])
        x = X25519PublicKey.from_public_bytes(public_key_bytes[MLKEM768_PUBLIC_KEY_SIZE:])
        return hpke.MLKEM768X25519PublicKey(pq, x)
    except ValueError as err:
        raise HpkeError(f"the public key is not valid: {err}") from err


def _require_info(info: bytes) -> None:
    # An envelope bound to nothing is refused: every caller composes a lease-specific info.
    if not info:
        raise HpkeError("the info must be non-empty: an envelope must be bound to something")


def seal(public_key_bytes: bytes, info: bytes, plaintext: bytes) -> bytes:
    """An HPKE envelope of plaintext to the X-Wing public key, bound to info."""
    _require_info(info)
    key = _public_key(public_key_bytes)
    try:
        return _SUITE.encrypt(plaintext, key, info)
    except ValueError as err:
        # cryptography refuses a low-order X25519 part at encryption time, not at parse time.
        raise HpkeError(f"the public key cannot be used: {err}") from err


def open_envelope(seed: bytes, info: bytes, envelope: bytes) -> bytes:
    """The plaintext of an envelope made for the key with this seed, under the same info.

    Raises HpkeError when the envelope is too short, was made for another key or info, or was
    altered: all of these fail the AEAD check, and the error does not say which.
    """
    _require_info(info)
    if len(envelope) < ENCAPSULATION_SIZE + TAG_SIZE:
        raise HpkeError(f"the envelope is {len(envelope)} bytes, at least {ENCAPSULATION_SIZE + TAG_SIZE} expected")
    sk_pq, sk_x = _keys(seed)
    try:
        return _SUITE.decrypt(envelope, hpke.MLKEM768X25519PrivateKey(sk_pq, sk_x), info)
    except (InvalidTag, ValueError) as err:
        raise HpkeError("the envelope did not open") from err
