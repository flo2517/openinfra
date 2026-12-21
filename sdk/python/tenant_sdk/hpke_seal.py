"""HPKE envelopes to a provider's X-Wing key (RFC 9180 base mode, OpenInfra suite).

The suite is the one Go's hybridkem.Seal and Open use: KEM 0x647a (X-Wing, cryptography's
MLKEM768_X25519), KDF HKDF-SHA256, AEAD ChaCha20-Poly1305, no AAD. The info string is bound into
the key schedule, so the caller must pass the same info to open (the spec envelope composes it from
the genesis hash and the lease id). The envelope is the 1120-byte encapsulation followed by the
ciphertext and its 16-byte tag.

cryptography provides the whole HPKE suite, so this module is glue around it. The interop with Go is
checked in both directions by tests/test_hpke_interop.py against sdk/vectors/hpke-interop-*.json.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from . import xwing

PUBLIC_KEY_SIZE = xwing.PUBLIC_KEY_SIZE
ENCAPSULATION_SIZE = xwing.ENCAPSULATION_SIZE
TAG_SIZE = 16

_SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)


class HpkeError(ValueError):
    pass


def _public_key(public_key_bytes: bytes) -> hpke.MLKEM768X25519PublicKey:
    if len(public_key_bytes) != PUBLIC_KEY_SIZE:
        raise HpkeError(f"the public key is {len(public_key_bytes)} bytes, expected {PUBLIC_KEY_SIZE}")
    split = xwing.MLKEM768_PUBLIC_KEY_SIZE
    try:
        pq = MLKEM768PublicKey.from_public_bytes(public_key_bytes[:split])
        x = X25519PublicKey.from_public_bytes(public_key_bytes[split:])
        return hpke.MLKEM768X25519PublicKey(pq, x)
    except ValueError as err:
        raise HpkeError(f"the public key is not valid: {err}") from err


def seal(public_key_bytes: bytes, info: bytes, plaintext: bytes) -> bytes:
    """An HPKE envelope of plaintext to the X-Wing public key, bound to info."""
    return _SUITE.encrypt(plaintext, _public_key(public_key_bytes), info)


def open_envelope(seed: bytes, info: bytes, envelope: bytes) -> bytes:
    """The plaintext of an envelope made for the key with this seed, under the same info.

    Raises HpkeError when the envelope is too short, was made for another key or info, or was
    altered: all of these fail the AEAD check, and the error does not say which.
    """
    if len(envelope) < ENCAPSULATION_SIZE + TAG_SIZE:
        raise HpkeError(f"the envelope is {len(envelope)} bytes, at least {ENCAPSULATION_SIZE + TAG_SIZE} expected")
    sk_pq, sk_x = xwing._keys(seed)
    try:
        return _SUITE.decrypt(envelope, hpke.MLKEM768X25519PrivateKey(sk_pq, sk_x), info)
    except (InvalidTag, ValueError) as err:
        raise HpkeError("the envelope did not open") from err
