"""X-Wing (hybrid X25519 + ML-KEM-768) decapsulation, with our own combiner.

Follows draft-connolly-cfrg-xwing-kem as the Go hybridkem package does (the draft has no final
test vectors; Go's outputs are the reference, and the three spec vectors Go checks are the
known answers here). Key derivation: SHAKE256(seed) gives the ML-KEM-768 seed (64 bytes) then the
X25519 scalar (32 bytes). The combiner is SHA3-256(ss_M || ss_X || ct_X || pk_X || label).

This module decapsulates only. Encapsulation is random in cryptography's ML-KEM API, so the
deterministic encapsulation path is checked in the Go tests and in the TypeScript package, not here.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization

XWING_LABEL = b"\\.//^\\"
MLKEM768_CIPHERTEXT_SIZE = 1088
X25519_SIZE = 32
ENCAPSULATION_SIZE = MLKEM768_CIPHERTEXT_SIZE + X25519_SIZE  # 1120
PUBLIC_KEY_SIZE = 1184 + X25519_SIZE  # 1216
SHARED_SECRET_SIZE = 32


class XWingError(ValueError):
    pass


def _expand(seed: bytes) -> tuple[bytes, bytes]:
    if len(seed) != 32:
        raise XWingError("the X-Wing seed is 32 bytes")
    stream = hashlib.shake_256(seed).digest(64 + X25519_SIZE)
    return stream[:64], stream[64:]


def _keys(seed: bytes):
    seed_pq, seed_x = _expand(seed)
    sk_pq = MLKEM768PrivateKey.from_seed_bytes(seed_pq)
    sk_x = X25519PrivateKey.from_private_bytes(seed_x)
    return sk_pq, sk_x


def public_key(seed: bytes) -> bytes:
    """The 1216-byte X-Wing encapsulation key: ML-KEM-768 key, then the X25519 key."""
    sk_pq, sk_x = _keys(seed)
    pk_pq = sk_pq.public_key().public_bytes_raw()
    pk_x = sk_x.public_key().public_bytes_raw()
    return pk_pq + pk_x


def _combine(ss_pq: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_pq + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def decapsulate(seed: bytes, ciphertext: bytes) -> bytes:
    """The 32-byte shared secret for a 1120-byte X-Wing ciphertext."""
    if len(ciphertext) != ENCAPSULATION_SIZE:
        raise XWingError(f"the ciphertext is {len(ciphertext)} bytes, expected {ENCAPSULATION_SIZE}")
    sk_pq, sk_x = _keys(seed)
    ct_pq, ct_x = ciphertext[:MLKEM768_CIPHERTEXT_SIZE], ciphertext[MLKEM768_CIPHERTEXT_SIZE:]
    # ML-KEM-768 decapsulation uses implicit rejection on a bad ciphertext (FIPS 203).
    ss_pq = sk_pq.decapsulate(ct_pq)
    try:
        ss_x = sk_x.exchange(X25519PublicKey.from_public_bytes(ct_x))
    except ValueError as err:
        raise XWingError(f"the X25519 part is not a valid point: {err}") from err
    pk_x = sk_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _combine(ss_pq, ss_x, ct_x, pk_x)
