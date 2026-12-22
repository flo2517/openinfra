"""The envelope signature for PutEnvelope (ADR-045 Amendment 1). The digest and
wire shape match control-plane/internal/envelopesig byte for byte."""

import hashlib
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DOMAIN_PREFIX = b"openinfra-envelope-signature-v1\x00"
SCHEME_ED25519 = 0


def envelope_digest(genesis: bytes, lease_id: int, envelope: bytes) -> bytes:
    """sha256(DOMAIN_PREFIX || genesis || lease_id (u64 LE) || sha256(envelope))."""
    if len(genesis) != 32:
        raise ValueError("genesis hash must be 32 bytes")
    inner = hashlib.sha256(envelope).digest()
    return hashlib.sha256(DOMAIN_PREFIX + genesis + struct.pack("<Q", lease_id) + inner).digest()


def _private_key(seed: bytes) -> Ed25519PrivateKey:
    if len(seed) != 32:
        raise ValueError("the wallet seed must be exactly 32 bytes (Ed25519)")
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_from_seed(seed: bytes) -> bytes:
    """The 32-byte Ed25519 public key (the tenant's account) for a seed."""
    return _private_key(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def sign_envelope(seed: bytes, genesis: bytes, lease_id: int, envelope: bytes) -> bytes:
    """The wire signature: scheme tag || 64-byte Ed25519 signature."""
    digest = envelope_digest(genesis, lease_id, envelope)
    return bytes([SCHEME_ED25519]) + _private_key(seed).sign(digest)
