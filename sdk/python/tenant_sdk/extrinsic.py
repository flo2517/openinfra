"""The signed extrinsic for the tenant's calls (ADR-046 §1: a mortal era anchored at
the finalized head). Mirrors control-plane/pkg/tenantclient SigningPayload and
BuildSignedExtrinsic, and sdk/typescript/src/extrinsic.ts. Byte-identical to Go on the
committed vectors (sdk/vectors, extrinsic and blake2b_256)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .scale import compact
from .bounds import checked_uint

RUNTIME_EXTRINSIC_VERSION = 4
_MORTAL_ERA_PERIOD = 64


@dataclass(frozen=True)
class RuntimeVersion:
    spec_version: int
    transaction_version: int


@dataclass(frozen=True)
class EraAnchor:
    number: int
    hash: bytes


def blake2b256(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=32).digest()


def encode_mortal_era(anchor_number: int) -> bytes:
    """The two-byte mortal era (period 64) with the phase of the anchor."""
    phase = anchor_number % _MORTAL_ERA_PERIOD
    # trailing_zeros(64) - 1 = 5, the low nibble the Go encoder writes.
    encoded = 5 | (phase << 4)
    return bytes([encoded & 0xFF, encoded >> 8])


def _mortal_extra(nonce: int, anchor: EraAnchor) -> bytes:
    return encode_mortal_era(anchor.number) + compact(nonce) + compact(0)


def signing_payload(
    call: bytes, nonce: int, version: RuntimeVersion, genesis: bytes, anchor: EraAnchor
) -> bytes:
    """The bytes the signature covers; blake2b-256 of them when longer than 256 bytes."""
    if len(genesis) != 32 or len(anchor.hash) != 32:
        raise ValueError("genesis and anchor hashes must be 32 bytes")
    payload = (
        call
        + _mortal_extra(nonce, anchor)
        + checked_uint("spec_version", version.spec_version, 32).to_bytes(4, "little")
        + checked_uint("transaction_version", version.transaction_version, 32).to_bytes(4, "little")
        + genesis
        + anchor.hash
    )
    return blake2b256(payload) if len(payload) > 256 else payload


def sign_payload(seed: bytes, payload: bytes) -> bytes:
    """The 64-byte Ed25519 signature over the signing payload."""
    if len(seed) != 32:
        raise ValueError("the wallet seed must be exactly 32 bytes (Ed25519)")
    return Ed25519PrivateKey.from_private_bytes(seed).sign(payload)


def build_signed_extrinsic(
    account: bytes, call: bytes, nonce: int, signature: bytes, anchor: EraAnchor
) -> bytes:
    """compact length ++ version ++ signer ++ signature ++ extra ++ call."""
    if len(account) != 32:
        raise ValueError("the account is a 32-byte public key")
    body = (
        bytes([0x80 | RUNTIME_EXTRINSIC_VERSION, 0])
        + account
        + bytes([0])
        + signature
        + _mortal_extra(nonce, anchor)
        + call
    )
    return compact(len(body)) + body
