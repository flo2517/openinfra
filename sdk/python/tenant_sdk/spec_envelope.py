"""The sealed spec for a lease: HPKE to the provider's key, bound to (genesis, lease), signed by the consumer.

This is the Python side of tenantclient's spec delivery (control-plane/pkg/tenantclient/flow.go, step 4):
the info is ADR-045 §3's composition (domain, genesis hash, lease id as u64 little-endian), the envelope is
seal_spec's HPKE output, and the signature is the consumer's Ed25519 signature over the envelope digest
(the wire shape: scheme byte 0 followed by the 64-byte signature). The Go side opens with hybridkem.Open and verifies with
envelopesig.Verify, checked in both directions by the interop tests.
"""

from __future__ import annotations

from .envelope import sign_envelope
from .hpke_seal import open_envelope, seal

ENVELOPE_INFO_DOMAIN = b"openinfra-spec-envelope-v2\x00"
GENESIS_SIZE = 32


class SpecEnvelopeError(ValueError):
    pass


def envelope_info(genesis: bytes, lease_id: int) -> bytes:
    """The HPKE info for a lease: the domain, the genesis hash, then the lease id as 8 little-endian bytes."""
    if len(genesis) != GENESIS_SIZE:
        raise SpecEnvelopeError(f"the genesis hash is {len(genesis)} bytes, expected {GENESIS_SIZE}")
    if not 0 <= lease_id < 1 << 64:
        raise SpecEnvelopeError("the lease id is outside u64")
    return ENVELOPE_INFO_DOMAIN + genesis + lease_id.to_bytes(8, "little")


def seal_spec(provider_public_key: bytes, consumer_seed: bytes, genesis: bytes, lease_id: int, spec: bytes) -> tuple[bytes, bytes]:
    """The (envelope, signature) pair the consumer delivers for a lease."""
    envelope = seal(provider_public_key, envelope_info(genesis, lease_id), spec)
    return envelope, sign_envelope(consumer_seed, genesis, lease_id, envelope)


def open_spec(provider_seed: bytes, genesis: bytes, lease_id: int, envelope: bytes) -> bytes:
    """The spec of a lease, opened by the provider; fails for another lease, genesis or key."""
    return open_envelope(provider_seed, envelope_info(genesis, lease_id), envelope)
