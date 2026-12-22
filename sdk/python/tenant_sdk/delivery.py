"""Delivering a lease's sealed spec: the provider's published key, the mailbox PUT, the schedule call.

The Python side of tenantclient's Submit (control-plane/pkg/tenantclient/flow.go):
- encryption_key reads ProviderRegistry::EncryptionKeys[provider] at the finalized head (the key the spec is
  sealed to; None means the provider is not eligible for v2);
- put_envelope PUTs the envelope to one mailbox locator with the consumer's signature in the
  X-OpenInfra-Consumer-Signature header, as hex (the mailbox refuses any envelope the consumer has not signed);
- submit_schedule submits schedule_workload through tenant_sdk.submit.

The RPC is injected, and the HTTP PUT uses the standard library, so the tests run against a local server.
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.request
from typing import Optional

from .calls import ScheduleParams, encode_schedule_workload
from .hpke_seal import PUBLIC_KEY_SIZE
from .storage import RpcCall
from .submit import submit_call
from .xxhash import twox128

SIGNATURE_HEADER = "X-OpenInfra-Consumer-Signature"
ENCRYPTION_KEYS_PALLET = b"ProviderRegistry"
ENCRYPTION_KEYS_ITEM = b"EncryptionKeys"


class DeliveryError(ValueError):
    pass


def encryption_keys_storage_key(provider: bytes) -> bytes:
    """The full storage key of ProviderRegistry::EncryptionKeys[provider] (blake2_128_concat)."""
    if len(provider) != 32:
        raise DeliveryError("the provider account is 32 bytes")
    digest = hashlib.blake2b(provider, digest_size=16).digest()
    return twox128(ENCRYPTION_KEYS_PALLET) + twox128(ENCRYPTION_KEYS_ITEM) + digest + provider


def encryption_key(rpc: RpcCall, provider: bytes) -> Optional[bytes]:
    """The provider's published 1216-byte X-Wing key at the finalized head; None when it has none."""
    head = rpc("chain_getFinalizedHead", [])
    raw = rpc("state_getStorage", ["0x" + encryption_keys_storage_key(provider).hex(), head])
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.startswith("0x"):
        raise DeliveryError("state_getStorage returned a value that is not 0x-hex")
    value = bytes.fromhex(raw[2:])
    if len(value) != PUBLIC_KEY_SIZE:
        raise DeliveryError(f"EncryptionKeys is {len(value)} bytes, expected {PUBLIC_KEY_SIZE}")
    return value


def put_envelope(locator: str, lease_id: int, envelope: bytes, signature: bytes, timeout: float = 30.0) -> int:
    """PUTs the envelope to one locator; returns the HTTP status (the caller decides what each means)."""
    if not 0 <= lease_id < 1 << 64:
        raise DeliveryError("the lease id must fit in a u64")
    url = f"{locator.rstrip('/')}/envelopes/{lease_id}"
    request = urllib.request.Request(
        url,
        data=envelope,
        method="PUT",
        headers={"Content-Type": "application/octet-stream", SIGNATURE_HEADER: signature.hex()},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status
    except urllib.error.HTTPError as err:
        return err.code


def submit_schedule(rpc: RpcCall, consumer_seed: bytes, params: ScheduleParams, expected_genesis: bytes) -> str:
    """Signs and submits schedule_workload for the spec in params; returns the extrinsic hash."""
    return submit_call(rpc, consumer_seed, encode_schedule_workload(params), expected_genesis)
