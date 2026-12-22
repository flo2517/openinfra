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
import time
import urllib.error
import urllib.request
from typing import Callable, Optional
from urllib.parse import urlsplit

from .calls import ScheduleParams, encode_schedule_workload
from .hpke_seal import PUBLIC_KEY_SIZE
from .storage import RpcCall, decode_lease, lease_storage_key
from .submit import submit_call
from .xxhash import twox128

SIGNATURE_HEADER = "X-OpenInfra-Consumer-Signature"
ENCRYPTION_KEYS_PALLET = b"ProviderRegistry"
ENCRYPTION_KEYS_ITEM = b"EncryptionKeys"


class DeliveryError(ValueError):
    pass


def _hex_answer(raw: object, what: str) -> bytes:
    """The bytes of a state_getStorage answer. Anything that is not 0x-hex is refused as a DeliveryError."""
    if not isinstance(raw, str) or not raw.startswith("0x"):
        raise DeliveryError(f"{what}: the node's answer is not 0x-hex")
    try:
        return bytes.fromhex(raw[2:])
    except ValueError as err:
        raise DeliveryError(f"{what}: the node's answer is not valid hex") from err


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
    value = _hex_answer(raw, "EncryptionKeys")
    if len(value) != PUBLIC_KEY_SIZE:
        raise DeliveryError(f"EncryptionKeys is {len(value)} bytes, expected {PUBLIC_KEY_SIZE}")
    return value


def put_envelope(locator: str, lease_id: int, envelope: bytes, signature: bytes, timeout: float = 30.0) -> int:
    """PUTs the envelope to one locator; returns the HTTP status (the caller decides what each means)."""
    if not _is_lease_id(lease_id):
        raise DeliveryError("the lease id must be an integer in u64 (a bool is not one)")
    if urlsplit(locator).scheme not in ("http", "https"):
        raise DeliveryError("a delivery locator must be an http or https URL")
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


def _is_lease_id(value: object) -> bool:
    # bool is an int subclass in Python; a True lease id is not a lease id.
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1 << 64


def sealing_key_for_lease(
    rpc: RpcCall, lease_id: int, spec_hash: bytes, consumer_public: bytes
) -> tuple[bytes, bytes]:
    """(provider, public key) for a lease this consumer committed to, all read at the finalized head.

    Refused unless the lease's consumer is the caller's account and its resource hash is the committed spec hash,
    as Go's flow checks before it seals. The provider is the one the lease names, never a caller's choice. A
    provider with no published key (not eligible for v2) is refused loudly.
    """
    if not _is_lease_id(lease_id):
        raise DeliveryError("the lease id must be an integer in u64 (a bool is not one)")
    if len(spec_hash) != 32 or len(consumer_public) != 32:
        raise DeliveryError("the spec hash and the consumer account are 32 bytes")
    head = rpc("chain_getFinalizedHead", [])
    raw = rpc("state_getStorage", ["0x" + lease_storage_key(lease_id).hex(), head])
    if raw is None:
        raise DeliveryError(f"lease {lease_id} does not exist at the finalized head")
    lease = decode_lease(_hex_answer(raw, f"Leases[{lease_id}]"))
    if lease.consumer != consumer_public:
        raise DeliveryError(f"lease {lease_id} names another consumer; refusing to seal")
    if lease.resource_hash != spec_hash:
        raise DeliveryError(f"lease {lease_id} carries another spec hash; refusing to seal")
    key_raw = rpc("state_getStorage", ["0x" + encryption_keys_storage_key(lease.provider).hex(), head])
    if key_raw is None:
        raise DeliveryError(f"provider {lease.provider.hex()} (lease {lease_id}) has no published encryption key")
    value = _hex_answer(key_raw, "EncryptionKeys")
    if len(value) != PUBLIC_KEY_SIZE:
        raise DeliveryError(f"EncryptionKeys is {len(value)} bytes, expected {PUBLIC_KEY_SIZE}")
    return lease.provider, value


SCHEDULING_PALLET = b"Scheduling"
SCHEDULED_WORKLOADS_ITEM = b"ScheduledWorkloads"


def scheduled_workloads_storage_key(spec_hash: bytes) -> bytes:
    """The full storage key of Scheduling::ScheduledWorkloads[spec_hash] (blake2_128_concat)."""
    if len(spec_hash) != 32:
        raise DeliveryError("the spec hash is 32 bytes")
    digest = hashlib.blake2b(spec_hash, digest_size=16).digest()
    return twox128(SCHEDULING_PALLET) + twox128(SCHEDULED_WORKLOADS_ITEM) + digest + spec_hash


def wait_for_scheduled_workload(
    rpc: RpcCall,
    spec_hash: bytes,
    consumer_public: bytes,
    timeout: float = 120.0,
    poll: float = 1.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    """The lease id the finalized schedule decided for this spec, after the consumer check.

    Polls ScheduledWorkloads at the finalized head, as tenantclient does: a relay acknowledgement is not evidence,
    the finalized index is. A decision naming another consumer is refused, so the caller never seals a spec for a
    lease that is not its own. A timeout is loud; the same spec is the same request (ADR-038's idempotency), so
    re-running returns the same decision.
    """
    if len(consumer_public) != 32:
        raise DeliveryError("the consumer account is 32 bytes")
    key = scheduled_workloads_storage_key(spec_hash).hex()
    deadline = clock() + timeout
    while True:
        head = rpc("chain_getFinalizedHead", [])
        raw = rpc("state_getStorage", ["0x" + key, head])
        if raw is not None:
            value = _hex_answer(raw, "ScheduledWorkloads")
            if len(value) != 40:
                raise DeliveryError(f"ScheduledWorkloads is {len(value)} bytes, expected 40")
            lease_id = int.from_bytes(value[:8], "little")
            if value[8:] != consumer_public:
                raise DeliveryError("the finalized schedule names another consumer for this spec; refusing to seal")
            return lease_id
        if clock() >= deadline:
            raise DeliveryError(
                "the scheduling decision did not finalize in time; the request was submitted, and re-running "
                "with the same spec is the same request"
            )
        sleep(poll)


def sealing_target(
    rpc: RpcCall,
    spec_hash: bytes,
    consumer_public: bytes,
    timeout: float = 120.0,
    poll: float = 1.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[int, bytes, bytes]:
    """(lease id, provider, provider key) for a spec this consumer submitted, all from finalized state."""
    lease_id = wait_for_scheduled_workload(rpc, spec_hash, consumer_public, timeout, poll, sleep, clock)
    provider, key = sealing_key_for_lease(rpc, lease_id, spec_hash, consumer_public)
    return lease_id, provider, key
