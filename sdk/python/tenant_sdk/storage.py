"""Chain storage reads the tenant needs: the Leases entry at the finalized head.

The key layout is blockchainbridge's: twox128("Lease") ++ twox128("Leases") ++
blake2_128(lease_id as 8 little-endian bytes) ++ lease_id. The value is the 105-byte
fixed layout that tenantclient.Lease reads (provider at 0, resource hash at 64,
start at 96, end at 100, state at 104). The read is done through an injected
JSON-RPC call, so this module never opens a socket itself.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Optional

from .xxhash import twox128

LEASE_VALUE_LEN = 105
LEASE_STATE_NAMES = ("Created", "Active", "Completed", "Expired", "Disputed")

RpcCall = Callable[[str, list], object]


@dataclass(frozen=True)
class Lease:
    provider: bytes
    resource_hash: bytes
    start: int
    end: int
    state: int
    consumer: bytes = b""

    @property
    def state_name(self) -> str:
        if self.state < len(LEASE_STATE_NAMES):
            return LEASE_STATE_NAMES[self.state]
        return f"unknown({self.state})"


def lease_storage_key(lease_id: int) -> bytes:
    """The full storage key of Leases[lease_id]."""
    if not 0 <= lease_id < 1 << 64:
        raise ValueError("lease id must fit in 64 bits")
    encoded = lease_id.to_bytes(8, "little")
    digest = hashlib.blake2b(encoded, digest_size=16).digest()
    return twox128(b"Lease") + twox128(b"Leases") + digest + encoded


def decode_lease(value: bytes) -> Lease:
    """Reads the 105-byte Leases value; any other length is refused."""
    if len(value) != LEASE_VALUE_LEN:
        raise ValueError(f"Leases entry is {len(value)} bytes, expected exactly {LEASE_VALUE_LEN}")
    return Lease(
        provider=value[0:32],
        consumer=value[32:64],
        resource_hash=value[64:96],
        start=int.from_bytes(value[96:100], "little"),
        end=int.from_bytes(value[100:104], "little"),
        state=value[104],
    )


def read_lease(rpc: RpcCall, lease_id: int) -> Optional[Lease]:
    """Reads Leases[lease_id] at the finalized head; None if the lease does not exist."""
    head = rpc("chain_getFinalizedHead", [])
    raw = rpc("state_getStorage", ["0x" + lease_storage_key(lease_id).hex(), head])
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.startswith("0x"):
        raise ValueError("state_getStorage returned a value that is not 0x-hex")
    return decode_lease(bytes.fromhex(raw[2:]))
