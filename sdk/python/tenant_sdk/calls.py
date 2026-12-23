"""The tenant's extrinsic calls (ADR-045 §4, ADR-062 §5).

Pallet and call indices are pinned here and checked against the runtime
manifest in sdk/metadata/tenant-calls.json by the tests.
"""

from dataclasses import dataclass, field
from typing import List

from .bounds import checked_uint
from .scale import compact

SCHEDULING_PALLET_INDEX = 19
SCHEDULE_WORKLOAD_CALL_INDEX = 0
LEASE_PALLET_INDEX = 12
REQUEST_COMPLETION_CALL_INDEX = 2
SPEC_VERSION_V2 = 2
MAX_DELIVERY_LOCATORS = 2
LOCATOR_LEN = 128


@dataclass
class ScheduleParams:
    spec_hash_hex: str
    profile: int
    cpu_millicores: int
    ram_mb: int
    storage_gb: int
    zone: str
    min_reputation_bps: int
    requires_vm: bool
    duration_blocks: int
    locators: List[str] = field(default_factory=list)
    gpu_count: int = 0


def encode_request_completion(lease_id: int) -> bytes:
    """request_completion(lease_id): pallet 12, call 2, then the lease id as u64 LE."""
    if not 0 <= lease_id < 1 << 64:
        raise ValueError("lease id must fit in a u64")
    return bytes([LEASE_PALLET_INDEX, REQUEST_COMPLETION_CALL_INDEX]) + lease_id.to_bytes(8, "little")


def encode_schedule_workload(p: ScheduleParams) -> bytes:
    """schedule_workload(...) with the trailing delivery argument (ADR-045 §4)."""
    spec_hash = bytes.fromhex(p.spec_hash_hex)
    if len(spec_hash) != 32:
        raise ValueError("spec hash must be 32 bytes")
    if len(p.locators) > MAX_DELIVERY_LOCATORS:
        raise ValueError(f"at most {MAX_DELIVERY_LOCATORS} delivery locators")
    delivery = []
    for locator in p.locators:
        raw = locator.encode("utf-8")
        if len(raw) > LOCATOR_LEN:
            raise ValueError(f"locator is {len(raw)} bytes, the limit is {LOCATOR_LEN}")
        delivery.append(raw.ljust(LOCATOR_LEN, b"\x00"))
    zone = p.zone.encode("utf-8")
    out = bytearray([SCHEDULING_PALLET_INDEX, SCHEDULE_WORKLOAD_CALL_INDEX])
    out += spec_hash
    out += checked_uint("profile", p.profile, 8).to_bytes(1, "little")
    out += checked_uint("cpu_millicores", p.cpu_millicores, 32).to_bytes(4, "little")
    out += checked_uint("ram_mb", p.ram_mb, 64).to_bytes(8, "little")
    out += checked_uint("storage_gb", p.storage_gb, 64).to_bytes(8, "little")
    out += checked_uint("gpu_count", p.gpu_count, 8).to_bytes(1, "little")
    out += compact(len(zone)) + zone
    out += checked_uint("min_reputation_bps", p.min_reputation_bps, 16).to_bytes(2, "little")
    out += bytes([1 if p.requires_vm else 0])
    out += checked_uint("duration_blocks", p.duration_blocks, 32).to_bytes(4, "little")
    out += SPEC_VERSION_V2.to_bytes(1, "little")
    out += compact(len(delivery))
    for item in delivery:
        out += item
    return bytes(out)
