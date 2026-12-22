"""Out-of-range integers are refused before encoding, naming the field.

Each width is checked at its maximum (accepted) and one above it (refused).
"""

import pytest

from tenant_sdk.bounds import checked_int, checked_uint
from tenant_sdk.calls import (
    ScheduleParams,
    encode_schedule_workload,
)
from tenant_sdk.deploy_request import SpecPayloadInputs, encode_spec_payload


def _schedule(**over) -> ScheduleParams:
    base = dict(
        spec_hash_hex="00" * 32,
        profile=1,
        cpu_millicores=1,
        ram_mb=1,
        storage_gb=1,
        zone="",
        min_reputation_bps=0,
        requires_vm=False,
        duration_blocks=1,
    )
    base.update(over)
    return ScheduleParams(**base)


@pytest.mark.parametrize(
    "field,bits",
    [("profile", 8), ("cpu_millicores", 32), ("ram_mb", 64), ("storage_gb", 64),
     ("min_reputation_bps", 16), ("duration_blocks", 32)],
)
def test_schedule_accepts_the_maximum_and_refuses_one_above(field, bits):
    encode_schedule_workload(_schedule(**{field: (1 << bits) - 1}))
    with pytest.raises(ValueError, match=f"{field} must be"):
        encode_schedule_workload(_schedule(**{field: 1 << bits}))
    with pytest.raises(ValueError, match=f"{field} must be"):
        encode_schedule_workload(_schedule(**{field: -1}))


def test_bool_is_not_an_integer_limit():
    with pytest.raises(ValueError, match="profile must be"):
        encode_schedule_workload(_schedule(profile=True))


def _spec(**over) -> SpecPayloadInputs:
    base = dict(workload_id="w", image="i@sha256:" + "0" * 64, cpu_cores=1.0,
                memory_mb=1, egress_mbps=1, runtime=0)
    base.update(over)
    return SpecPayloadInputs(**base)


def test_spec_limits_accept_the_proto_bounds_and_refuse_one_past_them():
    # Signed proto widths: int64 for memory_mb, int32 for egress_mbps and runtime.
    encode_spec_payload(_spec(memory_mb=(1 << 63) - 1, egress_mbps=(1 << 31) - 1, runtime=(1 << 31) - 1))
    encode_spec_payload(_spec(memory_mb=-(1 << 63), egress_mbps=-(1 << 31), runtime=-(1 << 31)))
    with pytest.raises(ValueError, match="memory_mb must be"):
        encode_spec_payload(_spec(memory_mb=1 << 63))
    with pytest.raises(ValueError, match="memory_mb must be"):
        encode_spec_payload(_spec(memory_mb=-(1 << 63) - 1))
    with pytest.raises(ValueError, match="egress_mbps must be"):
        encode_spec_payload(_spec(egress_mbps=1 << 31))
    with pytest.raises(ValueError, match="egress_mbps must be"):
        encode_spec_payload(_spec(egress_mbps=-(1 << 31) - 1))
    with pytest.raises(ValueError, match="runtime must be"):
        encode_spec_payload(_spec(runtime=1 << 31))


def test_checked_helpers_name_the_field():
    assert checked_uint("x", 255, 8) == 255
    with pytest.raises(ValueError, match="x must be an integer from 0 to 255"):
        checked_uint("x", 256, 8)
    with pytest.raises(ValueError, match="y must be"):
        checked_int("y", 1.5, 0, 10)
