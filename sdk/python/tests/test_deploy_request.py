"""The Python DeployRequest encoder against the Go vectors (spec_payload)."""

import json
import pathlib

from tenant_sdk.deploy_request import SpecPayloadInputs, SpecSecret, encode_spec_payload

VECTORS = json.loads(
    (pathlib.Path(__file__).resolve().parents[3] / "sdk" / "vectors" / "tenant-vectors.json").read_text()
)


def test_every_go_spec_payload_vector_is_reproduced_byte_for_byte():
    cases = VECTORS["spec_payload"]
    assert len(cases) >= 3, "the vector file has spec payload cases"
    for v in cases:
        got = encode_spec_payload(
            SpecPayloadInputs(
                workload_id=v["workload_id"],
                image=v["image"],
                cpu_cores=v["cpu_cores"],
                memory_mb=v["memory_mb"],
                egress_mbps=v["egress_mbps"],
                runtime=v["runtime"],
                secrets=[SpecSecret(s["name"], s["value"].encode()) for s in (v["secrets"] or [])],
            )
        )
        assert got.hex() == v["payload"], v["name"]


def test_negative_int32_limits_are_sign_extended_like_proto():
    # A negative int32 encodes as a 10-byte varint of its 64-bit two's complement.
    got = encode_spec_payload(
        SpecPayloadInputs(workload_id="", image="", cpu_cores=0.0, memory_mb=0, egress_mbps=-1, runtime=0)
    )
    # field 4 (limits) with only egress_mbps = -1 set: tag 0x22, then the limits body.
    body = bytes([0x18]) + bytes([0xFF] * 9) + bytes([0x01])
    assert got == bytes([0x22, len(body)]) + body


def test_negative_zero_cpu_is_kept_and_positive_zero_is_omitted():
    neg = encode_spec_payload(
        SpecPayloadInputs(workload_id="", image="", cpu_cores=-0.0, memory_mb=0, egress_mbps=0, runtime=0)
    )
    pos = encode_spec_payload(
        SpecPayloadInputs(workload_id="", image="", cpu_cores=0.0, memory_mb=0, egress_mbps=0, runtime=0)
    )
    assert pos == bytes([0x22, 0x00])  # limits present and empty
    assert neg == bytes([0x22, 0x05, 0x0D, 0x00, 0x00, 0x00, 0x80])
