"""Cross-language checks: every value must equal what the Go encoders wrote into
sdk/vectors/tenant-vectors.json (control-plane/pkg/tenantclient/sdk_vectors_test.go).
The call indices and argument names must equal the runtime manifest
(sdk/metadata/tenant-calls.json), so a runtime change fails here too."""

import json
from pathlib import Path

import pytest

from tenant_sdk import (
    LEASE_PALLET_INDEX,
    REQUEST_COMPLETION_CALL_INDEX,
    SCHEDULE_WORKLOAD_CALL_INDEX,
    SCHEDULING_PALLET_INDEX,
    ScheduleParams,
    compact,
    derive_spec_salt,
    encode_request_completion,
    encode_schedule_workload,
    envelope_digest,
    public_key_from_seed,
    sign_envelope,
)

ROOT = Path(__file__).resolve().parents[3]
VECTORS = json.loads((ROOT / "sdk" / "vectors" / "tenant-vectors.json").read_text())
MANIFEST = json.loads((ROOT / "sdk" / "metadata" / "tenant-calls.json").read_text())


def _manifest_call(pallet: str, call: str) -> dict:
    for p in MANIFEST["pallets"]:
        if p["name"] == pallet:
            for c in p["calls"]:
                if c["name"] == call:
                    return {"pallet_index": p["index"], "index": c["index"], "args": [a["name"] for a in c["args"]]}
    raise AssertionError(f"{pallet}::{call} is missing from the manifest")


@pytest.mark.parametrize("case", VECTORS["compact"], ids=lambda c: str(c["value"]))
def test_compact_matches_go(case):
    assert compact(case["value"]).hex() == case["hex"]


@pytest.mark.parametrize("case", VECTORS["request_completion"], ids=lambda c: str(c["lease_id"]))
def test_request_completion_matches_go(case):
    assert encode_request_completion(case["lease_id"]).hex() == case["call"]


@pytest.mark.parametrize("case", VECTORS["schedule_workload"], ids=lambda c: c["name"])
def test_schedule_workload_matches_go(case):
    params = ScheduleParams(
        spec_hash_hex=case["spec_hash"],
        profile=case["profile"],
        cpu_millicores=case["cpu_millicores"],
        ram_mb=case["ram_mb"],
        storage_gb=case["storage_gb"],
        gpu_count=case.get("gpu_count", 0),
        zone=case["zone"],
        min_reputation_bps=case["min_reputation_bps"],
        requires_vm=case["requires_vm"],
        duration_blocks=case["duration_blocks"],
        locators=case["locators"],
    )
    assert encode_schedule_workload(params).hex() == case["call"]


@pytest.mark.parametrize("case", VECTORS["envelope"], ids=lambda c: f"lease-{c['lease_id']}")
def test_envelope_matches_go(case):
    seed = bytes.fromhex(case["seed"])
    genesis = bytes.fromhex(case["genesis"])
    envelope = bytes.fromhex(case["envelope"])
    assert public_key_from_seed(seed).hex() == case["pubkey"]
    assert envelope_digest(genesis, case["lease_id"], envelope).hex() == case["digest"]
    assert sign_envelope(seed, genesis, case["lease_id"], envelope).hex() == case["signature"]


@pytest.mark.parametrize("case", VECTORS["spec_salt"], ids=lambda c: c["workload_id"])
def test_spec_salt_matches_go(case):
    salt = derive_spec_salt(bytes.fromhex(case["seed"]), bytes.fromhex(case["genesis"]), case["workload_id"])
    assert salt.hex() == case["salt"]


def test_spec_salt_refuses_a_non_canonical_id():
    case = VECTORS["spec_salt"][0]
    with pytest.raises(ValueError):
        derive_spec_salt(bytes.fromhex(case["seed"]), bytes.fromhex(case["genesis"]), case["workload_id"].replace("-", ""))


def test_schedule_workload_indices_match_the_runtime_manifest():
    call = _manifest_call("Scheduling", "schedule_workload")
    assert (SCHEDULING_PALLET_INDEX, SCHEDULE_WORKLOAD_CALL_INDEX) == (call["pallet_index"], call["index"])
    assert call["args"] == [
        "workload_id_hash", "profile", "requirements", "constraints", "duration", "spec_version", "delivery",
    ]


def test_request_completion_indices_match_the_runtime_manifest():
    call = _manifest_call("Lease", "request_completion")
    assert (LEASE_PALLET_INDEX, REQUEST_COMPLETION_CALL_INDEX) == (call["pallet_index"], call["index"])
    assert call["args"] == ["lease_id"]
