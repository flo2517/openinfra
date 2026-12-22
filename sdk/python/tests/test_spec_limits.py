"""The shared table (sdk/vectors/spec-acceptance.json) read through the check."""

import json
from pathlib import Path

import pytest

from tenant_sdk.spec_limits import check_spec_limits

ROOT = Path(__file__).resolve().parents[3]
TABLE = json.loads((ROOT / "sdk" / "vectors" / "spec-acceptance.json").read_text())


@pytest.mark.parametrize("case", TABLE["cases"], ids=lambda c: c["name"])
def test_spec_acceptance_table(case):
    args = (case["cpu_cores"], int(case["memory_mb"]), case["egress_mbps"], case["runtime"])
    if case["expect"] == "accept":
        check_spec_limits(*args)
    else:
        with pytest.raises(ValueError, match=case["field"]):
            check_spec_limits(*args)


def test_function_spec_memory_is_not_checked_here():
    check_spec_limits(0.0, 0, 0, 1, is_function=True)
