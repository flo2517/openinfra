"""X-Wing encapsulation in Python, checked against Go in both directions.

- Go-produced encapsulations (sdk/vectors/xwing-interop-go.json) must open here to Go's shared secrets.
- Python-produced encapsulations (sdk/vectors/xwing-interop-python.json) are opened by the Go test
  control-plane/internal/hybridkem/xwing_interop_test.go.
- Python encapsulations round-trip through Python's own decapsulation, and malformed public keys
  are refused.
"""

import json
import pathlib

import pytest

from tenant_sdk.xwing import (
    ENCAPSULATION_SIZE,
    PUBLIC_KEY_SIZE,
    SHARED_SECRET_SIZE,
    XWingError,
    decapsulate,
    encapsulate,
    public_key,
)

VECTORS = pathlib.Path(__file__).resolve().parents[2] / "vectors"
GO_ROWS = json.loads((VECTORS / "xwing-interop-go.json").read_text())
PYTHON_ROWS = json.loads((VECTORS / "xwing-interop-python.json").read_text())


@pytest.mark.parametrize("row", GO_ROWS, ids=[r["name"] for r in GO_ROWS])
def test_opens_a_go_encapsulation(row):
    seed = bytes.fromhex(row["seed"])
    assert public_key(seed) == bytes.fromhex(row["pk"])
    assert decapsulate(seed, bytes.fromhex(row["ct"])) == bytes.fromhex(row["ss"])


@pytest.mark.parametrize("row", PYTHON_ROWS, ids=[r["name"] for r in PYTHON_ROWS])
def test_python_fixture_still_opens(row):
    seed = bytes.fromhex(row["seed"])
    assert decapsulate(seed, bytes.fromhex(row["ct"])) == bytes.fromhex(row["ss"])


@pytest.mark.parametrize("i", range(4))
def test_round_trip_to_a_fresh_key(i):
    seed = bytes([i + 1]) * 32
    pk = public_key(seed)
    ss, ct = encapsulate(pk)
    assert len(ct) == ENCAPSULATION_SIZE
    assert len(ss) == SHARED_SECRET_SIZE
    assert decapsulate(seed, ct) == ss


def test_each_encapsulation_is_fresh():
    pk = public_key(b"\x09" * 32)
    first = encapsulate(pk)
    second = encapsulate(pk)
    assert first != second


def test_a_wrong_key_gets_a_different_secret():
    pk = public_key(b"\x0a" * 32)
    ss, ct = encapsulate(pk)
    assert decapsulate(b"\x0b" * 32, ct) != ss


@pytest.mark.parametrize("size", [0, 1215, 1217])
def test_refuses_a_public_key_of_the_wrong_length(size):
    with pytest.raises(XWingError):
        encapsulate(b"\x00" * size)


def test_refuses_an_out_of_range_ml_kem_key():
    # FIPS 203 requires each coefficient to be below q; 0xff bytes are out of range.
    bad = b"\xff" * 1184 + public_key(b"\x0c" * 32)[1184:]
    assert len(bad) == PUBLIC_KEY_SIZE
    with pytest.raises(XWingError):
        encapsulate(bad)
