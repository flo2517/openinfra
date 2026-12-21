"""HPKE envelopes to the X-Wing key, checked against Go in both directions.

- Go-sealed envelopes (sdk/vectors/hpke-interop-go.json) must open here to the plaintext Go sealed.
- Python-sealed envelopes (sdk/vectors/hpke-interop-python.json) are opened by the Go test
  control-plane/internal/hybridkem/hpke_interop_test.go.
- Round trips, and every failure case that must not open: wrong key, wrong info, a flipped byte,
  a short envelope, a malformed public key.
"""

import json
import pathlib

import pytest

from tenant_sdk import xwing
from tenant_sdk.hpke_seal import HpkeError, open_envelope, seal

VECTORS = pathlib.Path(__file__).resolve().parents[2] / "vectors"
GO_ROWS = json.loads((VECTORS / "hpke-interop-go.json").read_text())
PYTHON_ROWS = json.loads((VECTORS / "hpke-interop-python.json").read_text())
INFO = b"openinfra-spec-envelope-v2\x00test"


@pytest.mark.parametrize("row", GO_ROWS, ids=[r["name"] for r in GO_ROWS])
def test_opens_a_go_envelope(row):
    plaintext = open_envelope(bytes.fromhex(row["seed"]), bytes.fromhex(row["info"]), bytes.fromhex(row["envelope"]))
    assert plaintext == bytes.fromhex(row["plaintext"])


@pytest.mark.parametrize("row", PYTHON_ROWS, ids=[r["name"] for r in PYTHON_ROWS])
def test_python_fixture_still_opens(row):
    plaintext = open_envelope(bytes.fromhex(row["seed"]), bytes.fromhex(row["info"]), bytes.fromhex(row["envelope"]))
    assert plaintext == bytes.fromhex(row["plaintext"])


def test_round_trip():
    seed = b"\x21" * 32
    envelope = seal(xwing.public_key(seed), INFO, b"a spec")
    assert open_envelope(seed, INFO, envelope) == b"a spec"


def test_wrong_key_does_not_open():
    envelope = seal(xwing.public_key(b"\x22" * 32), INFO, b"a spec")
    with pytest.raises(HpkeError):
        open_envelope(b"\x23" * 32, INFO, envelope)


def test_wrong_info_does_not_open():
    seed = b"\x24" * 32
    envelope = seal(xwing.public_key(seed), INFO, b"a spec")
    with pytest.raises(HpkeError):
        open_envelope(seed, b"another lease", envelope)


@pytest.mark.parametrize("position", [0, 1119, 1120, -1])
def test_an_altered_envelope_does_not_open(position):
    seed = b"\x25" * 32
    envelope = bytearray(seal(xwing.public_key(seed), INFO, b"a spec"))
    envelope[position] ^= 0x01
    with pytest.raises(HpkeError):
        open_envelope(seed, INFO, bytes(envelope))


def test_a_short_envelope_is_refused():
    with pytest.raises(HpkeError):
        open_envelope(b"\x26" * 32, INFO, b"\x00" * 100)


def test_refuses_a_malformed_public_key():
    with pytest.raises(HpkeError):
        seal(b"\x00" * 10, INFO, b"a spec")
    with pytest.raises(HpkeError):
        seal(b"\xff" * 1184 + xwing.public_key(b"\x27" * 32)[1184:], INFO, b"a spec")
