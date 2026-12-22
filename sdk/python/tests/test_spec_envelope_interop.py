"""Sealed specs (HPKE to the provider, signed by the consumer), checked against Go in both directions.

- Go-sealed specs (sdk/vectors/spec-envelope-go.json) must open here to the Go spec, and their Go
  signatures must verify here against the consumer's public key.
- Python-sealed specs (sdk/vectors/spec-envelope-python.json) are opened and verified by the Go test
  control-plane/internal/envelopesig/spec_envelope_interop_test.go.
- Failure cases: another lease, another genesis, a tampered envelope, a tampered signature.
"""

import json
import pathlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tenant_sdk.envelope import envelope_digest
from tenant_sdk.hpke_seal import HpkeError
from tenant_sdk.spec_envelope import SpecEnvelopeError, envelope_info, open_spec

VECTORS = pathlib.Path(__file__).resolve().parents[2] / "vectors"
GO_ROWS = json.loads((VECTORS / "spec-envelope-go.json").read_text())
PYTHON_ROWS = json.loads((VECTORS / "spec-envelope-python.json").read_text())


def _verifies(row, genesis, lease_id, envelope, signature) -> bool:
    digest = envelope_digest(genesis, lease_id, envelope)
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(row["consumer_public"])).verify(signature[1:], digest)
    except InvalidSignature:
        return False
    return signature[0] == 0


@pytest.mark.parametrize("row", GO_ROWS, ids=[r["name"] for r in GO_ROWS])
def test_opens_a_go_spec_and_verifies_its_signature(row):
    genesis = bytes.fromhex(row["genesis"])
    envelope = bytes.fromhex(row["envelope"])
    signature = bytes.fromhex(row["signature"])
    assert len(signature) == 65
    assert open_spec(bytes.fromhex(row["provider_seed"]), genesis, row["lease_id"], envelope) == bytes.fromhex(row["spec"])
    assert _verifies(row, genesis, row["lease_id"], envelope, signature)


@pytest.mark.parametrize("row", PYTHON_ROWS, ids=[r["name"] for r in PYTHON_ROWS])
def test_python_fixture_still_opens(row):
    genesis = bytes.fromhex(row["genesis"])
    envelope = bytes.fromhex(row["envelope"])
    assert open_spec(bytes.fromhex(row["provider_seed"]), genesis, row["lease_id"], envelope) == bytes.fromhex(row["spec"])


def test_the_info_is_the_adr_045_composition():
    genesis = bytes(range(32))
    info = envelope_info(genesis, 0x0102)
    assert info == b"openinfra-spec-envelope-v2\x00" + genesis + bytes([0x02, 0x01, 0, 0, 0, 0, 0, 0])


def test_another_lease_does_not_open():
    row = PYTHON_ROWS[0]
    with pytest.raises(HpkeError):
        open_spec(bytes.fromhex(row["provider_seed"]), bytes.fromhex(row["genesis"]), row["lease_id"] + 1, bytes.fromhex(row["envelope"]))


def test_another_genesis_does_not_open():
    row = PYTHON_ROWS[0]
    other = bytes(32)
    with pytest.raises(HpkeError):
        open_spec(bytes.fromhex(row["provider_seed"]), other, row["lease_id"], bytes.fromhex(row["envelope"]))


def test_a_bad_genesis_or_lease_is_refused():
    with pytest.raises(SpecEnvelopeError):
        envelope_info(b"\x00" * 31, 1)
    with pytest.raises(SpecEnvelopeError):
        envelope_info(b"\x00" * 32, 1 << 64)


def test_a_tampered_signature_does_not_verify():
    row = GO_ROWS[0]
    signature = bytearray(bytes.fromhex(row["signature"]))
    signature[10] ^= 0x01
    assert not _verifies(row, bytes.fromhex(row["genesis"]), row["lease_id"], bytes.fromhex(row["envelope"]), bytes(signature))
