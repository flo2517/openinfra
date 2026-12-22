"""The Python extrinsic against the Go vectors (sdk/vectors: blake2b_256, extrinsic)."""

import json
import pathlib

import pytest

from tenant_sdk.extrinsic import (
    EraAnchor,
    RuntimeVersion,
    blake2b256,
    build_signed_extrinsic,
    encode_mortal_era,
    sign_payload,
    signing_payload,
)

VECTORS = json.loads(
    (pathlib.Path(__file__).resolve().parents[3] / "sdk" / "vectors" / "tenant-vectors.json").read_text()
)


def test_blake2b256_equals_the_go_vectors_at_block_boundaries():
    cases = VECTORS["blake2b_256"]
    assert len(cases) >= 9
    for v in cases:
        assert blake2b256(bytes.fromhex(v["input"])).hex() == v["digest"], len(v["input"]) // 2


def test_blake2b256_of_the_empty_input_is_the_published_value():
    assert blake2b256(b"").hex() == "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"


def test_mortal_era_bytes():
    # phase = anchor % 64, low nibble 5, two bytes little-endian.
    assert encode_mortal_era(1000).hex() == "8502"  # 1000 % 64 = 40 -> (40 << 4) | 5 = 645 = 0x0285
    assert encode_mortal_era(1000) == bytes([645 & 0xFF, 645 >> 8])


@pytest.mark.parametrize("v", VECTORS["extrinsic"], ids=lambda v: v["name"])
def test_extrinsic_vectors_match_go(v):
    seed = bytes.fromhex(v["seed"])
    anchor = EraAnchor(number=v["anchor_number"], hash=bytes.fromhex(v["anchor_hash"]))
    version = RuntimeVersion(v["spec_version"], v["transaction_version"])
    call = bytes.fromhex(v["call"])
    genesis = bytes.fromhex(v["genesis"])
    payload = signing_payload(call, v["nonce"], version, genesis, anchor)
    assert payload.hex() == v["signing_payload"]
    signature = sign_payload(seed, payload)
    assert signature.hex() == v["signature"]
    extrinsic = build_signed_extrinsic(bytes.fromhex(v["account"]), call, v["nonce"], signature, anchor)
    assert extrinsic.hex() == v["extrinsic"]


def test_a_bad_seed_or_hash_length_is_refused():
    with pytest.raises(ValueError):
        sign_payload(b"\x00" * 31, b"x")
    with pytest.raises(ValueError):
        signing_payload(b"", 0, RuntimeVersion(1, 1), b"\x00" * 31, EraAnchor(1, b"\x00" * 32))
