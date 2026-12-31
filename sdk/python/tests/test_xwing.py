"""The Python X-Wing decapsulation against Go's outputs: the three spec vectors (keys and
decapsulation), and 18 altered ciphertexts whose Go decapsulation outputs are pinned here."""

import json
import pathlib

import pytest

from tenant_sdk.xwing import decapsulate, public_key

ROOT = pathlib.Path(__file__).resolve().parents[3]
# The spec vectors, from Go's internal/hybridkem vectors_data_test.go (the same values noble checks).
VECTORS = json.loads((pathlib.Path(__file__).parent / "xwing_vectors.json").read_text())
ALTERED = json.loads((pathlib.Path(__file__).parent / "xwing_altered.json").read_text())


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["name"])
def test_the_public_key_derived_from_the_seed_equals_go(v):
    assert public_key(bytes.fromhex(v["seed"])).hex() == v["pk"]


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["name"])
def test_decapsulating_the_spec_ciphertext_gives_the_spec_shared_secret(v):
    assert decapsulate(bytes.fromhex(v["seed"]), bytes.fromhex(v["ct"])).hex() == v["ss"]


@pytest.mark.parametrize("case", ALTERED, ids=lambda c: f"{c['name']}-byte{c['pos']}")
def test_altered_ciphertexts_decapsulate_to_the_go_outputs(case):
    # Implicit rejection on the ML-KEM part and the combiner on the X25519 part must match Go.
    got = decapsulate(bytes.fromhex(case["seed"]), bytes.fromhex(case["ct"]))
    assert got.hex() == case["ss"]


def test_a_ciphertext_of_the_wrong_length_is_refused():
    v = VECTORS[0]
    with pytest.raises(ValueError):
        decapsulate(bytes.fromhex(v["seed"]), bytes.fromhex(v["ct"])[:-1])
