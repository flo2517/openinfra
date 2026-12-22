"""SS58 addresses: a published vector, the refusals, and the account the submit path sends."""
import pytest

from tenant_sdk.ss58 import SS58Error, ss58_decode, ss58_encode

# Alice's public key and its generic (prefix 42) address, as published with the Substrate docs.
ALICE_KEY = bytes.fromhex("d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d")
ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"


def test_the_published_vector_encodes_and_decodes():
    assert ss58_encode(ALICE_KEY) == ALICE
    assert ss58_decode(ALICE) == ALICE_KEY


def test_a_hex_account_is_refused():
    with pytest.raises(SS58Error):
        ss58_decode("0x" + ALICE_KEY.hex())


def test_a_changed_character_fails_the_checksum():
    flipped = ALICE[:-1] + ("a" if ALICE[-1] != "a" else "b")
    with pytest.raises(SS58Error):
        ss58_decode(flipped)


def test_another_prefix_is_refused():
    other = ss58_encode(ALICE_KEY, prefix=0)
    with pytest.raises(SS58Error):
        ss58_decode(other)


def test_a_short_account_is_refused_on_encode():
    with pytest.raises(SS58Error):
        ss58_encode(b"\x01" * 31)
