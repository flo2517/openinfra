"""Lease storage keys and reads. The keys are the golden values from Go's
blockchainbridge.LeaseStorageKey, not values computed here."""

import pytest

from tenant_sdk.storage import Lease, decode_lease, lease_storage_key, read_lease

GO_KEYS = {
    0: "0x96e99f6c003931fd28eed767a8a918c7dcacfdc7cf2aee764aab63f7cc97dc25c804ce198ec337e3dc762bdd1a09aece0000000000000000",
    1: "0x96e99f6c003931fd28eed767a8a918c7dcacfdc7cf2aee764aab63f7cc97dc259ea2d098b5f70192f96c06f38d3fbc970100000000000000",
    42: "0x96e99f6c003931fd28eed767a8a918c7dcacfdc7cf2aee764aab63f7cc97dc253c182333ed1800191f83a7d04a0ef58b2a00000000000000",
    1 << 32: "0x96e99f6c003931fd28eed767a8a918c7dcacfdc7cf2aee764aab63f7cc97dc25a8b2f5ace066b0ffd5f2150532e066180000000001000000",
    (1 << 64) - 1: "0x96e99f6c003931fd28eed767a8a918c7dcacfdc7cf2aee764aab63f7cc97dc25c9af5328349644b9d508d8aced3c4f9fffffffffffffffff",
}


def test_lease_keys_equal_the_go_keys():
    for lease_id, go_key in GO_KEYS.items():
        assert "0x" + lease_storage_key(lease_id).hex() == go_key, lease_id


def test_lease_id_must_fit_in_64_bits():
    with pytest.raises(ValueError):
        lease_storage_key(1 << 64)
    with pytest.raises(ValueError):
        lease_storage_key(-1)


def _value(provider: bytes, resource: bytes, start: int, end: int, state: int, consumer: bytes = b"\x03" * 32) -> bytes:
    body = bytearray(105)
    body[0:32] = provider
    body[32:64] = consumer
    body[64:96] = resource
    body[96:100] = start.to_bytes(4, "little")
    body[100:104] = end.to_bytes(4, "little")
    body[104] = state
    return bytes(body)


def test_decode_reads_the_fixed_layout():
    lease = decode_lease(_value(b"\x01" * 32, b"\x02" * 32, 10, 99, 1))
    assert lease == Lease(b"\x01" * 32, b"\x02" * 32, 10, 99, 1, consumer=b"\x03" * 32)
    assert lease.consumer == b"\x03" * 32
    assert lease.state_name == "Active"


def test_decode_refuses_any_other_length():
    with pytest.raises(ValueError):
        decode_lease(b"\x00" * 104)
    with pytest.raises(ValueError):
        decode_lease(b"\x00" * 106)


def test_an_unknown_state_is_named_not_hidden():
    assert decode_lease(_value(b"\x00" * 32, b"\x00" * 32, 0, 0, 9)).state_name == "unknown(9)"


def test_read_asks_for_the_finalized_head_then_the_key_at_that_head():
    calls = []
    value = _value(b"\x07" * 32, b"\x08" * 32, 1, 2, 2)

    def rpc(method, params):
        calls.append((method, params))
        if method == "chain_getFinalizedHead":
            return "0xabc"
        return "0x" + value.hex()

    lease = read_lease(rpc, 42)
    assert lease is not None and lease.state_name == "Completed"
    assert calls[1] == ("state_getStorage", [GO_KEYS[42], "0xabc"])


def test_a_missing_lease_is_none():
    def rpc(method, params):
        return "0xabc" if method == "chain_getFinalizedHead" else None

    assert read_lease(rpc, 5) is None


def test_a_value_that_is_not_hex_is_refused():
    def rpc(method, params):
        return "0xabc" if method == "chain_getFinalizedHead" else "nothex"

    with pytest.raises(ValueError):
        read_lease(rpc, 5)
