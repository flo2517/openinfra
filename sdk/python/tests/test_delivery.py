"""Delivery of a sealed spec: the key lookup, the mailbox PUT and the schedule call.

The storage keys are checked against Go's blockchainbridge.EncryptionKeysStorageKey
(sdk/vectors/delivery-storage-go.json). The PUT is checked against a local HTTP server, and the header
name is pinned to envelopesig.SignatureHeader on the Go side.
"""

import hashlib
import json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from tenant_sdk import delivery
from tenant_sdk.calls import ScheduleParams, encode_schedule_workload
from tenant_sdk.delivery import DeliveryError, encryption_key, encryption_keys_storage_key, put_envelope

GOLDEN = json.loads((pathlib.Path(__file__).resolve().parents[2] / "vectors" / "delivery-storage-go.json").read_text())


@pytest.mark.parametrize("row", GOLDEN, ids=[r["provider"][:10] for r in GOLDEN])
def test_the_storage_key_equals_gos(row):
    assert "0x" + encryption_keys_storage_key(bytes.fromhex(row["provider"])).hex() == row["storage_key"]


def test_the_signature_header_is_the_one_the_mailbox_reads():
    assert delivery.SIGNATURE_HEADER == "X-OpenInfra-Consumer-Signature"


def _rpc_answering(value):
    calls = []

    def rpc(method, params):
        calls.append((method, params))
        if method == "chain_getFinalizedHead":
            return "0x" + "aa" * 32
        if method == "state_getStorage":
            return value
        raise AssertionError(method)

    rpc.calls = calls
    return rpc


def test_the_provider_key_is_read_at_the_finalized_head():
    key = bytes(range(256)) * 4 + bytes(range(192))
    rpc = _rpc_answering("0x" + key[:1216].hex())
    assert encryption_key(rpc, b"\x01" * 32) == key[:1216]
    method, params = rpc.calls[1]
    assert method == "state_getStorage" and params[1] == "0x" + "aa" * 32


def test_a_provider_without_a_key_is_none():
    assert encryption_key(_rpc_answering(None), b"\x01" * 32) is None


def test_a_key_of_the_wrong_length_is_refused():
    with pytest.raises(DeliveryError):
        encryption_key(_rpc_answering("0x" + "00" * 100), b"\x01" * 32)


class _Mailbox(BaseHTTPRequestHandler):
    seen = {}
    status = 200

    def do_PUT(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        _Mailbox.seen = {"path": self.path, "signature": self.headers.get("X-OpenInfra-Consumer-Signature"),
                         "type": self.headers.get("Content-Type"), "body": body}
        self.send_response(_Mailbox.status)
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def mailbox():
    server = HTTPServer(("127.0.0.1", 0), _Mailbox)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()


def test_the_envelope_is_put_with_the_signature_header(mailbox):
    _Mailbox.status = 200
    envelope = b"\x07" * 1200
    signature = bytes([0]) + b"\x09" * 64
    assert put_envelope(mailbox, 42, envelope, signature) == 200
    assert _Mailbox.seen["path"] == "/envelopes/42"
    assert _Mailbox.seen["body"] == envelope
    assert _Mailbox.seen["signature"] == signature.hex()
    assert _Mailbox.seen["type"] == "application/octet-stream"


def test_a_refusal_comes_back_as_its_status(mailbox):
    _Mailbox.status = 403
    assert put_envelope(mailbox, 42, b"x", bytes([0]) + b"\x00" * 64) == 403


def test_a_lease_id_outside_u64_is_refused():
    with pytest.raises(DeliveryError):
        put_envelope("http://127.0.0.1:1", 1 << 64, b"x", b"y")


def test_the_schedule_call_is_the_one_the_schedule_encoder_makes(monkeypatch):
    params = ScheduleParams(
        spec_hash_hex="11" * 32, profile=1, cpu_millicores=500, ram_mb=512, storage_gb=1,
        zone="eu", min_reputation_bps=0, requires_vm=False, duration_blocks=100,
        locators=["https://a.example/"],
    )
    seen = {}

    def fake_submit(rpc, seed, call, genesis):
        seen.update(call=call, seed=seed, genesis=genesis)
        return "0x" + "ee" * 32

    monkeypatch.setattr(delivery, "submit_call", fake_submit)
    result = delivery.submit_schedule(lambda *a: None, b"\x05" * 32, params, b"\x06" * 32)
    assert result == "0x" + "ee" * 32
    assert seen["call"] == encode_schedule_workload(params)
    assert seen["call"][:2] == bytes([19, 0])
    assert seen["seed"] == b"\x05" * 32 and seen["genesis"] == b"\x06" * 32



from tenant_sdk.delivery import sealing_key_for_lease  # noqa: E402
from tenant_sdk.storage import lease_storage_key  # noqa: E402

D1_CONSUMER = bytes([0x41]) * 32
D1_SPEC = bytes([0x42]) * 32


def _lease_record(provider: bytes, consumer: bytes = D1_CONSUMER, resource: bytes = D1_SPEC) -> bytes:
    # decode_lease layout: provider 0..32, consumer 32..64, resource hash 64..96, start, end, state.
    value = bytearray(105)
    value[0:32] = provider
    value[32:64] = consumer
    value[64:96] = resource
    return bytes(value)


def _chain(leases: dict, keys: dict, head: str = "0x" + "aa" * 32):
    """A fake RPC over one finalized head: lease records and EncryptionKeys by key."""
    seen = []

    def rpc(method, params):
        seen.append((method, params))
        if method == "chain_getFinalizedHead":
            return head
        if method == "state_getStorage":
            key_hex, at = params
            assert at == head, "every read must be at the same finalized head"
            key = bytes.fromhex(key_hex[2:])
            for lease_id, value in leases.items():
                if key == lease_storage_key(lease_id):
                    return "0x" + value.hex()
            for provider, value in keys.items():
                if key == encryption_keys_storage_key(provider):
                    return "0x" + value.hex()
            return None
        raise AssertionError(method)

    rpc.seen = seen
    return rpc


def test_the_sealing_key_is_the_one_of_the_provider_the_lease_names():
    named = b"\x31" * 32
    other = b"\x32" * 32
    key_named = bytes([1]) * 1216
    key_other = bytes([2]) * 1216
    rpc = _chain({9: _lease_record(named)}, {named: key_named, other: key_other})
    assert sealing_key_for_lease(rpc, 9, D1_SPEC, D1_CONSUMER) == (named, key_named)


def test_a_lease_with_someone_elses_spec_hash_is_refused():
    provider = b"\x33" * 32
    rpc = _chain({9: _lease_record(provider, resource=b"\x99" * 32)}, {provider: bytes(1216)})
    with pytest.raises(DeliveryError, match="another spec hash"):
        sealing_key_for_lease(rpc, 9, D1_SPEC, D1_CONSUMER)


def test_a_lease_with_another_consumer_is_refused():
    provider = b"\x34" * 32
    rpc = _chain({9: _lease_record(provider, consumer=b"\x98" * 32)}, {provider: bytes(1216)})
    with pytest.raises(DeliveryError, match="another consumer"):
        sealing_key_for_lease(rpc, 9, D1_SPEC, D1_CONSUMER)


def test_a_lease_that_does_not_exist_is_refused():
    with pytest.raises(DeliveryError):
        sealing_key_for_lease(_chain({}, {}), 9, D1_SPEC, D1_CONSUMER)


def test_a_provider_without_a_key_is_refused_loudly():
    with pytest.raises(DeliveryError):
        sealing_key_for_lease(_chain({9: _lease_record(b"\x35" * 32)}, {}), 9, D1_SPEC, D1_CONSUMER)


@pytest.mark.parametrize("lease_id", [True, False, -1, 1 << 64])
def test_a_bool_or_out_of_range_lease_id_is_refused(lease_id):
    with pytest.raises(DeliveryError):
        sealing_key_for_lease(_chain({}, {}), lease_id, D1_SPEC, D1_CONSUMER)
    with pytest.raises(DeliveryError):
        put_envelope("http://127.0.0.1:1", lease_id, b"x", b"y")


@pytest.mark.parametrize("locator", ["file:///etc/passwd", "ftp://example.invalid/box", "gopher://example.invalid/"])
def test_put_refuses_any_scheme_but_http_and_https(locator):
    # The locator is only ever a mailbox over http or https: other schemes never reach urllib.
    with pytest.raises(DeliveryError, match="http or https"):
        put_envelope(locator, 9, b"x", b"y")


@pytest.mark.parametrize("bad", [7, "deadbeef", "0x", "0xzz", "0x" + "ab" * 1215 + "g"])
def test_a_non_hex_or_malformed_key_answer_is_refused_loudly(bad):
    provider = b"\x36" * 32
    rpc = _chain({}, {})

    def answering(method, params):
        if method == "state_getStorage" and params[0] == "0x" + encryption_keys_storage_key(provider).hex():
            return bad
        return rpc(method, params)

    with pytest.raises(DeliveryError):
        encryption_key(answering, provider)


def test_a_non_hex_lease_answer_is_refused_loudly():
    def answering(method, params):
        if method == "chain_getFinalizedHead":
            return "0x" + "aa" * 32
        return 42

    with pytest.raises(DeliveryError, match="not 0x-hex"):
        sealing_key_for_lease(answering, 9, D1_SPEC, D1_CONSUMER)
