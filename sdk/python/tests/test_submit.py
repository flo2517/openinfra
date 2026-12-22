"""submit_call against a local JSON-RPC server, through the JsonRpc transport. The server
answers the chain reads with canned values and records what is submitted."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tenant_sdk.envelope import public_key_from_seed
from tenant_sdk.extrinsic import EraAnchor, RuntimeVersion, blake2b256, build_signed_extrinsic, sign_payload, signing_payload
from tenant_sdk.rpc import JsonRpc
from tenant_sdk.runtime_version import SPEC_VERSION, TRANSACTION_VERSION
from tenant_sdk.ss58 import SS58Error, ss58_decode
from tenant_sdk.submit import submit_call

GENESIS = bytes([0xAB]) * 32
HEAD = bytes([0xCD]) * 32
SEED = bytes([0x40]) * 32
CALL = bytes.fromhex("0c020700000000000000")  # request_completion(7)


def _serve(answers):
    submitted = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            method, params = body["method"], body["params"]
            status, reply = 200, None
            if method == "chain_getBlockHash":
                reply = answers.get("genesis", "0x" + GENESIS.hex())
            elif method == "state_getRuntimeVersion":
                reply = {"specVersion": answers.get("spec", SPEC_VERSION), "transactionVersion": answers.get("tx", TRANSACTION_VERSION)}
            elif method == "system_accountNextIndex":
                # A node takes the account in SS58 form and refuses anything else.
                try:
                    accepted = ss58_decode(params[0]) == public_key_from_seed(SEED)
                except (SS58Error, TypeError, IndexError):
                    accepted = False
                if not accepted:
                    raw = json.dumps({"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32602, "message": "Base 58 requirement is violated"}}).encode()
                    return self._send(raw)
                reply = 5
            elif method == "chain_getFinalizedHead":
                reply = "0x" + HEAD.hex()
            elif method == "chain_getHeader":
                reply = {"number": "0x2a"}
            elif method == "author_submitExtrinsic":
                submitted.append(params[0])
                if "submit_error" in answers:
                    raw = json.dumps({"jsonrpc": "2.0", "id": body["id"], "error": answers["submit_error"]}).encode()
                    return self._send(raw)
                reply = "0x" + "ee" * 32
            raw = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": reply}).encode()
            self._send(raw, status)

        def _send(self, raw, status=200):
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/", submitted


def test_the_submitted_extrinsic_is_the_signed_call_and_its_signature_verifies():
    server, url, submitted = _serve({})
    try:
        result = submit_call(JsonRpc(url).call, SEED, CALL, GENESIS)
    finally:
        server.shutdown()
    assert result == "0x" + "ee" * 32
    assert len(submitted) == 1
    version = RuntimeVersion(SPEC_VERSION, TRANSACTION_VERSION)
    anchor = EraAnchor(number=42, hash=HEAD)
    account = public_key_from_seed(SEED)
    payload = signing_payload(CALL, 5, version, GENESIS, anchor)
    expected = build_signed_extrinsic(account, CALL, 5, sign_payload(SEED, payload), anchor)
    assert submitted[0] == "0x" + expected.hex()
    # The signature on the wire must verify with the tenant's key over the signing payload.
    marker = bytes([0x84, 0x00]) + account + bytes([0x00])
    raw = bytes.fromhex(submitted[0][2:])
    at = raw.index(marker) + len(marker)
    Ed25519PublicKey.from_public_bytes(account).verify(raw[at : at + 64], payload)


def test_a_chain_on_another_genesis_is_refused_before_anything_is_submitted():
    server, url, submitted = _serve({"genesis": "0x" + "00" * 32})
    try:
        with pytest.raises(ValueError, match="genesis"):
            submit_call(JsonRpc(url).call, SEED, CALL, GENESIS)
    finally:
        server.shutdown()
    assert submitted == []


def test_a_runtime_other_than_the_pinned_pair_is_refused_before_anything_is_submitted():
    server, url, submitted = _serve({"spec": SPEC_VERSION + 1})
    try:
        with pytest.raises(ValueError, match="refusing to sign"):
            submit_call(JsonRpc(url).call, SEED, CALL, GENESIS)
    finally:
        server.shutdown()
    assert submitted == []


def test_pool_error_1013_is_reported_as_submitted_with_the_local_hash():
    server, url, submitted = _serve({"submit_error": {"code": 1013, "message": "already imported"}})
    try:
        result = submit_call(JsonRpc(url).call, SEED, CALL, GENESIS)
    finally:
        server.shutdown()
    assert len(submitted) == 1
    assert result == "0x" + blake2b256(bytes.fromhex(submitted[0][2:])).hex()


def test_any_other_submission_error_is_raised():
    server, url, _ = _serve({"submit_error": {"code": 1010, "message": "invalid transaction"}})
    try:
        with pytest.raises(Exception, match="invalid transaction"):
            submit_call(JsonRpc(url).call, SEED, CALL, GENESIS)
    finally:
        server.shutdown()


def test_the_generated_version_constants_equal_the_committed_json():
    import pathlib

    from tenant_sdk.runtime_version import SPEC_VERSION, TRANSACTION_VERSION

    committed = json.loads((pathlib.Path(__file__).resolve().parents[3] / "sdk" / "metadata" / "runtime-version.json").read_text())
    assert SPEC_VERSION == committed["spec_version"]
    assert TRANSACTION_VERSION == committed["transaction_version"]
