"""The JSON-RPC client against a local HTTP server that answers with canned values."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from tenant_sdk.rpc import JsonRpc, RpcError


def _serve(answer_for):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            reply = answer_for(body)
            raw = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


def test_a_result_comes_back_and_the_id_is_checked():
    server, url = _serve(lambda b: {"jsonrpc": "2.0", "id": b["id"], "result": "0xbeef"})
    try:
        assert JsonRpc(url).call("chain_getBlockHash", [0]) == "0xbeef"
    finally:
        server.shutdown()


def test_an_error_answer_is_an_rpc_error():
    server, url = _serve(lambda b: {"jsonrpc": "2.0", "id": b["id"], "error": {"code": 1010, "message": "bad"}})
    try:
        with pytest.raises(RpcError) as info:
            JsonRpc(url).call("author_submitExtrinsic", ["0x00"])
        assert info.value.code == 1010
    finally:
        server.shutdown()


def test_an_answer_for_another_request_is_refused():
    server, url = _serve(lambda b: {"jsonrpc": "2.0", "id": b["id"] + 99, "result": None})
    try:
        with pytest.raises(ValueError):
            JsonRpc(url).call("system_health", [])
    finally:
        server.shutdown()



import pytest  # noqa: E402

from tenant_sdk.rpc import is_loopback_endpoint  # noqa: E402


@pytest.mark.parametrize(
    "endpoint",
    ["http://127.0.0.1:9944", "http://localhost:9944", "http://[::1]:9944", "http://127.5.6.7/"],
)
def test_a_loopback_endpoint_needs_no_flag(endpoint):
    assert is_loopback_endpoint(endpoint)
    JsonRpc(endpoint)


@pytest.mark.parametrize(
    "endpoint",
    ["http://203.0.113.9:9944", "https://rpc.example.invalid", "http://10.0.0.5:9944", "http://localhost.example.invalid"],
)
def test_a_remote_endpoint_is_refused_unless_trusted(endpoint):
    assert not is_loopback_endpoint(endpoint)
    with pytest.raises(ValueError, match="non-loopback"):
        JsonRpc(endpoint)
    assert JsonRpc(endpoint, trust_rpc=True).endpoint == endpoint
