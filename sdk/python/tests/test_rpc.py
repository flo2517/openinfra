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

