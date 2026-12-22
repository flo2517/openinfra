"""A small JSON-RPC client over urllib (stdlib only). It checks that each answer is
for the request it sent, and turns a JSON-RPC error into RpcError. Each call has a
timeout, so a stalled node cannot hold the tenant's process forever."""

from __future__ import annotations

import ipaddress
import itertools
import json
import urllib.request
from typing import Any
from urllib.parse import urlsplit


class RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def is_loopback_endpoint(endpoint: str) -> bool:
    """True for the host 'localhost' or an IP literal in a loopback range (127.0.0.0/8, ::1)."""
    host = urlsplit(endpoint).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class JsonRpc:
    """A JSON-RPC client. Every finalized read is the node's word, so an endpoint that is not loopback
    (a node the tenant does not run itself) is refused unless trust_rpc=True is passed explicitly, the same
    rule as tenantctl's --trust-rpc."""

    def __init__(self, endpoint: str, timeout: float = 15.0, trust_rpc: bool = False) -> None:
        if not trust_rpc and not is_loopback_endpoint(endpoint):
            raise ValueError(
                "refusing a non-loopback chain endpoint: its answers are the node's word. "
                "Pass trust_rpc=True to name a remote endpoint deliberately."
            )
        self.endpoint = endpoint
        self.timeout = timeout
        self._ids = itertools.count(1)

    def call(self, method: str, params: list[Any]) -> Any:
        request_id = next(self._ids)
        body = json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}).encode()
        req = urllib.request.Request(
            self.endpoint, data=body, headers={"content-type": "application/json"}, method="POST"
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            answer = json.loads(resp.read())
        if answer.get("id") != request_id:
            raise ValueError(f"{method}: the answer is for request {answer.get('id')}, not {request_id}")
        if "error" in answer and answer["error"] is not None:
            raise RpcError(int(answer["error"].get("code", 0)), str(answer["error"].get("message", "")))
        return answer.get("result")
