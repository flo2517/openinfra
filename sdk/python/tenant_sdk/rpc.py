"""A small JSON-RPC client over urllib (stdlib only). It checks that each answer is
for the request it sent, and turns a JSON-RPC error into RpcError. Each call has a
timeout, so a stalled node cannot hold the tenant's process forever."""

from __future__ import annotations

import itertools
import json
import urllib.request
from typing import Any


class RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


class JsonRpc:
    def __init__(self, endpoint: str, timeout: float = 15.0) -> None:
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
