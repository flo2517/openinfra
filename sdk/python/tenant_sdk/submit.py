"""Signs a tenant call and submits it (ADR-046 §1, ADR-062 Stage D).

Mirrors sdk/typescript/src/submit.ts and control-plane SubmitCall: the chain is checked first
(genesis is the expected one, runtime is the pinned spec and transaction version), the account
nonce and the finalized anchor are read, the signing payload is signed with the tenant's key,
and the extrinsic is submitted. Pool error 1013 counts as submitted, with the locally computed
hash. The call returns the extrinsic hash; it does not wait for finality.
"""

from __future__ import annotations

from typing import Callable

from .envelope import public_key_from_seed
from .extrinsic import EraAnchor, RuntimeVersion, blake2b256, build_signed_extrinsic, sign_payload, signing_payload
from .rpc import RpcError
from .runtime_version import SPEC_VERSION, TRANSACTION_VERSION
from .ss58 import ss58_encode

POOL_ALREADY_IMPORTED = 1013

RpcCall = Callable[[str, list], object]


def preflight(rpc: RpcCall, expected_genesis: bytes) -> RuntimeVersion:
    """Refuses a chain on another genesis, or a runtime other than the pinned pair."""
    genesis = _hash32(rpc("chain_getBlockHash", [0]), "the genesis hash")
    if genesis != expected_genesis:
        raise ValueError("the chain's genesis is not the expected one; refusing to sign")
    runtime = rpc("state_getRuntimeVersion", [])
    version = RuntimeVersion(int(runtime["specVersion"]), int(runtime["transactionVersion"]))
    if version.spec_version != SPEC_VERSION or version.transaction_version != TRANSACTION_VERSION:
        raise ValueError(
            f"the runtime is spec {version.spec_version} / tx {version.transaction_version}; "
            f"this SDK encodes spec {SPEC_VERSION} / tx {TRANSACTION_VERSION}; refusing to sign"
        )
    return version


def finalized_anchor(rpc: RpcCall) -> EraAnchor:
    """The finalized head as an era anchor: its number and its hash."""
    head = rpc("chain_getFinalizedHead", [])
    header = rpc("chain_getHeader", [head])
    return EraAnchor(number=int(header["number"], 16), hash=_hash32(head, "the finalized head"))


def submit_call(rpc: RpcCall, seed: bytes, call: bytes, expected_genesis: bytes) -> str:
    """Signs and submits the call; returns the extrinsic hash as 0x-hex."""
    version = preflight(rpc, expected_genesis)
    account = public_key_from_seed(seed)
    # The pool's next index, for the account in SS58 form (a node refuses hex here).
    nonce = int(rpc("system_accountNextIndex", [ss58_encode(account)]))
    anchor = finalized_anchor(rpc)
    payload = signing_payload(call, nonce, version, expected_genesis, anchor)
    signature = sign_payload(seed, payload)
    extrinsic = build_signed_extrinsic(account, call, nonce, signature, anchor)
    try:
        return str(rpc("author_submitExtrinsic", ["0x" + extrinsic.hex()]))
    except RpcError as err:
        if err.code == POOL_ALREADY_IMPORTED:
            return "0x" + blake2b256(extrinsic).hex()
        raise


def _hash32(value: object, what: str) -> bytes:
    text = str(value)
    raw = bytes.fromhex(text[2:] if text.startswith("0x") else text)
    if len(raw) != 32:
        raise ValueError(f"{what} is {len(raw)} bytes, expected 32")
    return raw
