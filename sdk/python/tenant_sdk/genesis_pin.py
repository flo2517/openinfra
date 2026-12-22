"""The chain genesis a wallet signs for (audit #341, EF4), for SDK callers.

The chain's identity comes from the RPC node. A tenant pointed at the wrong node would sign
for another network without noticing, so a signing call takes its genesis from resolve_genesis:

* an explicit genesis (or the OPENINFRA_GENESIS environment variable) must be the one the node
  reports;
* otherwise the wallet's pin, <wallet>.genesis next to the wallet file, decides. The first use
  stores the node's genesis and reports it through warn; later uses refuse a node that reports
  another genesis;
* accept=True re-pins the wallet to the genesis the node reports, on purpose.

Mirrors control-plane/cmd/tenantctl (genesis_pin.go): the same file, the same rules.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from typing import Callable, Mapping, Optional

from .submit import RpcCall, _hash32

GENESIS_ENV = "OPENINFRA_GENESIS"


class GenesisPinError(ValueError):
    """A genesis that the node, the pin or the command does not agree with. Nothing was signed."""


def pin_path(wallet_path: str | os.PathLike) -> Path:
    return Path(os.fspath(wallet_path) + ".genesis")


def _parse(text: str, what: str) -> bytes:
    raw = text.strip()
    if raw.startswith("0x"):
        raw = raw[2:]
    try:
        value = bytes.fromhex(raw)
    except ValueError as err:
        raise GenesisPinError(f"{what} must be 32 bytes of hex") from err
    if len(value) != 32:
        raise GenesisPinError(f"{what} must be 32 bytes of hex")
    return value


def read_pin(wallet_path: str | os.PathLike) -> Optional[bytes]:
    """The wallet's pinned genesis, or None when it has none yet."""
    path = pin_path(wallet_path)
    if not path.exists():
        return None
    try:
        return _parse(path.read_text(), f"{path}")
    except GenesisPinError as err:
        raise GenesisPinError(f"{err}; delete {path} to pin again") from err


def write_pin(wallet_path: str | os.PathLike, genesis: bytes) -> None:
    """Store the pin atomically: a temporary file in the wallet's folder, mode 0600,
    synced, then renamed over the pin. A crash leaves the old pin or the new one."""
    if len(genesis) != 32:
        raise GenesisPinError("a genesis pin is 32 bytes")
    path = pin_path(wallet_path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=os.path.basename(path) + ".tmp-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(genesis.hex() + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def _explicit(explicit: Optional[str], environ: Mapping[str, str]) -> Optional[bytes]:
    named = (explicit or "").strip()
    env = (environ.get(GENESIS_ENV) or "").strip()
    if named and env and _parse(named, "--genesis") != _parse(env, GENESIS_ENV):
        raise GenesisPinError(f"the genesis argument and {GENESIS_ENV} name different genesis hashes")
    chosen = named or env
    return _parse(chosen, "the genesis") if chosen else None


def resolve_genesis(
    rpc: RpcCall,
    wallet_path: str | os.PathLike,
    *,
    explicit: Optional[str] = None,
    accept: bool = False,
    environ: Optional[Mapping[str, str]] = None,
    warn: Optional[Callable[[str], None]] = None,
) -> bytes:
    """The genesis a signature for this wallet binds, checked against the node.

    Raises GenesisPinError when the node, the named genesis and the wallet's pin disagree.
    The returned value is the one to pass to submit_call and to the envelope signer.
    """
    environ = os.environ if environ is None else environ
    warn = warn or (lambda text: print(text, file=sys.stderr))
    node = _hash32(rpc("chain_getBlockHash", [0]), "the genesis hash")
    named = _explicit(explicit, environ)
    if named is not None and node != named:
        raise GenesisPinError(f"the node reports genesis {node.hex()}, but the call names {named.hex()}: refusing to sign")
    stored = read_pin(wallet_path)
    if stored is not None and named is not None and stored != named and not accept:
        raise GenesisPinError(
            f"the wallet is pinned to genesis {stored.hex()} but the call names {named.hex()}: "
            "refusing to sign (accept=True re-pins the wallet)"
        )
    if accept:
        want = node
    elif named is not None:
        want = named
    elif stored is not None:
        want = stored
    else:
        want = node
    if node != want:
        raise GenesisPinError(
            f"the node reports genesis {node.hex()}, the wallet is pinned to {want.hex()}: refusing to sign "
            "(a tenant who means to use this network passes accept=True)"
        )
    if stored != want:
        write_pin(wallet_path, want)
        warn(f"pinned {os.fspath(wallet_path)} to chain genesis {want.hex()} (later calls refuse a different one)")
    return want
