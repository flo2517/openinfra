"""The genesis pin (EF4): first use, later uses, accept, named genesis, and the guard on signing functions."""

import ast
import os
import stat
from pathlib import Path

import pytest

from tenant_sdk.genesis_pin import GenesisPinError, pin_path, read_pin, resolve_genesis, write_pin

GENESIS_A = bytes([0xAA]) * 32
GENESIS_B = bytes([0xBB]) * 32
PKG = Path(__file__).resolve().parent.parent / "tenant_sdk"


def chain(genesis):
    return lambda method, params: "0x" + genesis.hex()


def test_first_use_stores_the_nodes_genesis_and_reports_it(tmp_path):
    wallet = tmp_path / "tenant.key"
    messages = []
    assert resolve_genesis(chain(GENESIS_A), wallet, environ={}, warn=messages.append) == GENESIS_A
    assert read_pin(wallet) == GENESIS_A
    assert stat.S_IMODE(os.stat(pin_path(wallet)).st_mode) == 0o600
    assert messages and "pinned" in messages[0]


def test_later_uses_pass_on_the_same_chain_and_refuse_another(tmp_path):
    wallet = tmp_path / "tenant.key"
    resolve_genesis(chain(GENESIS_A), wallet, environ={}, warn=lambda _: None)
    assert resolve_genesis(chain(GENESIS_A), wallet, environ={}, warn=lambda _: None) == GENESIS_A
    with pytest.raises(GenesisPinError, match="refusing to sign"):
        resolve_genesis(chain(GENESIS_B), wallet, environ={}, warn=lambda _: None)


def test_accept_re_pins_on_purpose(tmp_path):
    wallet = tmp_path / "tenant.key"
    resolve_genesis(chain(GENESIS_A), wallet, environ={}, warn=lambda _: None)
    assert resolve_genesis(chain(GENESIS_B), wallet, accept=True, environ={}, warn=lambda _: None) == GENESIS_B
    assert read_pin(wallet) == GENESIS_B


def test_a_named_genesis_must_be_the_nodes(tmp_path):
    wallet = tmp_path / "tenant.key"
    with pytest.raises(GenesisPinError, match="refusing to sign"):
        resolve_genesis(chain(GENESIS_A), wallet, explicit=GENESIS_B.hex(), environ={}, warn=lambda _: None)
    assert resolve_genesis(chain(GENESIS_A), wallet, explicit="0x" + GENESIS_A.hex(), environ={}, warn=lambda _: None) == GENESIS_A


def test_a_named_genesis_that_differs_from_the_pin_is_refused_without_accept(tmp_path):
    wallet = tmp_path / "tenant.key"
    write_pin(wallet, GENESIS_A)
    with pytest.raises(GenesisPinError, match="pinned"):
        resolve_genesis(chain(GENESIS_B), wallet, explicit=GENESIS_B.hex(), environ={}, warn=lambda _: None)


def test_the_environment_names_the_genesis_too(tmp_path):
    wallet = tmp_path / "tenant.key"
    with pytest.raises(GenesisPinError):
        resolve_genesis(chain(GENESIS_A), wallet, environ={"OPENINFRA_GENESIS": GENESIS_B.hex()}, warn=lambda _: None)
    assert resolve_genesis(chain(GENESIS_A), wallet, environ={"OPENINFRA_GENESIS": GENESIS_A.hex()}, warn=lambda _: None) == GENESIS_A


def test_two_different_named_genesis_values_are_refused(tmp_path):
    with pytest.raises(GenesisPinError, match="different"):
        resolve_genesis(
            chain(GENESIS_A), tmp_path / "w", explicit=GENESIS_A.hex(),
            environ={"OPENINFRA_GENESIS": GENESIS_B.hex()}, warn=lambda _: None,
        )


def test_a_corrupt_pin_is_refused_loudly(tmp_path):
    wallet = tmp_path / "tenant.key"
    pin_path(wallet).write_text("not a genesis\n")
    with pytest.raises(GenesisPinError, match="delete"):
        resolve_genesis(chain(GENESIS_A), wallet, environ={}, warn=lambda _: None)


def _signers_without_a_genesis(source: str) -> list[str]:
    """Functions that call a signing primitive and receive no genesis and resolve none."""
    signing = {"submit_call", "submit_schedule", "sign_envelope", "seal_spec"}
    flagged = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.FunctionDef):
            continue
        calls = {n.func.id for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        calls |= {n.func.attr for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        if not calls & signing:
            continue
        params = {a.arg for a in node.args.args + node.args.kwonlyargs}
        if "resolve_genesis" in calls or params & {"genesis", "expected_genesis"}:
            continue
        flagged.append(node.name)
    return flagged


def test_every_signing_function_in_the_sdk_takes_or_resolves_a_genesis():
    offenders = []
    for path in sorted(PKG.glob("*.py")):
        offenders += [f"{path.name}:{name}" for name in _signers_without_a_genesis(path.read_text())]
    assert offenders == [], f"these sign without a genesis value or the pin: {offenders}"


def test_the_guard_flags_a_signer_without_a_genesis():
    sample = "def ship(rpc, seed, call):\n    return submit_call(rpc, seed, call, None)\n"
    assert _signers_without_a_genesis(sample) == ["ship"]
    assert _signers_without_a_genesis("def ok(rpc, seed, call, expected_genesis):\n    return submit_call(rpc, seed, call, expected_genesis)\n") == []


def test_write_pin_is_atomic_and_private(tmp_path):
    wallet = tmp_path / "tenant.key"
    write_pin(wallet, bytes([0xAA]) * 32)
    write_pin(wallet, bytes([0xBB]) * 32)
    leftovers = [p.name for p in tmp_path.iterdir() if ".tmp-" in p.name]
    assert leftovers == []
    assert stat.S_IMODE(os.stat(pin_path(wallet)).st_mode) == 0o600
    assert read_pin(wallet) == bytes([0xBB]) * 32
