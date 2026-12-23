"""The spec payload: the proto3 encoding of agent.proto's DeployRequest.

This is what BuildSpecBytes writes after the 32-byte salt (ADR-045 §2, ADR-062 §5).
It follows proto3 wire rules: fields in number order, a scalar equal to its
default is omitted, a message is always present, and lengths are varints.
Checked byte for byte against the Go encoder in sdk/vectors (spec_payload).
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field

from .bounds import checked_int

RUNTIME_UNSPECIFIED = 0
RUNTIME_CONTAINER = 1
RUNTIME_VM = 2

_WIRE_VARINT = 0
_WIRE_FIXED32 = 5
_WIRE_LEN = 2
_U64 = (1 << 64) - 1
_I32_MIN, _I32_MAX = -(1 << 31), (1 << 31) - 1
_I64_MIN, _I64_MAX = -(1 << 63), (1 << 63) - 1


@dataclass(frozen=True)
class SpecSecret:
    name: str
    value: bytes


@dataclass(frozen=True)
class SpecPayloadInputs:
    workload_id: str
    image: str
    # Stored as float32 on the wire; pass the value the Agent should enforce.
    cpu_cores: float
    memory_mb: int
    egress_mbps: int
    runtime: int
    secrets: list[SpecSecret] = field(default_factory=list)


def _varint(value: int) -> bytes:
    rest = value & _U64  # two's complement at 64 bits, as proto encodes negatives
    out = bytearray()
    while True:
        byte = rest & 0x7F
        rest >>= 7
        if rest:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _tag(number: int, wire: int) -> bytes:
    return _varint((number << 3) | wire)


def _length_delimited(number: int, body: bytes) -> bytes:
    return _tag(number, _WIRE_LEN) + _varint(len(body)) + body


def _string_field(number: int, value: str) -> bytes:
    data = value.encode("utf-8")
    return _length_delimited(number, data) if data else b""


def _bytes_field(number: int, value: bytes) -> bytes:
    return _length_delimited(number, value) if value else b""


def _varint_field(number: int, value: int) -> bytes:
    return _tag(number, _WIRE_VARINT) + _varint(value) if value != 0 else b""


def _float_field(number: int, value: float) -> bytes:
    # proto3 omits +0.0 but keeps -0.0, whose bit pattern is not zero.
    if value == 0.0 and not math.copysign(1.0, value) < 0:
        return b""
    return _tag(number, _WIRE_FIXED32) + struct.pack("<f", value)


def _resource_limits(p: SpecPayloadInputs) -> bytes:
    # Refused before encoding: a value past its wire width would be masked or
    # wrapped into a different limit.
    return (
        _float_field(1, p.cpu_cores)
        + _varint_field(2, checked_int("memory_mb", p.memory_mb, _I64_MIN, _I64_MAX))
        + _varint_field(3, checked_int("egress_mbps", p.egress_mbps, _I32_MIN, _I32_MAX))
    )


def _secret_file(s: SpecSecret) -> bytes:
    return _string_field(1, s.name) + _bytes_field(2, s.value)


def encode_spec_payload(p: SpecPayloadInputs) -> bytes:
    """The DeployRequest payload for BuildSpecBytes (the bytes after the salt).

    This encoder does not call check_spec_limits: it gives the exact bytes, and the
    acceptance of the limits is checked separately (spec_limits.py).
    """
    out = bytearray()
    out += _string_field(1, p.workload_id)
    out += _string_field(3, p.image)
    # limits is a message field: present even when every value is a default.
    out += _length_delimited(4, _resource_limits(p))
    out += _varint_field(6, checked_int("runtime", p.runtime, _I32_MIN, _I32_MAX))
    for secret in p.secrets:
        out += _length_delimited(12, _secret_file(secret))
    return bytes(out)
