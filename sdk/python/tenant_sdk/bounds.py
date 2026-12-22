"""Range checks for integers before they are encoded.

A value outside the width its field carries is refused with an error naming
the field, never wrapped into a different value. bool is refused too: it is an
int subclass, and True is not a limit.
"""

from __future__ import annotations


def checked_int(name: str, value: object, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer from {lo} to {hi}, got {value!r}")
    if not lo <= value <= hi:
        raise ValueError(f"{name} must be an integer from {lo} to {hi}, got {value}")
    return value


def checked_uint(name: str, value: object, bits: int) -> int:
    return checked_int(name, value, 0, (1 << bits) - 1)
