"""SCALE compact integer encoding (parity-scale-codec), matching the Go bridge's
compactUint and the runtime's codec. Values up to 2^536 are supported."""


def compact(value: int) -> bytes:
    if value < 0:
        raise ValueError("compact encodes unsigned values only")
    if value < 1 << 6:
        return bytes([value << 2])
    if value < 1 << 14:
        encoded = (value << 2) | 1
        return bytes([encoded & 0xFF, encoded >> 8])
    if value < 1 << 30:
        encoded = (value << 2) | 2
        return encoded.to_bytes(4, "little")
    # Big-integer mode: a length prefix, then the value little-endian with no
    # trailing zero bytes, and at least four bytes.
    raw = value.to_bytes((value.bit_length() + 7) // 8, "little")
    raw = raw.ljust(4, b"\x00")
    return bytes([((len(raw) - 4) << 2) | 3]) + raw
