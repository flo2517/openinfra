"""SS58 addresses (Substrate, prefix 42). A node takes an account in this form
for system_accountNextIndex and refuses a hex account ("Base 58 requirement is
violated"). The address is the prefix byte, the 32-byte key and the first two
bytes of blake2b-512("SS58PRE" || prefix || key), all in base58."""
import hashlib

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
GENERIC_PREFIX = 42


class SS58Error(ValueError):
    pass


def _b58encode(data: bytes) -> str:
    zeros = len(data) - len(data.lstrip(b"\0"))
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, digit = divmod(n, 58)
        out = ALPHABET[digit] + out
    return ALPHABET[0] * zeros + out


def _b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        digit = ALPHABET.find(ch)
        if digit < 0:
            raise SS58Error(f"not base58: {text!r}")
        n = n * 58 + digit
    zeros = len(text) - len(text.lstrip(ALPHABET[0]))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * zeros + body


def _checksum(payload: bytes) -> bytes:
    return hashlib.blake2b(b"SS58PRE" + payload, digest_size=64).digest()[:2]


def ss58_encode(account: bytes, prefix: int = GENERIC_PREFIX) -> str:
    """The SS58 address of a 32-byte account under a one-byte network prefix."""
    if len(account) != 32:
        raise SS58Error("an account is 32 bytes")
    payload = bytes([prefix]) + account
    return _b58encode(payload + _checksum(payload))


def ss58_decode(address: str, prefix: int = GENERIC_PREFIX) -> bytes:
    """The 32-byte account in an SS58 address; refuses a bad checksum, length or prefix."""
    raw = _b58decode(address)
    if len(raw) != 35:
        raise SS58Error("an SS58 address with a 32-byte account is 35 bytes before base58")
    if raw[0] != prefix:
        raise SS58Error(f"the address has prefix {raw[0]}, expected {prefix}")
    if raw[33:35] != _checksum(raw[:33]):
        raise SS58Error("the SS58 checksum does not match")
    return raw[1:33]
