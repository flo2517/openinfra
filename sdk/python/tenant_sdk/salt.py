"""The derived spec salt (ADR-045 Amendment 4). It matches
control-plane/pkg/tenantclient DeriveSpecSalt byte for byte: HKDF-SHA256
(RFC 5869) over the tenant seed, with an empty salt and the info
"openinfra-spec-salt-v1\\0" || genesis || u8(len) || workload_id."""

import hashlib
import hmac
import re

SALT_INFO_PREFIX = b"openinfra-spec-salt-v1\x00"
_CANONICAL_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def derive_spec_salt(seed: bytes, genesis: bytes, workload_id: str) -> bytes:
    if len(seed) != 32:
        raise ValueError("the salt is derived from a 32-byte seed")
    if len(genesis) != 32:
        raise ValueError("genesis hash must be 32 bytes")
    if not _CANONICAL_UUID.match(workload_id):
        raise ValueError("the spec salt needs the canonical lower-case UUID")
    wid = workload_id.encode("ascii")
    info = SALT_INFO_PREFIX + genesis + bytes([len(wid)]) + wid
    # RFC 5869 extract with an empty salt (HashLen zero bytes), then expand to 32 bytes.
    prk = hmac.new(bytes(hashlib.sha256().digest_size), seed, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
