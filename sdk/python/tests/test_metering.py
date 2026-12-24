"""The metering statement bytes must equal what the Go Control Plane wrote into
sdk/vectors/metering-statement.json, which the Rust Agent is checked against too."""

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tenant_sdk import MeteringStatement, metering_signed_bytes, public_key_from_seed

ROOT = Path(__file__).resolve().parents[3]
VECTORS = json.loads((ROOT / "sdk" / "vectors" / "metering-statement.json").read_text())


def test_statements_are_signed_over_the_shared_bytes():
    seed = bytes.fromhex(VECTORS["test_only_seed"])
    assert public_key_from_seed(seed).hex() == VECTORS["public_key"]
    assert VECTORS["statements"]
    key = Ed25519PrivateKey.from_private_bytes(seed)
    for vector in VECTORS["statements"]:
        fields = {
            name: int(vector[name])
            for name in MeteringStatement.__dataclass_fields__
            if name not in ("genesis_hash", "workload_id", "lease_id", "final_statement")
        }
        message = metering_signed_bytes(
            MeteringStatement(
                genesis_hash=bytes.fromhex(vector["genesis_hash"]),
                workload_id=vector["workload_id"],
                lease_id=vector["lease_id"],
                final_statement=vector["final_statement"],
                **fields,
            )
        )
        assert message.hex() == vector["signed_bytes"], vector["name"]
        assert key.sign(message).hex() == vector["signature"], vector["name"]
