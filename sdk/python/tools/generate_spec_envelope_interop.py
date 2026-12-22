"""Regenerate sdk/vectors/spec-envelope-python.json: sealed specs made by this SDK.

Keys, genesis hashes and lease ids are fixed; the envelopes are randomized, so regenerating changes them
and the Go test (control-plane/internal/envelopesig/spec_envelope_interop_test.go) must then pass.
Run from sdk/python:  python3 tools/generate_spec_envelope_interop.py
"""

import hashlib
import json
import pathlib

from tenant_sdk.envelope import public_key_from_seed
from tenant_sdk.hpke_seal import public_key
from tenant_sdk.spec_envelope import open_spec, seal_spec

OUT = pathlib.Path(__file__).resolve().parents[2] / "vectors" / "spec-envelope-python.json"
LEASES = [7, 1 << 40]


def main() -> None:
    rows = []
    for i in range(4):
        provider_seed = hashlib.sha256(f"spec-envelope-python-provider-{i}".encode()).digest()
        consumer_seed = hashlib.sha256(f"spec-envelope-python-consumer-{i}".encode()).digest()
        genesis = hashlib.sha256(f"spec-envelope-python-genesis-{i}".encode()).digest()
        lease = LEASES[i % 2]
        spec = f"python spec payload {i}".encode()
        envelope, signature = seal_spec(public_key(provider_seed), consumer_seed, genesis, lease, spec)
        assert open_spec(provider_seed, genesis, lease, envelope) == spec, "the SDK's own round trip failed"
        rows.append({
            "name": f"python-spec-{i}",
            "producer": "python",
            "provider_seed": provider_seed.hex(),
            "consumer_seed": consumer_seed.hex(),
            "consumer_public": public_key_from_seed(consumer_seed).hex(),
            "genesis": genesis.hex(),
            "lease_id": lease,
            "spec": spec.hex(),
            "envelope": envelope.hex(),
            "signature": signature.hex(),
        })
    OUT.write_text(json.dumps(rows, indent=1) + "\n")
    print(f"wrote {len(rows)} rows to {OUT}")


if __name__ == "__main__":
    main()
