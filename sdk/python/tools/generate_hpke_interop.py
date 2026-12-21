"""Regenerate sdk/vectors/hpke-interop-python.json: HPKE envelopes made by this SDK.

Seeds and plaintexts are fixed; the envelopes are randomized, so regenerating changes them and the
Go test (control-plane/internal/hybridkem/hpke_interop_test.go) must then pass against the new file.
Run from sdk/python:  python3 tools/generate_hpke_interop.py
"""

import hashlib
import json
import pathlib

from tenant_sdk import xwing
from tenant_sdk.hpke_seal import open_envelope, seal

OUT = pathlib.Path(__file__).resolve().parents[2] / "vectors" / "hpke-interop-python.json"


def main() -> None:
    rows = []
    for i in range(4):
        seed = hashlib.sha256(f"hpke-interop-python-{i}".encode()).digest()
        info = f"openinfra-spec-envelope-v2\x00python-interop-{i}".encode()
        plaintext = f"spec payload number {i}".encode()
        envelope = seal(xwing.public_key(seed), info, plaintext)
        assert open_envelope(seed, info, envelope) == plaintext, "the SDK's own round trip failed"
        rows.append({
            "name": f"python-seal-{i}",
            "producer": "python",
            "seed": seed.hex(),
            "info": info.hex(),
            "plaintext": plaintext.hex(),
            "envelope": envelope.hex(),
        })
    OUT.write_text(json.dumps(rows, indent=1) + "\n")
    print(f"wrote {len(rows)} rows to {OUT}")


if __name__ == "__main__":
    main()
