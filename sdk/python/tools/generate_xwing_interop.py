"""Regenerate sdk/vectors/xwing-interop-python.json: X-Wing encapsulations made by this SDK.

The seeds are derived from fixed labels so the public keys are reproducible. The ciphertexts are
randomized (ML-KEM and the X25519 ephemeral key), so regenerating changes them, and the Go test
(control-plane/internal/hybridkem/xwing_interop_test.go) must then pass against the new file.
Run from sdk/python:  python3 tools/generate_xwing_interop.py
"""

import hashlib
import json
import pathlib

from tenant_sdk.xwing import decapsulate, encapsulate, public_key

OUT = pathlib.Path(__file__).resolve().parents[2] / "vectors" / "xwing-interop-python.json"


def main() -> None:
    rows = []
    for i in range(5):
        seed = hashlib.sha256(f"xwing-interop-python-{i}".encode()).digest()
        pk = public_key(seed)
        ss, ct = encapsulate(pk)
        assert decapsulate(seed, ct) == ss, "the SDK's own round trip failed"
        rows.append({
            "name": f"python-encapsulation-{i}",
            "producer": "python",
            "seed": seed.hex(),
            "pk": pk.hex(),
            "ct": ct.hex(),
            "ss": ss.hex(),
        })
    OUT.write_text(json.dumps(rows, indent=1) + "\n")
    print(f"wrote {len(rows)} rows to {OUT}")


if __name__ == "__main__":
    main()
