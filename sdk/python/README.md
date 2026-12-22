# OpenInfra tenant SDK for Python

The Python tenant SDK (ADR-062 Stage D, Q6: Go, then TypeScript, then Python).
It encodes and signs the tenant's calls with the same bytes as the Go client, and
it is checked against the same vectors (`sdk/vectors/tenant-vectors.json`) and
the runtime manifest (`sdk/metadata/tenant-calls.json`).

It covers the calls the tenant tools need: SCALE compact encoding,
`schedule_workload`, `request_completion`, the envelope digest and signature,
the Ed25519 account, and the derived spec salt (ADR-045 Amendment 4).

It has one runtime dependency, `cryptography`, because Python's standard
library has no Ed25519.

## Test

From this directory, with Python 3.10 or later:

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/python -m pytest -q
```

CI runs the same steps in the `Tenant SDK` job. Regenerate the vectors with the
Go test, `UPDATE_SDK_VECTORS=1 go test ./pkg/tenantclient/ -run SDKVectors`, and
never edit them by hand.

## Not yet

- The extrinsic signing and submission flow (nonce, era, RPC) and the spec
  encoding, put-envelope sealing, and chain reads. These are the typed-client
  work after this slice.
