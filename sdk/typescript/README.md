# @openinfra/tenant-sdk

TypeScript client for the OpenInfra tenant API: DeployRequest encoding, signing and submission,
and status reads. Node 22 or later.

## Entry points

- `@openinfra/tenant-sdk` (browser-safe): call encoders and the offline parts. It imports nothing
  from Node.
- Signing, key derivation and submission are Node-only and live behind their own entry points.

## Experimental: X-Wing (`@openinfra/tenant-sdk/experimental/xwing`)

**Experimental. Not audited by an external party.** This entry point is X-Wing, the hybrid
X25519 + ML-KEM-768 KEM, through `@noble/post-quantum` pinned to exactly 0.6.1 (no range; the
integrity hash is in `package-lock.json`). It is not part of the browser entry and is not exported
from the package root.

- The X-Wing draft it follows (draft-connolly-cfrg-xwing-kem-11) is not final, and its test vectors
  are still TODO. Go's `hybridkem` package is the reference, and the three draft spec vectors plus
  18 altered ciphertexts are checked against Go's outputs in `test/xwing.test.ts`.
- Adding this module adds `@noble/post-quantum` 0.6.1 and its dependencies (`@noble/ciphers`,
  `@noble/curves`, `@noble/hashes`) to the lockfile.
- Do not use it for real keys until the security review has passed.
