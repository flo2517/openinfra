# @openinfra/tenant-sdk

TypeScript client for the OpenInfra tenant API: DeployRequest encoding, signing and submission,
and status reads. Node 22 or later.

## Entry points

- `@openinfra/tenant-sdk` (Node): call encoders, the offline parts and signing. It imports Node's
  `crypto` and `fs`, so it is not for browsers. It imports nothing from the experimental code.
- `@openinfra/tenant-sdk/browser`: the browser-safe surface, call encoders only. It imports nothing
  from Node (`test/browser-safe.test.ts` checks this).
- Signing and key derivation are Node-only.

## Runtime dependency

The package has one runtime dependency, `@noble/post-quantum`, pinned to exactly 0.6.1 (the integrity hash
is in `package-lock.json`). It is installed for every consumer, but only the experimental entry point
imports it. The browser and root entries do not, and a test checks that.

## Experimental: sealing a spec to a provider (`@openinfra/tenant-sdk/experimental/hpke`)

**Experimental. Not audited by an external party.** This entry point seals to an X-Wing key
(hybrid X25519 + ML-KEM-768, KEM 0x647a) with HPKE base mode (RFC 9180): HKDF-SHA256 and ChaCha20-Poly1305,
no AAD. It is the suite Go's `hybridkem.Seal` and `Open` use.

- The X-Wing KEM comes from `@noble/post-quantum` 0.6.1. The HPKE key schedule and the AEAD call are written
  here on `node:crypto`. The SDK has no combiner of its own.
- The X-Wing draft this follows is draft-connolly-cfrg-xwing-kem-11, which is not final. Its test vectors are
  TODO, so Go's outputs are the reference: the three spec vectors and 18 altered ciphertexts are checked against
  them in `test/xwing.test.ts`.
- Interop with Go is checked in both directions: Go's envelopes open here (`test/hpke.test.ts`), and the
  envelopes written here open in Go (`control-plane/internal/hybridkem/hpke_typescript_interop_test.go`).
- The derandomized encapsulation is not exported: a chosen seed repeats the shared secret.
- Do not use it for real keys until the security review has passed.
