// Package tenantsecrets is the tenant-side key material of ADR-051 (tenant
// secrets and key management), Stage 1, first slice: the tenant secrets root
// (TSR), its backup forms, the per-version secret data keys (DEKs), and the
// limits and naming rules a secret set must meet.
//
// Everything here runs on the tenant's own machine. No Control Plane, Portal,
// mailbox or Agent code is involved, and nothing here touches the chain or
// the network (ADR-051 P1, P2).
//
// # Key hierarchy (ADR-051 §2)
//
//   - TSR: an X-Wing key pair (ADR-050 §2) from a 32-byte seed the tenant's
//     client generates. It is independent of the wallet key. Its public half
//     is never on chain and is sent to no one. Loss is unrecoverable
//     (ADR-012 §4): there is no escrow (ADR-051 Q5).
//   - DEK: a random 256-bit key per secret version. It is random, not
//     derived, so one version can be destroyed without touching the others.
//     A DEK is stored only wrapped under the TSR public key (HPKE X-Wing,
//     info "openinfra-secret-wrap-v1\0" || secret_id || version), and a
//     secret value is stored only sealed under its DEK.
//
// # Backup (ADR-051 Q5)
//
// The TSR seed has two backup forms, both offered, neither held by anyone but
// the tenant: a seed file (mode 0600, refused if present, never overwritten)
// and a 24-word recovery phrase (BIP-39 encoding of the 32-byte seed; the
// phrase is an encoding of the seed, not a passphrase-derived key, so the
// same seed always gives the same phrase).
//
// # Algorithms
//
// X-Wing (X25519 + ML-KEM-768) wraps every DEK, as ADR-050 §2 requires; the
// stored-encryption primitive is the repository's internal/hybridkem and never
// the X25519-only eventlog.EncryptPayload (ADR-051 Out of scope). Values are
// sealed with ChaCha20-Poly1305. No NIST curve is used (ADR-048).
package tenantsecrets
