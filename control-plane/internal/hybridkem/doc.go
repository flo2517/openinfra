// Package hybridkem implements the confidentiality layer of the OpenInfra
// workload-spec envelope (ADR-045 §3), as stage 0 of ADR-050 ("confidentiality
// first"): HPKE (RFC 9180) base mode over the X-Wing hybrid post-quantum KEM.
//
// # Construction
//
// The KEM is X-Wing (draft-connolly-cfrg-xwing-kem): a post-quantum/traditional
// hybrid of ML-KEM-768 (FIPS 203) and X25519 (RFC 7748). Its HPKE KEM
// identifier 0x647a is registered in the IANA "HPKE KEM Identifiers" registry
// (25722 = 25519 + 203), and the construction is standardized for HPKE by
// draft-ietf-hpke-pq. The cipher suite is HPKE base mode (RFC 9180) with:
//
//   - KEM: 0x647a — X-Wing (a.k.a. MLKEM768-X25519)
//   - KDF: 0x0001 — HKDF-SHA256 (RFC 9180)
//   - AEAD: 0x0003 — ChaCha20-Poly1305 (RFC 9180)
//
// The HPKE info parameter binds the envelope to its context (RFC 9180 §4 key
// schedule): per ADR-045 §3 the composition is
// "openinfra-spec-envelope-v2\0" || genesis_hash || lease_id, so an envelope
// encrypted for one lease cannot be replayed into another lease or chain.
// Seal/Open themselves bind whatever info they are given; the repository's
// single pinned composition of that info is EnvelopeInfo (crosslang_test.go)
// -- the tenant client (issue #229 slice 2) and the Agent's Rust mirror
// (provider-agent's agent-chain hybridkem module) both use it, and the
// committed cross-language vectors pin the two together.
//
// # Library choice (required by ADR-050 §2)
//
// The X-Wing and HPKE implementations are the Go standard library: crypto/hpke
// (MLKEM768X25519; RFC 9180 + draft-ietf-hpke-pq), crypto/mlkem (FIPS 203),
// crypto/ecdh (X25519) and crypto/sha3. No third-party dependency is added.
//
// License: the Go standard library is distributed under the BSD-style Go
// license. Audit status: Go's crypto packages are maintained and reviewed by
// the Go team and are covered by Go's FIPS 140-3 effort, but crypto/hpke has
// not undergone an independent formal audit. The X-Wing draft's Appendix A
// names cloudflare/circl's kem/xwing (BSD-3-Clause, no formal audit, Cloudflare
// production use) as a reference Go implementation. This package pins both
// implementations to the same official test vectors (vectors_test.go): the
// X-Wing specification vectors (dconnolly/draft-connolly-cfrg-xwing-kem,
// spec/test-vectors.txt — the file cloudflare/circl checksums) and the
// draft-ietf-hpke-pq vectors for our exact suite (shipped with Go 1.26 as
// crypto/hpke/testdata/hpke-pq.json, which Go's own CI runs, together with the
// full RFC 9180 vector set in crypto/hpke/testdata/rfc9180.json).
//
// ADR-048 compliance: X25519 + ML-KEM-768 only; no NIST curves.
// ADR-050 §2: never X25519-only — the published encryption key is the hybrid
// one.
//
// # Key formats
//
// PublicKey (encapsulation key, 1216 bytes) — this is the format a provider
// publishes on-chain through pallet-provider-registry's set_encryption_key
// (issue #229), stored next to the Ed25519 identity key:
//
//	ML-KEM-768 encapsulation key (1184 bytes) || X25519 public key (32 bytes)
//
// Note the order: ML-KEM first, X25519 last, per draft-connolly-cfrg-xwing-kem
// §5.1 — every implementation (Go, cloudflare/circl, BoringSSL, Apple
// CryptoKit) uses this layout. Issue #262's stage-0 description paraphrased
// the layout as "X25519 ‖ ML-KEM-768"; the specification wins (see the PR).
//
// PrivateKey (decapsulation key, 32 bytes): the X-Wing seed from which both
// component keys are derived with SHAKE256 (draft-connolly-cfrg-xwing-kem
// §5.2). It never leaves the Agent; only the PublicKey is published.
//
// # Envelope format
//
// Seal returns the concatenation of:
//
//   - the encapsulation (1120 bytes): ML-KEM-768 ciphertext (1088) || X25519
//     ephemeral public key (32), and
//   - the ChaCha20-Poly1305 ciphertext: plaintext + 16-byte tag.
//
// Open requires the same info as Seal and fails (ErrOpen) on any tampering,
// wrong key, or info mismatch.
//
// # KEM-level API
//
// Encapsulate and Decapsulate expose the raw X-Wing KEM (shared secret +
// encapsulation) for tests and tooling; the spec-envelope path is Seal/Open,
// which runs entirely inside crypto/hpke. Per FIPS 203 §7.3 (implicit
// rejection), Decapsulate does not fail on a corrupted or foreign
// encapsulation — it returns a different shared secret. Authentication comes
// from the HPKE AEAD layer: Open fails on any mismatch.
//
// The KEM-level helpers call crypto/ecdh directly and therefore require
// non-FIPS-only mode (GOFIPS140 unset); crypto/hpke's Seal/Open wrap the same
// calls in fips140.WithoutEnforcement and work in both modes.
package hybridkem
