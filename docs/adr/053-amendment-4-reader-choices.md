# ADR-053 Amendment 4: the log reader's four choices

## Status

Accepted 2026-12-21, decided by the coordinator under Florian's delegation of 2026-12-21 (a purely
technical choice; Florian answered "Oui" to the question whether the coordinator may accept purely
technical ADRs). It accepts the four recommendations below, with the precisions in "Precisions". It
authorizes the reader's implementation locally. Refs #343.

## Context

The tenant's log reader (tenantctl, on the ADR-068 object path of #488) must open sealed observation
batches from a sink. Four choices were not settled by ADR-053 or by the code:

1. The wire format of a sealed batch. `observation.proto` defined only the plaintext `ObservationBatch`.
2. The tenant's observation key. tenantctl's keystore held the wallet seed and no observation key.
3. The genesis hash the reader uses to open a batch. The HPKE `info` and the signature bind it.
4. The signer public key the reader verifies against. The batch must not be the source of it.

## Decisions

### 1. Wire format: the ADR-053 §2 sealed envelope, with the digest chain inside the plaintext

The wire carries the sealed form only: the header, the envelope (HPKE ciphertext), the digest and the
signature, as the Go `observationbatch.Sealed` already has them. No unencrypted copy of the chain link
is added to the wire, since it would prove nothing.

The chain link is a `previous_digest` field (`bytes`, 32) inside the encrypted `ObservationBatch`
plaintext, as field 8. The envelope is covered by the digest (Amendment 1), and the digest is covered by
the signature. So `previous_digest` is under the signature without any change to Amendment 1's signed
bytes.

### 2. Observation key: its own X-Wing key pair in the tenantctl keystore

A separate X-Wing key pair, generated from a fresh 32-byte seed, stored in the keystore sealed under the
same passphrase scheme as the wallet seed. It is never derived from the wallet's signing key. The public
half is published in the lease's spec (ADR-053 §3). Rotation within a lease stays open (ADR-053 open
question 4).

### 3. Genesis: the chain's genesis, read and compared with the configured one

The reader calls the chain client's `GenesisHash` and compares it with the configured genesis. A
mismatch refuses the read. This is the rule `submit` already applies, and it is the value the HPKE `info`
binds (ADR-053 §2).

### 4. Signer key: the provider's key read from the chain for the lease

The reader looks up the provider assigned to the lease on the chain and reads that provider's composite
public key from the provider registry (`Provider.public_key`, ADR-050). It never reads the key from the
batch.

**Correction (2026-12-21, found while building the reader).** `Provider.public_key` holds 32 bytes: the
Ed25519 key only. The ML-DSA-65 half of the composite key is not on chain. The composite verifier needs
1,984 bytes (32 Ed25519 plus 1,952 ML-DSA). So the chain cannot supply the signer key this choice
describes. The reader cannot verify the composite signature from chain state alone. Choosing where the
ML-DSA key comes from is open: publishing it on chain is a runtime change (spec bump, Florian's gate),
and any other source needs its own authenticated path. Until that is decided, choice 4 is not
implementable as written. Choices 1 to 3 are unaffected.

## Precisions

- `previous_digest` is the digest of the previous batch on the same stream: sha256 of that batch's header
  tail, envelope, digest and signature. It is inside the encrypted plaintext, so it is covered by the
  signature through the envelope digest.
- The first batch of a stream carries 32 zero bytes at sequence 1 only. Every later batch carries the
  digest of its predecessor.
- The Agent keeps the last digest durably. After a restart it either continues the chain from that digest,
  or opens a new stream id that says so. It never silently restarts the chain at zero.
- The chain of digests shows a gap or a reordering in the middle of a log, not a cut at the end. The
  reader reports the last verified sequence and its age, and does not claim the log is complete.

## Limits written down

- Memory is metered as the working set (usage minus reclaimable file cache), a billing rule to confirm
  by Florian. When Docker reports no cache breakdown, the sample records no RAM and logs a warning. No
  Prometheus counter is raised for it yet.

## Consequences

- Choice 1 adds one plaintext field (proto regeneration) and needs the Agent sealer to set it.
- Choice 2 adds a keystore key kind, with a migration step for existing keystores.
- Choices 3 and 4 use the chain, so the reader is tested against the chain client's fake, not a live node.
- Reading logs still depends on ADR-068 for retention (Amendment 3).
