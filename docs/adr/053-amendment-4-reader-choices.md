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

**Correction and final form (2026-12-21).** `Provider.public_key` holds 32 bytes: the Ed25519 key only.
The ML-DSA-65 half is not on chain, and the composite verifier needs 1,984 bytes (32 Ed25519 plus 1,952
ML-DSA). So the reader cannot take the composite key from chain state. The accepted form, which needs no
runtime change, is a provider key statement:

- The provider publishes a statement: its genesis, its Ed25519 key, its ML-DSA-65 key, and a signature by
  the composite key over the genesis and the two keys, under the context `openinfra/provider-key-statement/v1`.
  The composite signature format is the one `compositesig` and the join already use (`internal/providerkey`).
  The statement travels with the batches or as a file.
- The reader checks the statement's genesis against the chain's genesis, and its Ed25519 key against
  `Providers[provider].public_key` on the chain for the lease. It then verifies the statement's composite
  signature, which covers both halves, and uses the composite key from it. Every batch must verify under
  that key, always, under both halves.
- The reader pins the composite key on first use, in its own file (`CheckPin`). A later, different key is
  refused with an explanation, and accepted only with an explicit flag (`--accept-changed-key`).

**Limit, stated.** On first contact, trust in the ML-DSA key rests on the Ed25519 key alone: the statement
is checked against the chain, but the chain holds no ML-DSA key to compare with. The pin protects what
follows first contact, not the first contact itself. Putting the ML-DSA key on chain (option A) remains the
target. It belongs to ADR-050's on-chain stage and key rotation, and goes to Florian as its own question.

Choices 1 to 3 are unaffected.

**One format, and why it is not Protobuf.** The sealed form has a single encoding: the fixed layout
below. No Protobuf message carries a sealed batch. The earlier draft's `SealedBatch` message is withdrawn.
Reason: the reader parses a sealed batch before it has checked anything, so the parser must be small,
bounded and fixed-length, and the bytes it reads are only authenticated afterwards by the signature and
digest. A second Protobuf schema would add a second untrusted parser and a second format to keep in
step, for no gain: the plaintext inside the envelope is the only Protobuf, and it is already covered.

**Where sealed batches are stored (part of choice 1).** In the tenant's object store (ADR-068), one object
per batch, named `observation/<lease>/<stream>/<first sequence, 20 digits>.sealed`. The name's lexical
order is the sequence order. The reader lists that prefix and fetches it with the object store's client.

**Sealed form on disk (part of choice 1).** A sealed batch is stored as a fixed little-endian layout
(`observationbatch.MarshalSealed`): magic `OISB`, version 1, lease, stream, first and last sequence,
envelope with a 32-bit length, digest, and signature with a 32-bit length. The reader refuses any other
version, any overrun, and trailing bytes, and bounds the envelope and signature sizes.

## Precisions

- `previous_digest` is the digest of the previous batch on the same stream: sha256 of that batch's header
  tail, envelope, digest and signature. It is inside the encrypted plaintext, so it is covered by the
  signature through the envelope digest.
- The first batch of a stream carries 32 zero bytes, and it starts at sequence 0 only. Every later batch carries the
  digest of its predecessor.
- The Agent keeps the last digest durably. After a restart it either continues the chain from that digest,
  or opens a new stream id that says so. It never silently restarts the chain at zero.
- The chain of digests shows a gap or a reordering in the middle of a log, not a cut at the end. The
  reader reports the last verified sequence and its age, and does not claim the log is complete.
- Shutdown never waits on a store beyond bounded attempts, so a dead store cannot hang the Agent's exit.
  A batch that was attempted stays in its pending file, and the next start puts it. The Agent records
  the last sequence it was offered in a marker beside the chain state. On the next start, every sequence
  up to that marker that is not recorded is declared as one gap in the first batch. Its record count is
  exact; its byte count is zero, because the bytes are unknown. Nothing is silent.
- Sequences offered after the last clean shutdown are covered only if the producer keeps numbering the
  stream after a crash. The first record after a restart then declares the jump. If no record arrives,
  the stream is marked open, and the reader reports it as ending without a closing record. It never shows
  such a stream as complete.

## Limits written down

- The provider seals and numbers the records itself. The chain proves that the store and the reader did
  not change a batch after it was sealed. It does not prove that the provider recorded everything.
- Until the reader remembers the last verified sequence and link per lease and stream, a later read cannot
  tell that a stream was shortened or sealed again.
- The key statement has no date or counter. An old statement stays valid while the Ed25519 key on chain is
  the same. This is harmless unless both halves of the composite key are lost together.
- Memory is metered as the working set (usage minus reclaimable file cache), a billing rule to confirm
  by Florian. When Docker reports no cache breakdown, the sample records no RAM and logs a warning. No
  Prometheus counter is raised for it yet.

## Consequences

- Choice 1 adds one plaintext field (proto regeneration) and needs the Agent sealer to set it.
- Choice 2 adds a keystore key kind, with a migration step for existing keystores.
- Choices 3 and 4 use the chain, so the reader is tested against the chain client's fake, not a live node.
- Reading logs still depends on ADR-068 for retention (Amendment 3).
- The Agent's pipeline is wired off by default (`observation.enabled = false`). Startup refuses to enable
  it until a store backend exists. The Go reader does not yet read the open-stream marker: it still needs
  to report a stream that ends without a closing record.
