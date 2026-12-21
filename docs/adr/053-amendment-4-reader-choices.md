# ADR-053 Amendment 4: the log reader's four choices

## Status

Accepted 2026-12-21, decided by the coordinator under Florian's delegation of 2026-12-21 (a purely
technical choice; Florian answered "Oui" to the question whether the coordinator may accept purely
technical ADRs). Accepts all four recommendations below, with the two precisions in "Precisions".
This acceptance authorizes the reader's implementation locally only. Refs #343.

## Context

The tenant's log reader (tenantctl, on the ADR-068 object path of #488) must open sealed observation
batches from a sink. Four choices are not settled by ADR-053 or by the code:

1. The wire format of a sealed batch as stored or delivered. `observation.proto` defines only the
   plaintext `ObservationBatch`. The sealed form is the Go `observationbatch.Sealed` struct (header,
   envelope, digest, signature), which has no encoding.
2. The tenant's observation key. tenantctl's keystore holds the wallet seed (sealed under a passphrase)
   and no observation key.
3. The genesis hash the reader uses to open a batch. The HPKE `info` and the signature bind it (ADR-053
   §2 and Amendment 1).
4. The signer public key the reader verifies against. The batch must not be the source of it.

## Decisions proposed

### 1. Wire format: a versioned Protobuf wrapper around the sealed batch

Recommendation: add a `SealedBatch` message to `observation.proto` with these fields:

- `version` (uint32, must be 1; a reader refuses any other value, as `ObservationBatch` already does).
- `lease_id` (uint64), `stream`, `first_sequence`, `last_sequence`, which repeat the signed header so
  a reader can route a batch before opening it.
- `previous_digest` (bytes, 32): the digest of the previous batch on the same lease and stream, or 32
  zero bytes for the first.
- `envelope`, `digest`, `signature` (bytes), as in `Sealed`.

Reason for `previous_digest`: sequence numbers and signed gap records already show drops (ADR-053 threat
model). A digest chain also shows a batch that was reordered or replaced by an older one, which the
single-batch signature does not. The reader checks the chain on each batch it opens and reports a break
as a gap, not as silent data.

Cost: 32 bytes per batch. The header fields are repeated, so the wrapper is verified against the
signed header and any mismatch is refused.

### 2. Observation key: its own X-Wing key pair in the tenantctl keystore

Recommendation: a separate X-Wing key pair, generated from a fresh 32-byte seed (the `hybridkem.NewPrivateKey`
seed form), stored in the keystore sealed under the same passphrase scheme as the wallet seed. The seed
is never derived from the wallet's signing key.

Reason: the wallet key signs and can move funds. Deriving the observation key from it would let a leak
of one expose the other, and would tie rotation of one to the other. A separate seed keeps both
independent and lets the observation key rotate without touching the wallet.

The public half is published in the lease's spec (ADR-053 §3), so the Agent can seal to it. Rotation
within a lease stays open (ADR-053 open question 4).

### 3. Genesis: the chain's genesis, read and compared with the configured one

Recommendation: the reader calls the chain client's `GenesisHash` and compares it with the genesis in
the tenant's configuration. A mismatch refuses the read. This is the same rule `submit` already applies
(`control-plane/cmd/tenantctl/main.go`, the step that reads the genesis, with the comment that the
signature binds it).

Reason: the genesis is what the HPKE `info` binds (ADR-053 §2). A reader that takes genesis from the
batch would accept a batch from a different chain. Reading it from the chain, and comparing with the
configured value, makes a wrong or forged chain visible.

### 4. Signer key: the provider's key read from the chain for the lease

Recommendation: the reader looks up the provider assigned to the lease on the chain, and reads that
provider's Ed25519 and ML-DSA-65 composite public key from the provider registry (`Provider.public_key`,
ADR-050 composite key). It never reads the key from the batch.

Reason: a key carried in the batch is signed by whoever wrote the batch, so it proves nothing. The chain
is the only source the tenant can trust for which provider holds a lease.

To check before building: the current tenantctl chain client has no provider-key read. `SubmitVerifiedProof`
takes the key as an argument from its caller, so the read is new code and needs its own test.

## Precisions

- `previous_digest` covers the whole previous signed batch: its header and its sealed bytes. It is itself
  under the batch's signature. The fields repeated outside the header in `SealedBatch` are hints only; a
  mismatch with the signed header is refused.
- The chain of digests shows a gap or a reordering in the middle of a log, not a cut at the end. The
  reader therefore reports the last verified sequence and its age, and does not claim the log is complete.

## Limits written down

- Memory is metered as the working set (usage minus reclaimable file cache), a billing rule to confirm
  by Florian. When Docker reports no cache breakdown, the sample records no RAM and logs a warning. No
  Prometheus counter is raised for it yet.

## Consequences

- Choices 1 and 2 touch the proto (a new message, so `make proto` and the committed generated code) and
  the keystore format (a new key kind, with a migration step for existing keystores).
- Choices 3 and 4 use the chain, so the reader is tested against the chain client's fake, not a live node.
- Reading logs still depends on ADR-068 for retention (Amendment 3).

## Open for the coordinator

- Whether `previous_digest` ships in version 1 or is deferred to version 2 (recommended: version 1, since
  it is cheap and is the only check on order).
- Whether the observation key rotates on a schedule or only on request (not decided here).
