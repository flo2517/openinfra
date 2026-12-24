# ADR-045 Amendment 9, slice A3: wire formats

Status: proposed for security's review. Three formats change together. Every version number is inside the signed bytes, and a
reader refuses an unknown version with a message that tells the operator to update the Agent. No Agent can choose the old format
once it has the new one.

## 1. Provider key statement, version 2

Signed with the composite key (Ed25519 plus ML-DSA-65). Context: `openinfra/provider-key-statement/v2`.

    body = format_version u32 (= 2)
         || chain_genesis [32]
         || account [32]          chain account; provider id = sha256(account)
         || rotations u64         Keys.Rotations the key is in force at
         || ed25519 [32]          key in force
         || mldsa [fixed length for Composite65]
    signature = composite signature over (Context || body)

Reader rules:
- version 1 is refused for any replacement of a composite key.
- the ed25519 key must equal the chain's present key for the account at the finalized head read for it, and rotations must equal
  the chain's counter at that head. Either mismatch refuses the statement.
- the signature must verify under both halves.

## 2. Endpoint record, format version 2

Domain: `openinfra-endpoint-record-v2\0` (v1 keeps its own domain, so the two never verify as each other).

    body = format_version u32 (= 2)
         || chain_genesis [32]
         || account [32]
         || provider_public_key [32]    key in force
         || rotations u64
         || signed_at u64
         || endpoint_len u32 || endpoint (printable ASCII, 1..=256)
         || ingress_kbps u64 || egress_kbps u64
         || key_pin [32]
    wire = body || signature [64]   (Ed25519 by provider_public_key, over domain || body)

Reader rules:
- provider_public_key and rotations must equal the chain's key in force and counter for the account at the finalized head.
- sha256(account) must equal the provider id the record is filed under.
- a v1 record is refused for every account, with the update message. There is no switch date: no public network exists yet, so
  no Agent outside this release needs the old format, and a second accepted format would leave a way back to the old one.
- a v1 record already stored is not trusted after the upgrade. The Agent republishes its record in version 2 by itself at start.

Readers to change in the same change:
- Go: internal/endpointrecord/record.go, internal/networkvalidator/records.go, internal/mailbox/endpointrecords.go.
- Rust: agent-core/src/endpoint_record.rs (format), endpoint_publisher.rs, lease_record_publisher.rs, agent-cli/src/endpoint_publish.rs,
  agent-cli/src/main.rs, agent-storage/src/attend.rs. agent-executor/src/vm/image.rs is checked, not expected to change.
- Gateway, mesh and tenantctl: no Go reader of this record was found in control-plane. Mesh reads through the mailbox. To confirm before merge.

## 3. Join, protocol version 2

BeginJoinRequest gains (new field numbers, to be assigned in protocol/proto):
- account: bytes, 32. The chain account the Agent joins as.
- rotations: uint64. The counter of the key the Agent holds.
- join_version: uint32 (= 2).

The challenge signature and the composite signature cover:

    "openinfra-join-v2\0" || challenge_nonce || account || public_key || rotations || join_version

Refusals (applied in BeginJoin, and again in CompleteJoin's transaction):
- public_key must equal the key in force of the account at the finalized head. A retired key, the account key of a rotated
  identity, and a key of another identity are refused.
- rotations must equal the chain's counter at that head.
- a join for an account whose composite key is pending completes it (the composite column is empty, so nothing is replaced).
  A join cannot replace a registered composite key. Only statement version 2 replaces one.
- every refusal is a FailedPrecondition with a message that names the cause. A 23505 from the database is answered as a clear refusal,
  never as an internal error.

Join version 1 (or no join_version) is refused for every account, with the message "update the Agent to join version 2". The
Agent and the Control Plane ship together, so no outside Agent needs the old format. Accepting a provider with no composite key
yet (ADR-050) is unchanged: this section changes only the message formats.

## 4. Test vectors

One committed file, read by the Go tests and by the Rust tests: `control-plane/testdata/a3-formats.json`. Each vector carries
the field values in hex, the expected body bytes, and the expected signed message bytes. Negative vectors cover: statement v1 used
for a replacement, an unknown version, a counter mismatch, an account mismatch, a v1 endpoint record for a rotated account, and a
join with a retired key. Both sides must produce the same bytes for every positive vector.
