# ADR-045 Amendment 9, slice A3: wire formats

Status: accepted by the coordinator for coding, after security's text review. Three formats change together: the provider key
statement, the endpoint record and the join. Each carries a version inside the signed bytes. A reader refuses any other version with
a message that tells the operator to update the Agent. No Agent can choose an older format once it has the new one.

What is implemented in this part:
- Join, protocol version 2 (section 3), with the certificate record and its counter (section 4).
- The Control Plane refuses a provider's certificate whose counter is not the provider's current counter, and a certificate that
  is not on record for its provider.
- The Agent's chain reads for the join: genesis, key in force and counter, from its own chain.

What is not implemented yet, and comes in the next parts: the provider key statement, version 2 (section 1), and the endpoint
record, version 2 (section 2). Until then both are read in the versions they have today. Section 5 covers the join only.

## 0. Rules that hold for all three

- Only the chain sets the rotation counter. The Agent reads the key and the counter at the finalized head for its own account, checks
  that the present key is its own, and refuses to sign otherwise. It never takes the counter from its own disk alone, and never
  counts it up by itself.
- A restored disk with an old key is refused: the chain says the key is replaced, and the Agent stops and says so. A restored disk
  with the current key and an old counter is harmless, because the chain's value is used.
- Every Agent reads its key and counter at the finalized head of its own chain, once for each join attempt, and signs the genesis
  of that chain. In chain mode off it opens that connection for the join only, as the bond step does. The Control Plane's answer
  is never a source of the genesis, the key or the counter, and the join response carries no counter.
- Accounts are the identity. Provider id = sha256(account). The key in force is the account's present key on the chain.
- Records and statements have a finite life. An endpoint record expires one day after it is signed.

## 1. Provider key statement, version 2 (not implemented yet)

Signed with the composite key (Ed25519 plus ML-DSA-65). Context: `openinfra/provider-key-statement/v2`.

    body = format_version u32 (= 2)
         || chain_genesis [32]
         || account [32]
         || rotations u64          Keys.Rotations the key is in force at
         || ed25519 [32]           key in force
         || mldsa [fixed length for Composite65]
    signature = composite signature over (Context || body)

Reader rules:
- version 1 is refused everywhere, with the update message. No public network exists, so no outside Agent needs it.
- the ed25519 key must equal the chain's present key for the account, and rotations must equal the chain's counter, both at the
  finalized head read for the statement. Either mismatch refuses it.
- the signature must verify under both halves.
- a statement replaces a composite key only while the account is pending. That happens once per counter, and the first statement
  taken is final until the next rotation.
- the version 2 length is 44 bytes longer than version 1 (version 4, account 32, counter 8). Every reader fixes its length from
  the same finalized head as the key.

Readers of the statement, all updated in the same change:
- control-plane: challengeframe/statement.go (StatementLen), ingressrelay/statement.go, gateway/statement.go, and tenantctl/logs.go
  with its pin file. A rotation changes the pinned key, so the message must say that the key was rotated and at which counter, and
  still ask the operator.
- provider-agent: agent-core/src/provider_key_statement.rs, agent-chain/src/challenge_answer.rs, and the provider-key-statement command.

## 2. Endpoint record, format version 2 (not implemented yet)

Domain: `openinfra-endpoint-record-v2\0`. Version 1 keeps its own domain, so the two never verify as each other.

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
- version 1 is refused everywhere, with the update message. A version 1 record already stored is not trusted after the upgrade. The
  Agent republishes its record in version 2 by itself at start.
- ordering and filing: records are filed by account, not by key. The newest record is the greatest by (rotations, signed_at), so a
  record signed with a replaced key cannot be newer than the current one.
- a stored record is checked against the present key again when it is served or used, not only when it is stored, because a cache
  can hold a record for hours.

Readers to change in the same change:
- Go: internal/endpointrecord/record.go, internal/networkvalidator/records.go, internal/mailbox/endpointrecords.go.
- Rust: agent-core/src/endpoint_record.rs (format), endpoint_publisher.rs, lease_record_publisher.rs, agent-cli/src/endpoint_publish.rs,
  agent-cli/src/main.rs, agent-storage/src/attend.rs. agent-executor/src/vm/image.rs is checked, not expected to change.
- No Go reader of this record was found in gateway, mesh or tenantctl. Mesh reads through the mailbox. Confirmed again before merge.

## 3. Join, protocol version 2

BeginJoinRequest gains (new field numbers, assigned in protocol/proto): account (bytes, 32), rotations (uint64), join_version (uint32, = 2).

The signed message, in this order, for both the challenge signature and the composite signature:

    domain = "openinfra-join-v2\0"
    message = domain
           || chain_genesis [32]
           || challenge_nonce [32]
           || account [32]
           || public_key [32]                 key in force
           || rotations u64
           || join_version u32
           || sha256(composite_public_key, or empty when none) [32]
           || tls_public_key [32]             zeros when none
           || sha256(agent_endpoint) [32]

Including the genesis means a join signed for one chain cannot be replayed on another. Including the endpoint and the TLS key means
they cannot be changed in transit without breaking the signature.

Where the chain is read, and what is checked:
- BeginJoin makes no chain read. It checks lengths, the join version, and the stored state only. It is a cheap early refusal. Anyone
  may send a BeginJoin, so it must not cause a chain read.
- CompleteJoin verifies both signatures first. Then it makes one read of the finalized head, through the shared, limited reader. Then
  it runs the transaction, which locks the provider row and stores the key, the counter, the block and the composite key by the same
  rules as the store's Apply. No RPC is made while the transaction is open.
- public_key must equal the key in force of the account at that head. A retired key, the account key of a rotated identity, and a key
  of another identity are refused.
- rotations must equal the chain's counter at that head.
- a join for a pending account completes it. A pending account that joins without a composite key is refused, so it cannot fall back
  to Ed25519 alone. A join never replaces a composite key that is already registered and not pending.
- every refusal is a FailedPrecondition with a message that names its cause. A unique-key violation from the database is answered as a
  clear refusal, never as an internal error.
- join_version 1, or none, is refused everywhere, with the message "update the Agent to join version 2".

## 4. Certificates

The Control Plane stores, in its database, the provider and the rotation counter each client certificate was issued under, next to the
certificate's serial number. On every RPC that presents a certificate, the certificate must be on record for its provider, and its
counter must equal the provider's current counter. A counter that differs in either direction is refused on every RPC, including the
certificate-only ones.

A certificate issued before this migration has no record. It is refused with the message that the Agent must join again, so the Agent
must join again by hand until the automatic rejoin is in place (section 6).

## 5. Test vectors

One committed file, read by the Go tests: `control-plane/testdata/a3-formats.json`. For now it holds the join's positive vectors only:
each carries the field values in hex, the expected body bytes, and the expected signed message bytes. Both sides must produce the same
bytes for every positive vector. Vectors for the statement and the endpoint record, and the negative vectors (a version 1 statement,
record or join, an unknown version, a counter mismatch, an account mismatch, a join with a retired key, a pending account joining
without a composite key, a join for another chain, a record filed under a key rather than an account), come with their parts.

## 6. Upgrading an Agent that is not updated

An Agent that runs the version before this change cannot join the new Control Plane's certificates by itself yet. Its certificate has no
record, so it is refused. Upgrade in this order:

1. Update every Control Plane (and every portal that issues certificates) first. An old one issues certificates without a record.
2. For each Provider Agent, one at a time: stop the Agent, update it, run `join` once, then start it again. `join` stores the new
   certificate; the Agent's identity and its own config are kept.
3. Check that the Agent heartbeats again before you go on to the next one.

Rolling back and applying the migration again has the same effect as a Control Plane that was never updated: every certificate must be
joined again.
