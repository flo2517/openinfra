# ADR-083: Encrypted copies of each provider's event log (issue #799)

Status: Proposed, 2026-12-23. Written at the coordinator's request, as a docs-only PR. It changes no code and
no runtime. Refs #799 (the Agent's history cannot be read elsewhere while its Control Plane is down).

Florian approved the principle on 23 December (after v3.0): each provider's event log is copied, encrypted,
to several providers, with only its fingerprint on chain. This ADR chooses the mechanism. Items that touch money
or the security posture are listed in the last section, for the repository owner.

## Context

ADR-039 gives each provider a signed event log: one hash-chained sequence per subject (§2), with each entry
signed by the provider (§3). Today the log lives only on the provider's disk. When the Control Plane is down, a
tenant or a validator cannot read the Agent's detailed history from anywhere else. The v3.0 limits list names
this as a known gap.

Three pieces already exist and can carry the copies:

- The object storage of ADR-068: a blob is sealed with ChaCha20-Poly1305 per 1 MiB chunk, its `blob_id` is a
  Merkle root (RFC 6962), and the data key is wrapped with HPKE X-Wing. Each blob is stored on `r = 3` nodes of
  distinct accounts, and a put succeeds at `w = 2` (ADR-068 §4 and §6).
- The replicated manifest and on-chain pointer of ADR-074: a monotonic sequence number and a root hash on chain,
  the pointer signed by the key of the account it belongs to.
- Possession challenges of ADR-080: a storage node that drops a copy can be challenged and is caught.

What is missing: a way to bind the copies to the log's own hash chain, a set of readers who can open them without
the Control Plane, and a rule for a provider that will not copy.

## Decision

### 1. What is copied

- Each provider copies its log per subject, using the subject chain of ADR-039 §2 unchanged. A segment is a run of
  consecutive entries of one subject, of at most 256 entries, or the entries written in the last ten minutes,
  whichever comes first.
- Each segment is sealed as an ADR-068 object: a fresh 256-bit data key per segment, the same chunking and AEAD.
  The plaintext is the canonical encoding of the entries, in sequence order.

### 2. Who can open a segment

- The data key is wrapped once per recipient with HPKE X-Wing (the ADR-068 wrap, with its own `info` string). The
  recipients of a segment are:
  - the tenant of the lease the subject names, for that subject's segment only;
  - the validators, who score the provider from its entries (ADR-043).
- The provider's own key is a recipient too, so it can re-read its copies after losing its disk.
- A tenant's key is the root of ADR-051 §2. A provider's key is on chain (`set_encryption_key`, ADR-045 §3 and §6).
  **Open:** a tenant's X-Wing public key is not on chain today. Either the tenant publishes it with its lease, or
  the tenant reads its own segments with its root only. This is question 1 below.

### 3. Where the copies go

- Storage nodes of ADR-068, `r = 3` on distinct accounts, `w = 2` to succeed. The provider does not count itself
  as one of the three.
- The provider writes its copies with its own storage key, as an ordinary storage tenant. A node takes a write
  only from a key it lists (ADR-068), so each node must list the provider's key. No write grant is needed: a grant
  is given by the owner of a storage space to a writer (ADR-068 Amendment 2), and here the owner and the writer are
  the same party. Amendment 2 is a Proposed draft on the `claude/storage-write-grant` branch, not on main, and it
  covers an Agent writing a tenant's logs, which is a different case. **Open:** how a provider's key comes to be
  listed on the nodes of other providers, which is part of question 4.
- Storage is paid per node under ADR-081. Who pays for the copies is question 4 below.

### 4. The fingerprint on chain

- A provider posts one signed record per interval: a root over the pairs `(subject, last sequence, last entry hash)`
  of every subject it changed, with its own monotonic sequence number, the way ADR-074 posts a bucket pointer.
- **A pointer is posted only after the copies reached `w = 2`.** A provider that will not copy therefore cannot
  move its pointer. The chain shows a stalled sequence, and nothing is claimed that no copy supports.
- The interval is a parameter. This ADR proposes one record per provider per hour, which bounds the cost to 24
  records per provider per day.

### 5. How a reader works with the Control Plane down

1. The reader takes the provider's latest pointer from the finalized chain, and checks the provider's signature.
2. It fetches the segments named by the pointer from the storage nodes, and checks each blob's `blob_id` (ADR-068 §4)
   and each entry's hash.
3. It opens the segments it is a recipient of, with its own key, and checks that the entries link to the pointer's
   sequence and hash.
4. A reader that finds a segment missing, or a segment that does not link, reports it. It does not guess the gap.

### 6. A provider that refuses to copy

- Nothing forces a copy. What the rule above guarantees is that a refusal is visible: the provider's pointer does
  not move, and readers see the log stop at the last pointer that has copies.
- Validators can challenge copies under ADR-080, and a provider whose copies fail is caught the same way as any
  storage node.
- What a refusal costs the provider (a score, a bond penalty, nothing) is question 3 below. It is a money rule.

### 7. Erasure

- Destroying a tenant's wrapped key for a segment makes that segment unreadable to the tenant. As in ADR-068 §5, the
  ciphertext may remain on the nodes. Validators keep their wrapped keys, so erasure for a tenant does not erase
  the validators' copy.

## Consequences

- The Agent's history becomes readable by its tenants and validators with the Control Plane down, provided at
  least `w = 2` copies hold.
- A cost is added per provider per interval: one signed pointer, plus storage for the copies.
- Validators hold keys to every tenant's entries of the provider. That widens what a validator can read, which is a
  security posture change (question 2).
- The pointer rule means a provider cannot claim a history it has not copied, which costs honest providers a copy
  round trip per interval.

## Tests required

- A segment sealed here opens with the tenant's key, the validator's key and the provider's key, and with no other key.
- A pointer is refused by a reader unless its sequence and hash link to the copies it names.
- A put that reaches one node out of three does not move the pointer.
- A tampered chunk, a reordered segment and a segment that does not link to the pointer are each refused.
- Erasure of one tenant's wrapped key leaves the other recipients able to open the segment.
- A reader with the Control Plane stopped reads the latest pointer and its segments end to end (suite to be
  named when the mechanism is built; not part of this ADR).

## Alternatives rejected

- **Keep the log on the provider only.** That is the v3.0 limit.
- **One central witness holds every log.** It makes one operator a point of trust and of failure.
- **Put the entries themselves on chain.** Too large, and on chain data cannot be erased (ADR-012 §3).
- **Encrypt to the provider's own key only.** Then no one else can read the copies, which defeats the purpose.

## Open questions

1. Tenant key on chain: should a tenant publish its X-Wing public key with its lease so validators and the Agent
   can seal to it, or should only the tenant read its own segments? Recommendation: the tenant publishes it with
   the lease. This is a privacy and key-custody choice.
2. Validators as readers: is it acceptable that validators can read every tenant's entries for a provider, or should
   validators read only the subjects they score? Recommendation: validators read only what they score, if the scoring
   rule allows it. This is a security posture decision.
3. Refusal: what does a provider lose when its pointer stalls? Recommendation: no bond penalty from this ADR alone;
   a stalled pointer lowers its availability score. This is a money rule.
4. Who pays the copies and the pointer records? Recommendation: the provider pays, from its own storage budget under
   ADR-081, and the fee per pointer is set under ADR-046. This is a money rule.
5. Interval: one pointer per hour, or per ten minutes? Recommendation: hourly, from the cost in question 4.

## Verification

This ADR is a design. Nothing in it is implemented or measured. The costs are estimates from the record sizes in
ADR-074 and ADR-068, and must be measured before a decision on question 4.
