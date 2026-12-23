# ADR-080: Validator challenges for stored objects

## Status

Proposed (2026-12-22). Settles gate G2 of ADR-055 for objects. Refs #58.

The repository owner decided one point on 2026-12-22: a day without proof is not paid (ADR-081). Whether a
failed challenge also costs part of the provider's bond is **open** (§6).

## Context

ADR-068 §7 promises no retention: only the tenant audits, one random leaf at a time, and only when they
look. The same ciphertext goes to three holders, so the audit does not prove that each node holds its own
copy. Nothing on chain says which node holds what (ADR-074 commits the manifest, not the objects), so a
validator has nothing to check against.

The chain already has: validator committees of 5 per provider and round, quorum 3, a trimmed mean, a
`Storage` score dimension, round disputes, and provider slashing. This ADR reuses them. It adds no dispute
rule and no bond rule.

## Decision

### 1. Each holder gets its own ciphertext

The tenant encrypts each of the three copies under its own key, derived from the object's data key and a
random per-copy identifier. Each copy has its own `blob_id`.

| | Same ciphertext (today) | One ciphertext per holder | Proof of replication |
|---|---|---|---|
| One operator keeps one copy for three accounts | passes | fails: the three copies differ | fails |
| Client cost | one encryption | two more encryption and hashing passes: about 0.5 s of one core for 256 MiB (estimate) | one encryption |
| Node cost | none | none | hours of CPU or GPU to seal, large proofs |
| Disk and network | 3 copies | 3 copies | 3 copies |
| Change | none | index, grant and manifest list one id per holder | new proof system and on-chain verifier |

**Choose one ciphertext per holder.** The estimate comes from `openssl speed` on the build machine
(ChaCha20-Poly1305 about 4 GB/s, SHA-256 about 1.8 GB/s), not from a run of the client. The 64 KiB
challenge tree of §2 adds one hash pass per copy, about as much again. Consequences:

- `repair` decrypts and encrypts again instead of copying. It already goes through the tenant's client and
  already needs the root.
- The index, the read grant and the bucket manifest carry `(copy id, blob_id)` per holder: a format
  version change in each.
- The S3 `ETag` is today the `blob_id` (ADR-068 §8). It must become a value that is the same for every copy.

**Objects already stored.** Until then an object has one ciphertext on its three holders. It stays
readable: the index accepts both forms. It is **never put in a commitment, so it is not challenged** until
migrated. Migration is a command the tenant runs (`object repair --reencrypt`): fetch one good copy,
decrypt it with the object's key, encrypt three times, upload, replace the index entry, then delete the old
blob from the holders. It costs one download and three uploads per object, needs the secrets root, and needs
room for both forms on a node while it runs. A published bucket is published again afterwards, and read
grants on migrated objects are issued again. New objects use one ciphertext per holder from the start.
Bucket manifests (ADR-074) stay one ciphertext on three nodes and are not challenged.

### 2. A commitment per tenant and node

`pallet-storage` gets one record per `(tenant, node)`:

```
Commitments: (tenant, node) -> { sequence, root, leaf_count, deposit, accepted_at }
```

- `root` is a Merkle sum tree over the blobs the node holds for this tenant, sorted by `blob_id`. Each
  entry is the blob's **challenge root** (RFC 6962 over 64 KiB leaves) and its leaf count. Inner nodes
  commit to the leaf counts, so a path proves which global index a leaf has.
- The tenant proposes; the node checks the root against its own disk and accepts. **Without the node's
  acceptance there is no commitment**: a tenant cannot commit data the node never received and have it
  punished.
- A replaced commitment stays in force until the end of the current challenge window. The node keeps
  removed blobs until then.
- Either side may end it. The record holds the usual refundable deposit (ADR-046 §3).

One record hides the number and size of objects. It does publish, permanently, which tenant uses which
node and how much.

### 3. When a node is challenged

A window is 3 consecutive rounds (`window = round / 3`). A node is challenged in a window when
`H(node, window, seed of its first round) mod 12 == 0`. Three consecutive rounds keep the existing breach rule of ADR-036 usable, should the penalty of §6 be
adopted. On average: 8 windows a day, 15 minutes each.

In other rounds the validator scores `Storage` as it does today. In a window, for a node with a
commitment, the blob challenge replaces the synthetic `SolveChallenge`.

### 4. The challenge

Each committee validator, once the round's first block is **finalized**, picks a fresh random `nonce` and
asks for `n = max(16, number of the node's commitments)` leaves, split evenly across the node's non-empty
commitments (ordered by tenant), so that **every tenant is sampled by every validator**. The `j`-th leaf goes
to commitment `c = j mod commitments`, at:

```
index_j = H("openinfra-storage-challenge-v1" | genesis | round seed | node | validator | nonce | j)
          mod (leaf count of commitment c)
```

- The chain seed alone is public at the start of the round, so the node would know the leaves before being
  asked. The validator's nonce closes that. A validator choosing its nonce cannot harm a node that holds
  everything.
- The node answers each leaf's bytes, its path in the blob tree and the path of the blob in the commitment.
- **Deadline: 10 seconds** for each 16 leaves (1 MiB).
- **Score: 10000 if all verify in time, else 0.** A fraction score would be useless: the breach
  threshold is 5000, so a node holding 60 % of its data would never breach.
- The evidence hash is over the transcript: nonce, validator, answers.
- When `close_round` closes a `Storage` round of a challenge window for a node with a commitment, with at
  least 4 submissions, the chain records the round as **passed** (score 5000 or more) or **failed** for that
  node and day (`block / 28800`, about 24 hours). An upheld dispute removes the failure. These records are what ADR-081 pays on.

### 5. How the two find each other: the node calls the validator

No provider address goes on chain (ADR-045 §4), and a challenge that asks the dashboard where a node is
stops when the Control Plane does. So the connection goes the other way.

- A validator records one **public service address** (a host name and port, at most 128 bytes) with its
  registration. It is the same kind of locator as a mailbox's: a public service, never a person's or a home
  address, and non-public addresses are refused (#302).
- At the start of each round of its window, the node computes its committee from the chain and opens a
  connection to each of those validators. The validator sends its challenge down that connection.
- Both sides prove who they are over TLS. The node uses its identity key, which the validator checks
  against the finalized provider registry. The validator presents a TLS key with a statement signed by its
  account key (`openinfra-validator-tls-v1`, genesis, TLS key, expiry), which the node checks against its
  committee.
- A node that has not connected 60 seconds after the round's first block is finalized scores 0 with that
  validator.

This needs no Control Plane, no address for the node, and no open port on the node for validators, so a node
behind NAT can be challenged. It needs one new bounded field in the validator registry and a listener on
validators.

| Also considered | Why not |
|---|---|
| The mesh (ADR-065) | It joins the leases of one tenant; a validator has no lease. It would need a second kind of network |
| The node's address on chain | Forbidden by ADR-045 §4: it publishes home addresses for good |
| The node's address sent encrypted through mailboxes, as mesh peers do | Validators would need encryption keys and depend on a mailbox, for no gain |

### 6. What a failure costs

Decided:

- **The day is not paid** (ADR-081).
- The round's `Storage` score is the trimmed mean: it falls under 5000 when at least 3 validators fail. It
  lowers the provider's reputation, which the scheduler reads for compute too.
- The provider disputes a round with `dispute_round`, under the existing rule (bond of 100, returned if no
  ruling comes in time; this is in the queued runtime stack, not yet on main).

**Open: a penalty on the bond.** The existing slashing rule would apply to these rounds as it stands: three
rounds in a row under 5000 with at least 4 submissions, then anyone calls `record_breach`, and after the
1 day appeal window 150 of the node's bond (minimum 1000) is burned, at most about once a day. It would not
repay the tenant. The owner has not accepted this for stored data. **Until they do, a challenge window round
must not count toward a breach**: `record_breach` refuses it. `Storage` rounds outside the windows keep the
rule they have today (ADR-036).

### 7. Maintenance

There is no maintenance state.

- A node that is off during a challenge window is not paid for that day.
- A node that is off for three rounds in a row (10 to 15 minutes) can already be slashed for the
  `Availability` score (ADR-036), with or without storage. If the penalty of §6 is adopted, the same applies
  to a challenge window.
- A stop shorter than one round (5 minutes) touches at most two rounds, so it cannot make three.
- A node can appeal a slash within the day (`appeal_slash`) and give its reason. No rule makes governance
  accept it.
- A declared pause would have to cover `Availability` as well as `Storage`. That changes ADR-036 and is not
  proposed here.

### 8. Cost

No new extrinsic per round: validators already submit evidence each round. On chain, one transaction from
each side per change of commitment, and one small record per node and day. Off chain, a challenged node
with up to 16 tenants sends 5 MiB per round, about 120 MiB a day, whatever it stores; beyond 16 tenants,
320 KiB more per round and tenant.

## What this proves, and what it does not

It shows that, at sampled moments, the node could produce random parts of **its own** ciphertext quickly.

It does not show:

- **That the data is on the node's disk.** A node can keep it elsewhere and fetch on demand. No deadline
  that honest home connections can meet tells a local read from a fast fetch.
- **That the three copies are on three disks, sites or operators.** One operator can hold all three on one
  disk, as three different files.
- **Anything about tomorrow**, or between two windows.
- **Small losses, and losses of one tenant among many.** A node with `T` tenants gets `16 / T` leaves per
  validator for each (at least one). A tenant's data lost entirely is always caught. A part of it lost is
  caught less often the more tenants share the node. Chance that lost data fails a window, for **one tenant
  on the node** (16 leaves per validator), with 5 validators answering (4 in brackets):

| Share of data lost | In one window | Over one day (8 windows) |
|---|---|---|
| 1 % | about 0 | about 0 |
| 2 % | 0.2 % (0) | 2 % (0.2 %) |
| 5 % | 23 % (7 %) | 87 % (43 %) |
| 10 % | 86 % (60 %) | about 100 % |
| 25 % and more | about 100 % | about 100 % |

With more tenants on the node, a partial loss is caught less often: with 4 tenants, a tenant missing 10 %
fails about 1 window in 100; with 16 tenants, a tenant missing half fails about 1 window in 8. The tenant's
`repair`, which reads every copy in full, stays the only way to find a small loss.

## Threat model

| Threat | Mitigation | Residual |
|---|---|---|
| One copy sold three times | One ciphertext per holder | Same operator, same disk |
| Node computes the leaves ahead | Validator nonce | A colluding validator sends it early |
| Block author steers the seed | Needs author and node together; the nonce limits its use | ADR-047 §2 residual |
| Validator reports a false failure | Trimmed mean: 3 of 5 must fail; the provider disputes | One such round costs the day's pay, and an absent answer cannot be proved to a third party |
| Tenant commits junk so that a node fails | The node must accept the root | None known |
| Validators collect ciphertext | 64 KiB samples of AEAD ciphertext; no key on any path | Sizes and access by validators |
| Offline node | Scored 0; the day is not paid | No planned-maintenance state (§7) |
| Strangers connect to a validator's listener | Only a key the registry lists, for a node assigned to it, gets past TLS | Floods before TLS ends, as on any public port |

## Open points

1. **Penalty on the bond** for failed challenges (§6). Owner's decision.
2. If there is one: should the bond grow with the bytes a node commits? A flat 150 is little for a large
   node. That would be a new bond rule.

## Tests required

- a node missing one blob fails a window; a whole node passes;
- another holder's ciphertext does not verify;
- a wrong index, path or leaf count is refused; a late answer scores 0;
- a validator not assigned in the round is refused by the node, and the reverse;
- with the Control Plane stopped, a window runs from connection to closed round;
- an object in the old form is never committed; migration leaves it readable at every step;
- no acceptance, no challenge; a replaced commitment is challenged until the window ends;
- a failed round marks the node's day, and an upheld dispute clears it;
- a challenge window round cannot be used in `record_breach` while §6 is open;
- every non-empty commitment is sampled by every validator.

## Alternatives rejected

- **Tenant audits only.** A tenant who does not look learns nothing, and nobody else can punish.
- **One on-chain record per object.** It publishes the number and size of objects and costs a transaction
  each.
- **Answering on chain.** A megabyte per challenge does not fit in a block budget.
