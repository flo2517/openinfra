# ADR-080: Validator challenges for stored objects

## Status

Accepted (2026-12-24), decided by the coordinator under the repository owner's delegation, on the text
revised after a security read. The deposits, the penalty on the bond, the 90 days and the minimum number of
validators were decided by the owner the same day (see "The owner's decisions"). What is left belongs to
payment (ADR-081, see "Open points"). Nothing is paid and nothing is slashed. Settles gate G2 of ADR-055 for
objects. Refs #58.

The repository owner decided on 2026-12-22 that a day without proof is not paid (ADR-081).

## Context

ADR-068 §7 promises no retention: only the tenant audits, one random leaf at a time, and only when they
look. The same ciphertext goes to three holders, so the audit does not prove that each node holds its own
copy. Nothing on chain says which node holds what (ADR-074 commits the manifest, not the objects), so a
validator has nothing to check against.

The chain already has: validator committees of 5 per provider and round, quorum 3, a trimmed mean, a
`Storage` score dimension, round disputes, and provider slashing. A round's score is the median of the
submissions (ADR-011 Amendment 2). This ADR reuses them. It adds no dispute rule and no bond rule.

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

`pallet-storage` gets one record per `(node, tenant)`, and a history of its size:

```
Proposals:   (node, tenant) -> { sequence, root, leaf_count, deposit, expires_at }
Commitments: (node, tenant) -> { current, previous, from and end window, deposit, accepted_at }
Spans:       (node, tenant, index) -> { from_window, leaf_count }     # leaf_count 0: ended
Nodes:       node -> { number of commitments, the windows in which at least one was in force }
```

- `root` is a Merkle sum tree over the blobs the node holds for this tenant, sorted by `blob_id`. Each
  entry is the blob's **challenge root** (RFC 6962 over 4 KiB leaves) and its number of leaves. Every inner
  node commits to the leaves under each side, so a path proves which global index a leaf has.
- The tenant proposes; the node checks the root and the number of leaves against its own disk and accepts.
  **The acceptance names the sequence, the root and the number of leaves**, so that the terms accepted are
  the terms checked. **Without the node's acceptance there is no commitment**: a tenant cannot commit data
  the node never received and have it punished.
- **Terms change only between windows.** An accepted change, or an end asked by either side, applies from
  the next window. A second acceptance in the same window replaces the pending terms and keeps those in
  force. The node keeps removed blobs until the window ends.
- **The validators and the node use the terms in force for the window**: those read at its first block, or
  derived later in the window from `current`, `previous` and their first windows, which gives the same
  answer. `Nodes` keeps the range of windows in force and the one before it, since a round can be closed
  some rounds later.
- **A proposal is bounded in time.** It can only name a registered node that is not suspended, it expires
  after `ProposalLifetime` (a runtime parameter, one day), anyone may then remove it, and the node may
  refuse it at any time.
- **A node holds at most 256 commitments.** The count rises when the node accepts, never on a proposal, and
  falls when a record is removed, not when its end is asked.
- **The Agent accepts only a tenant it serves** (a listed storage key, later a deal), from a minimum size,
  and at most a configured number of tenants (64 by default). It looks up the tenants it knows and never
  lists the map.
- The record holds a refundable deposit (ADR-046 §3, a runtime parameter). It is returned when the record
  is removed, so that data is never stored for a tenant without one.
- **The history outlives the record.** A span is written when the number of leaves changes, by an
  acceptance or an end. It says since when, and at what size, this tenant's commitment was in force, which
  is what payment checks (§4). A span can be removed by anyone once it has been superseded for longer than
  `SpanRetention` (a runtime parameter, 90 days); the current span is never removed, unless it records an
  end that old.
- **Nothing stays on chain without something held for it.** A small deposit (a runtime parameter) is held
  for each span and returned when it is removed. The tenant's proposal holds the one for the span the
  acceptance writes and, once per commitment, the one for the span that will record the end, so that the
  node can always end. The pair's counters go with its last span. Anyone may remove a day record (§4) older
  than `SpanRetention`.

One record hides the number and size of objects. It does publish, permanently, which tenant uses which
node and how much.

### 3. When a node is challenged

A window is 3 consecutive rounds (`window = round / 3`). A node is challenged in a window when

```
u64_le(blake2_256("openinfra-storage-window-v1" || node || window as u64 LE || seed)[0..8]) mod 12 == 0
```

where `seed` is the seed of the window's first round, `node` the 32-byte account and the label its 27 bytes.
On average: 8 windows a day, 15 minutes each. In other rounds the validator scores `Storage` as it does
today. In a window, for a node with a commitment, the blob challenge replaces the synthetic
`SolveChallenge`.

### 4. The challenge and what is counted

Each committee validator, once the round's first block is **finalized**, picks a fresh random `nonce`, after
the node has connected to it, and asks for `n = max(200, 13 × commitments)` leaves, split evenly across the
node's commitments in force (ordered by tenant), so that **every tenant is sampled by every validator**. The
`j`-th leaf goes to commitment `c = j mod commitments`, at:

```
index_j = u64_le(SHA-256("openinfra-storage-challenge-v1" || genesis || round seed || node
          || validator || nonce || j as u32 LE)[0..8]) mod (number of leaves of commitment c)
```

- The chain seed alone is public at the start of the round, so the node would know the leaves before being
  asked. The validator's nonce closes that. A validator choosing its nonce cannot harm a node that holds
  everything.
- The node answers each leaf's bytes, its path in the blob tree and the path of the blob in the commitment.
- The commitment tree, with integers little-endian:

```
entry = SHA-256("openinfra-storage-commitment-entry-v1" || challenge root || leaves as u64)
node  = SHA-256("openinfra-storage-commitment-node-v1" || left || left leaves as u64 || right || right leaves as u64)
```

  It divides as RFC 6962 divides. The challenge tree of a blob is the RFC 6962 tree over its sealed bytes
  cut into 4 KiB leaves. A node keeps the whole tree of each blob beside it (under 64 bytes for 4 KiB, 1.6 % of
  the disk), so that answering a sample hashes one path, however much the node holds.
- **Deadline: 10 seconds for each MiB of leaves asked** (256 leaves), a part counting whole.
- **Score: 10000 if all verify in time, else 0.** A fraction score would be useless: a node holding most of
  its data would never fail.

**A round.** When `close_round` closes a `Storage` round of a challenge window for a node with a commitment:
with at least 4 submissions, a median above 5000 is **passed**, below 5000 is **failed**, and exactly 5000 is
**not counted**.

**A window** passes when at least 2 of its 3 rounds pass, fails when at least 2 fail, and otherwise does not
count. A day is 288 rounds (`day = round / 288`, about 24 hours), whenever its rounds are closed.

**A dispute.** A round under dispute is neither passed nor failed. An upheld dispute judges the round again
on the score the ruling gives it (ADR-018 Amendment 3); a rejected one, or one not ruled within `DisputeResolutionPeriod`, leaves
it as it was. A day therefore waits for the disputes of its rounds. A committee member can delay a day this
way at no cost, since the bond returns when nobody rules.

**What the chain keeps** for `(node, day)`: one bit per round for passed, one for failed, one for disputed,
and one per window for "challenged here". The window results are read from these.

**What payment reads (ADR-081).** A tenant's day on a node is proven only if, in at least one window of the
day that **passed**, a commitment **of that tenant**, of at least the agreed number of leaves, was in force,
and no window of the day failed. A node that commits some other data earns nothing for a deal.

**Before anything is paid**, the active validator set must be at least a minimum size, held by different
operators. With a small set, the same validators sit on every committee, and two of five can stop a failure
from counting.

### 5. How the two find each other: the node calls the validator

No provider address goes on chain (ADR-045 §4), and a challenge that asks the dashboard where a node is
stops when the Control Plane does. So the connection goes the other way.

- A validator records one **public service address** (a host name and port, at most 128 bytes) with its
  registration. It is the same kind of locator as a mailbox's: a public service, never a person's or a home
  address, and non-public addresses are refused (#302).
- At the start of each round of its window, the node computes its committee from the chain and opens a
  connection to each of those validators. The validator sends its challenge down that connection.
- **The node dials an address that someone else wrote**, so the rules of the mailbox locators apply: public
  addresses only, one lookup, the address checked is the address dialled, no redirect, one connection per
  validator and round, and a bounded wait between tries.
- Both sides prove who they are over TLS. **An account is a name, not a key**: the key is
  `Keys.CurrentKey[account]` at the finalized head, or the account itself when there is none. The node
  presents a TLS key that its current key signs; the validator presents one with a statement signed by its
  current key, naming genesis, validator, TLS key and expiry, at most one day ahead
  (`openinfra-validator-tls-v1`).
- **Both sides sign what they say.** The validator signs its challenge (genesis, round, node, validator,
  nonce, time). The node signs its answer (the hash of that signed challenge and the hash of the leaves).
  The submission's `payload_hash` covers both, so a pass without the node's signature is a provable lie, and
  a node holds a signed challenge and its own answer to show in a dispute. The time stays the validator's
  word.
- **What the record costs a node.** It is written before the first leaf is sent, with the leaves and their
  proofs, one per signed challenge and at most 8 per validator and round, and kept 4 days: a dispute window
  and the time governance has to rule come to about 2 days and 6 hours. A node drawn once in 12 windows by
  5 validators writes about 120 records a day of 200 samples each, about 100 MB a day and 400 MB at rest.
  Samples grow with the number of commitments, 13 each, so the Agent's limit of 64 makes it about 400 MB a
  day and 1.6 GB at rest, and validators that change their challenge could multiply either by up to 8.
  The records are outside the storage quota. **The leaves have a cap in bytes set by the operator**, 2 GiB
  by default. Each validator with a record has the same share of it, a fifth at most, and the oldest leaves
  of its own records make room for its new ones. When more validators hold records, the shares shrink.
  **What the two sides signed is never removed for room** (about 1 KB a challenge, at most 8 per validator
  and round): a validator cannot push out the evidence against itself, and the node can make the leaves
  again while it keeps the blob. From the third challenge of one validator in a round on, no leaves are
  kept. The node goes on answering. Leaves larger than a share are not written, and a warning says so.
- A node that has not connected 60 seconds after the round's first block is finalized scores 0 with that
  validator.

This needs no Control Plane, no address for the node, and no open port on the node for validators, so a node
behind NAT can be challenged. It needs one new bounded field in the validator registry and a listener on
validators. **Every validator that challenges a node learns its network address**, mostly a home address,
and could flood it during a window.

| Also considered | Why not |
|---|---|
| The mesh (ADR-065) | It joins the leases of one tenant; a validator has no lease. It would need a second kind of network |
| The node's address on chain | Forbidden by ADR-045 §4: it publishes home addresses for good |
| The node's address sent encrypted through mailboxes, as mesh peers do | Validators would need encryption keys and depend on a mailbox, for no gain |

### 6. What a failure costs

Decided:

- **The day is not paid** (ADR-081).
- The round's `Storage` score is the median: it falls under 5000 when at least 3 of 5 validators fail it. It
  lowers the provider's reputation, which the scheduler reads for compute too.
- The provider disputes a round with `dispute_round`, under the existing rule (bond of 100, returned if no
  ruling comes in time).

**No penalty on the bond at first** (the owner, 2026-12-24): a node that fails already loses the day's pay,
and a network fault cannot be told from cheating. The existing slashing rule would apply to these rounds as
it stands: three rounds in a row under 5000 with at least 4 submissions, then anyone calls `record_breach`,
and after the 1 day appeal window 150 of the node's bond (minimum 1000) is burned, at most about once a day.
It would not repay the tenant. So **a challenge window round does not count toward a breach**:
`record_breach` refuses it, and refuses any streak of `Storage` rounds older than `SpanRetention`, whose day
record may be gone. `Storage` rounds outside the windows keep the
rule they have today (ADR-036). A node with any commitment, even one of its own, has that exclusion in 1
window in 12, not of its choosing; this is accepted.

### 7. Maintenance

There is no maintenance state.

- A node that is off for two rounds of a challenge window is not paid for that day.
- A node that is off for three rounds in a row (10 to 15 minutes) can already be slashed for the
  `Availability` score (ADR-036), with or without storage. If a penalty of §6 is ever adopted, the same applies
  to a challenge window.
- A stop shorter than one round (5 minutes) touches at most two rounds, so it cannot make three for a
  slash. It can fail a window.
- A node can appeal a slash within the day (`appeal_slash`) and give its reason. No rule makes governance
  accept it.
- A declared pause would have to cover `Availability` as well as `Storage`. That changes ADR-036 and is not
  proposed here.

### 8. Cost

No new extrinsic per round: validators already submit evidence each round. On chain, one transaction from
each side per change of commitment, a small record per node and challenged day, and a span per change of
size. Off chain, a challenged node with up to 15 tenants sends 800 KiB of leaves to each validator, about
4 MiB per round and 100 MiB a day, whatever it stores, plus the paths. At 256 commitments a round is 65 MiB
with a deadline of 130 s, about 4 Mbit/s upward: a home line can fail that with honest data, which is why
the Agent accepts 64 by default (16 MiB, 40 s).

## What this proves, and what it does not

It shows that, at sampled moments, the node could produce random parts of **its own** ciphertext quickly.

It does not show:

- **That the data is on the node's disk.** A node can keep it elsewhere and fetch on demand. No deadline
  that honest home connections can meet tells a local read from a fast fetch.
- **That the three copies are on three disks, sites or operators.** One operator can hold all three on one
  disk, as three different files.
- **Anything about tomorrow**, or between two windows.
- **Small losses, and losses of one tenant among many.** A tenant gets `n / T` leaves per validator on a node
  with `T` tenants: 200 alone, 50 with 4, never fewer than 13. A tenant's data lost entirely is always
  caught. Chance that a window **fails** (at least 2 of its 3 rounds), 5 validators answering (4 in
  brackets), by the share of one tenant's leaves that is lost:

| Share lost | 1 tenant: window | day (8 windows) | 4 tenants: window | day | 16 or more: window | day |
|---|---|---|---|---|---|---|
| 0.5 % | 83 % (55 %) | about 100 % | 1.6 % (0.4 %) | 12 % (3 %) | about 0 | about 0 |
| 1 % | 100 % (98 %) | 100 % | 23 % (8 %) | 87 % (49 %) | 0.1 % (0) | 0.5 % (0.1 %) |
| 2 % | 100 % | 100 % | 84 % (56 %) | 100 % | 2 % (0.5 %) | 15 % (4 %) |
| 5 % | 100 % | 100 % | 100 % | 100 % | 46 % (21 %) | 99 % (84 %) |
| 10 % | 100 % | 100 % | 100 % | 100 % | 97 % (82 %) | 100 % |

The tenant's `repair`, which reads every copy in full, stays the only way to find a very small loss.

## Threat model

| Threat | Mitigation | Residual |
|---|---|---|
| One copy sold three times | One ciphertext per holder | Same operator, same disk |
| Node computes the leaves ahead | Validator nonce, sent after the connection | A colluding validator sends it early |
| Block author steers the seed | Needs author and node together; the nonce limits its use | ADR-047 §2 residual |
| Validators report a false failure | Median: 3 of 5 per round, and 2 rounds of 3 per window; the provider disputes | A false zero for "did not connect" cannot be disproved |
| Validators help a node pass | Signed answers: a pass without one is a provable lie | 3 of 5 helping a node, round after round |
| Tenant commits junk so that a node fails | The node accepts the root and the number of leaves | None known |
| A node is paid for data it did not commit | Payment reads the tenant's own span (§4) | None known |
| Strangers fill a node's commitments or proposals | Accepted tenants only, the Agent's own limit, proposals expire | None known |
| Validators collect ciphertext | 4 KiB samples of AEAD ciphertext; no key on any path | Sizes and access by validators |
| Validators learn and flood a node's address | Only committee members of a challenged node | Stated in §5 |
| Offline node | Scored 0; the day is not paid | No planned-maintenance state (§7) |
| Strangers connect to a validator's listener | Only a key the registry lists, for a node assigned to it, gets past TLS | Floods before TLS ends, as on any public port |
| Strangers behind a node's own address take its places on a listener | A new connection of a source at its bound takes the place of its oldest one that has proved nothing | A shared address is the node's risk: it is scored as not connecting |

## The owner's decisions (2026-12-24)

| Point | Decided | Where |
|---|---|---|
| Commitment deposit | 10 per node, held from the tenant and returned with the record | `CommitmentDeposit` |
| Span deposit | 3 per change of size, returned after 90 days. At 1 unit it was under the fee of about 2 that pruning costs | `CommitmentSpanDeposit` |
| Penalty on the bond | None at first (§6) | the exclusion of §6 |
| Time to claim a day | 90 days. After that the node loses the pay and the money returns to the tenant | the chain keeps a day's record 90 days (`StorageRetentionDays`); ADR-081 builds the claim and the refund |
| Validators before anything is paid | At least 5, run by 5 different people | a condition for turning payment on; the chain cannot tell who runs a validator |

A tenant has 16 held per node when its commitment starts: 10, and 3 for each of the two spans paid ahead.

**What the chain enforces today:** the two deposits and the exclusion from slashing. Payment is not built, so
nothing enforces the claim or the validator condition yet. Anyone who bonds can register a validator, and
one person can register five: a round counts for a day with at least 4 ratings, whoever they come from.
ADR-081 has to say what stops payment when the validators are not five different people.

## Open points

For ADR-081, before payment:

1. **The day rule** of §4: counted by window, not by round, and a commitment of the paying tenant at the
   agreed size.
2. **A commitment ended while a deal runs.** Either side can end it alone, from the next window, and the
   node can then lose a day it still holds the data for. Proposed: ending the commitment of a running deal is
   ending the deal, with its one-day rule.

A penalty on the bond can be proposed again later, with whether it grows with the bytes a node commits.

## Tests required

- a node missing one blob fails a window; a whole node passes;
- another holder's ciphertext does not verify;
- a wrong index, path or number of leaves is refused; a late answer scores 0;
- an acceptance with another number of leaves than the proposal is refused;
- a validator not assigned in the round is refused by the node, and the reverse;
- with the Control Plane stopped, a window runs from connection to closed round;
- an object in the old form is never committed; migration leaves it readable at every step;
- no acceptance, no challenge; a replaced commitment is challenged until the window ends;
- a window passes on 2 passed rounds, fails on 2 failed ones, and otherwise does not count;
- a median of exactly 5000 is not counted;
- a disputed round counts as neither; an upheld dispute judges the round again on the ruled score;
- the history answers, for a past window, whether a tenant's commitment of a given size was in force,
  after the record is removed;
- a proposal expires and can be removed; the node can refuse it;
- every span has a deposit until it is removed, and a node can end a commitment without paying one;
- a streak older than the retention cannot be used in `record_breach`;
- a challenge window round cannot be used in `record_breach`;
- every commitment in force is sampled by every validator.

## Alternatives rejected

- **Tenant audits only.** A tenant who does not look learns nothing, and nobody else can punish.
- **One on-chain record per object.** It publishes the number and size of objects and costs a transaction
  each.
- **Answering on chain.** A megabyte per challenge does not fit in a block budget.

## Amendment 1 (2026-12-24, Accepted): where a ciphertext per holder proves nothing about copies

Accepted, decided by the coordinator under the owner's delegation, after a security read of this text.

**Image layers keep one ciphertext on their three holders** (`tenantctl images push`). The layer part of
ADR-077 has one blob and one key a layer, whichever node serves it. With one ciphertext, several holders can
answer from a single stored copy. A challenge on a layer therefore proves that the data is available, **never
that three copies exist**, and nothing may treat it as proof of copies, neither a score nor a payment. How
layers are paid, if ever, is among the owner's open questions. Wherever the same blob is held by several
accounts, a score or a payment counts it as **one** copy. Layers move to a ciphertext per holder once
the part can name a blob and a key for each holder.

**A read grant gives its reader the key of every copy of the objects it names.** Whoever holds the grant and
also runs a node can keep one copy and rebuild its own when asked, so for those objects the same limit
applies: a challenge proves availability, not a copy of its own. The answer deadline does **not** reduce
this: a sampled leaf is rebuilt by encrypting 4 KiB again, far inside 10 s per MiB. Naming in a grant one
copy only, with that copy's key, would prevent it, at the cost of reading from one holder; it is not done.

**Migration changes the object's id and data key** (`object repair --reencrypt`), so a key given out before
opens none of the new copies.

## Note (2026-12-24, confirmed by the coordinator): the node keeps the whole challenge tree

§4 first said a node keeps the leaf hashes beside its blobs (32 bytes for 4 KiB, 0.8 % of the disk). It now
keeps every level of the tree (under 64 bytes for 4 KiB, 1.6 %), so that answering a sample reads and hashes
one path. Rebuilding the tree for each challenge left too little margin under the deadline.

Measured on 2 CPUs, five validators at once, 200 samples each: under 0.25 s for one 256 MiB object and for
eight of them, with and without SHA instructions, against a deadline of 7.8 s. **Not tested on spinning
disks**: there the random reads alone may come near the deadline.
