# ADR-085: Replacing a chain authority's key, and what a double signature costs

Status: Accepted 2026-12-30, decided by the coordinator under the repository owner's delegation (proposed 2026-12-24).
The three answers are at the end.
Refs #36 (independent chain authorities), #340 (public testnet).

## Context

A chain authority produces blocks (Aura) and votes on finality (GRANDPA). It is not a Network Validator:
ADR-012 §2 and ADR-049 §4 keep the two roles apart. Its two keys sit on a server that is always online,
so over the years some will be lost and some may be stolen. This ADR settles how such a key is replaced
and what follows when one authority signs two different things at the same height.

What exists today:

- The list of authorities is fixed at genesis. The runtime has no session pallet.
- Changing it takes a runtime upgrade voted by governance: 3 hours of vote, then 1 day of delay, and a new
  release of the Control Plane, the Agent and the SDKs, which act only on a runtime they know.
- If too many voters are gone and finality has stopped, the recovery runtime (`make runtime-recovery`)
  replaces the whole list. It is written and rehearsed. Light clients need a new checkpoint after it.
- Nodes log a double signature. Nothing on chain follows, and an authority holds no deposit.

GRANDPA finalizes with more than two thirds of the voters. In numbers:

| Authorities | Lost keys it survives | Needed to finalize |
|---|---|---|
| 3 | 0 | 3 |
| 4 | 1 | 3 |
| 7 | 2 | 5 |

So a network of three stops finalizing as soon as one of them is down, and only the recovery runtime can
then replace it. Any lighter way of replacing a key needs at least four authorities.

## Part 1: replacing a key

**Option A: keep the runtime upgrade.** Nothing to write. Each replacement takes more than a day and a
release of every component. A stolen key stays in the list for that time.

**Option B: a small pallet of ours (recommended).**

- Governance admits an **operator account** for each authority, and removes it. That is a vote, as for any
  other member of the network.
- The operator account replaces its own two keys with one signed call, without a vote. The new keys sign the
  request too, which proves the operator holds them.
- One call changes both lists. The block producers change with the block that holds the call, the voters once
  the old list has finalized that block: normally within minutes. Until then the old voting key must keep
  voting. If finality stops in between, the new producers go on, the change of voters waits, and it applies
  when the old list finalizes again; if it cannot, the recovery runtime replaces both lists.
- The operator account's key is not on the server. Whoever steals a server key cannot use it to stay in the
  list. A lost or stolen operator key is replaced as ADR-049 Amendment 6 says, or by a vote.
- The list keeps its rules: no key twice, no key from the past lists it keeps, at most 16 authorities, and
  never fewer than four once the network has four.
- One change is under way at a time. An operator who has just replaced its keys waits before the next time
  (a runtime parameter), and a removal goes before a replacement that waits.
- The pallet keeps the number of the present list of voters, and the past lists for a bounded time. That number
  must equal the one the nodes count, also after a recovery: `pallet_grandpa` moves its own only through the
  session pallet. A test checks it against a justification that a real node signed.
- Light clients follow such a change by themselves: it is an ordinary GRANDPA change, finalized by the old
  list.

**Option C: the standard pallets** (`pallet-session`, its historical part, `pallet-offences`). They are widely
used and also bring the reports of Part 2. They come with session periods, key registration, a history of
sessions and offence records, most of which serves networks with thousands of stakers. Someone must still
write who may join, which is Option B's first point.

| | A | B | C |
|---|---|---|---|
| Time to replace a stolen key | more than a day | minutes | the next session, after registration |
| New code | none | one small pallet, one migration, a few commands | four standard pallets, an admission pallet, one migration |
| New release of each component per replacement | yes | no | no |
| Work, compared with B (estimate) | none now, some each time | 1 | about 3 |

## Part 2: a double signature

An authority that votes twice in one finality round, or produces two blocks for one slot, is either
attacked, dishonest, or running the same key on two machines. The third is an easy mistake: a spare server
started while the first still runs. One such authority alone cannot break finality on a list of four or more.

**Option 1: nothing on chain.** Governance reads the logs and votes. More than a day.

**Option 2: the proof removes the authority, without a penalty (recommended).** Anyone submits the two signed
finality votes. The runtime checks both signatures against the list they belong to. If that key is still in the
present list, the authority goes out at the next change. In two cases the proof is only recorded, and governance
decides: the key has been replaced since, or the list would fall below four. The operator comes back by a
vote, with new keys. Two blocks for one slot are left to governance: such a block wastes a few seconds, and
finality settles which one stays.

**Option 3: the proof also takes a deposit.** It needs a deposit for each authority, its amount, and a rule for
honest mistakes. It makes sense once anyone can become an authority by paying. As long as governance chooses
them one by one, losing the place is the stronger sanction.

## Decision

1. Four authorities at least before the chain carries real value, run by independent operators (ADR-049 §4).
   The genesis tool refuses a repeated key, and fewer than four on such a network.
2. **A new genesis means new keys**, on every network, test networks included, and no key serves two chains. A
   finality vote signs a round and the number of the list, not the chain, so honest votes on two chains could
   be read as a double vote.
3. Option B for keys, in one runtime version of its own, rehearsed on four nodes: replace a key, lose a node,
   and check that an Agent's light client follows without a new release.
4. Option 2 for double votes, in the same version or the next.
5. No deposit and no penalty in money. Taking one would be a separate decision.
6. A test network may go on with fewer than four. It can be restarted from genesis, with new keys.

## Consequences

- One more key to keep for each authority: the operator account, kept offline.
- The guide for operators must say that a key never runs on two machines, and that a spare server gets keys
  of its own.
- An operator erases a replaced key once the change is finalized, and each release moves the block from which
  light clients start. Old keys then have no use against a client that starts late.
- Until this runs on a chain, a lost or stolen authority key is handled by a runtime upgrade, or by the recovery
  runtime if finality has stopped.
- If more than a third of the keys are stolen at once, no rule on chain is enough. The operators then agree
  off chain on the last good block and use the recovery runtime.

## The three answers

Given on 2026-12-30 with the acceptance, each as recommended:

1. A network that carries real value has four authorities at least. A test network may start with three: a stolen key
   can then be replaced as Part 1 says, but a lost one stops finality until its server is back, and if the key is gone
   it takes the recovery runtime.
2. The operator replaces its own keys, alone, with an account kept offline.
3. A double vote costs the place and nothing else. With fewer than five authorities it is only recorded, since nobody can
   be taken off a list of four or less: governance then replaces that authority.

**No genesis has to wait for this.** A chain that runs takes it by an ordinary runtime upgrade voted by governance: the
upgrade reads the two present lists from the chain, and governance then admits an operator account for each place. The
number of the list starts at zero on a chain whose voters never changed. On a chain that went through a recovery, the
upgrade has to be given the number that the nodes count.

## Amendment 1: what the pallet does

Status: Accepted, 2026-12-30, by the coordinator under the repository owner's delegation. In force from runtime version 49 (`pallet-authorities`, index 28).

1. **Governance adopts the present authorities with one call.** The upgrade changes no list. `adopt` names the operator of
   each authority, repeats the keys the chain has now, and gives the number the nodes count for the list of voters. The
   call fails when a key differs. The command reads that number from the proposer's own node, and each member's command
   refuses to approve or to execute a proposal whose number differs from its own node's. Until `adopt` has passed, no key
   can be replaced. Governance can repeat it to correct an operator or the number.
2. **A used key never comes back**, for any place and in either of its two roles. The chain keeps every replaced or removed
   key for good, not only those of the lists it keeps. The lists themselves are kept for the last 64 changes: a double vote
   on an older list is no longer taken.
3. **A change applies with the next block.** That block gives both consensus pallets the new list and moves the number.
   Several calls in one block make one change. The voters take over once the old list has finalized that block. A later
   change of the same authority starts from the list as it then is, so a removal is never undone by a replacement made
   before it.
4. **An operator waits one hour** between two replacements.
5. **After a recovery** the places are empty again: the recovery runtime replaces both lists, retires the keys that
   are no longer on them, and drops a change that waited. Governance then adopts the new authorities, with the number the nodes count
   since.
6. **The proof of a double vote is sent by hand.** The node that sees one writes the proof to its log, and anyone sends it
   with `networkvalidator authority report-double-vote`. It costs nothing when the proof holds.
7. **An operator account signs for itself.** The present key of an identity that rotated (ADR-049 Amendment 6) and a retired
   key cannot be named as an operator, and no identity rotates onto an operator's account. An operator that rotated its key
   signs through its identity as everywhere else.
