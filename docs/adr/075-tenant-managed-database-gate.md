# ADR-075: Gate for a tenant-facing managed database (replicated lease group)

## Status

Accepted by the repository owner, 2026-12-21, via the project's decision card: the recommended answers
in the Decision table were accepted as written. Refs #350, #255 (P4).

This ADR is the ADR-012 §6 gate that [ADR-058](058-managed-databases.md) names. Accepting it does not
authorize implementation by itself. Each code stage also waits for the dependencies listed below
(ADR-055 G4 and G3, the mesh gate, and any ADR-051 gate the stage uses). Until those are met, AGENTS.md's
database prohibition effectively holds: no code, schema, Compose service, protocol surface or runtime
change for a managed database may land.

Numbering: 073 is claimed by another branch (`claude/adr-073-queue-registry`), and 074 by the
storage slice 4 document. This draft takes the next free number under ADR-012's submission-order
policy. The owner may renumber it at acceptance.

## Context

ADR-058 (accepted 2026-12-18) sets the design envelope: a managed database is a lease group of three
members (one writer, two standbys) on distinct providers, with synchronous quorum `w = 2` of `r = 3`,
epoch-fenced failover decided by a tenant-side operator, a tenant-held data key, and encrypted backups
with signed manifests. ADR-058 also says that no implementation may start before this gate is accepted,
and that the gate depends on three other decisions:

| Dependency | Status (checked 2026-12-21 against `main` and GitHub) | Still missing for this gate |
|---|---|---|
| ADR-051 tenant secrets and key management | Accepted 2026-12-18 (`docs/adr/051-*.md`). Its acceptance authorizes no implementation | Each gate it names must still be met before a database uses its key hierarchy (DEK wrap, ADR-058 §6). Stage 1 code is reported merged; check each named gate before relying on it |
| ADR-055 object and block storage | Accepted 2026-12-18 on `main`, but gates G1 to G8 still apply before code. Corrected by ADR-068 (G3 met by ADR-051; G1 partly by ADR-068 and ADR-074) | G4 (replicated-volume write protocol and fencing wire format) is still open. ADR-076 proposes the on-chain epoch record for it |
| P2P mesh (ADR-065, PR #447) | **Not accepted.** PR #447 is open and unmerged. No ADR-065 file exists on `main` | Acceptance of the mesh ADR (ADR-058 calls the gate ADR-020). This gate is needed for K8 and for any replication network |
| ADR-068 storage nodes (#58) | Accepted and merged (PR #453). Authorizes slices 1 to 3 of #58 only | Nothing for this gate. Its client (PR #488, not merged) is only needed for database backups |

ADR-057 (snapshots and backups) is not a dependency. ADR-068 covers only slices 1 to 3 of #58 and
does not cover database replication.

## Decision

The gate is accepted when the owner has answered each question in the table below, and the answers
are written into this document. Each answer is a recommendation until the owner accepts it.

| # | Question | Recommendation | Source |
|---|---|---|---|
| Q1 | Engine | PostgreSQL 17, the pinned image in `deployments/docker-compose.yml` | ADR-058 Q1 (accepted) |
| Q2 | Replication default | Synchronous, `w = 2` of `r = 3`. Asynchronous only as an explicit choice that reports its RPO | ADR-058 Q2 (accepted) |
| Q3 | Where the epoch record lives | One shared fencing primitive, settled in ADR-055 G4 and used by volumes and databases. Not a new pallet before that gate | ADR-058 Q3 (open) |
| Q4 | Who decides promotion | The tenant-side operator under a policy the tenant signed. Members verify, never choose. No Control Plane decides | ADR-058 Q4 (open) |
| Q5 | Reads during a chain halt | Serve reads from the last verified epoch, labelled stale. Writes refused | ADR-058 Q5 (open) |
| Q6 | Backup cadence and retention | Daily base backup, continuous WAL archive, produced by a standby, 7 days retained. The archive-lag ceiling is set by measurement, not guessed | ADR-058 Q6 (open) |
| Q7 | Automatic failover | Manual by default. Automatic promotion is opt-in under a tenant-signed policy, after Stage 2 measurements | ADR-058 Q7 (accepted) |
| Q8 | Pricing | Per member-hour, storage, backup storage and egress, settled from escrow (ADR-029, ADR-046). Numbers set by the owner | ADR-058 Q8 (open) |
| Q9 | SLOs | Publish measured availability and RPO for two release cycles before promising a target | ADR-058 Q9 (open) |
| Q10 | Interim network | No automatic failover before the mesh gate is accepted | ADR-058 Q10 (accepted) |
| Q11 | Key custody | ADR-051 first. No second key path | ADR-058 Q11 (accepted) |
| Q12 | Minimum group size | `r = 3` | ADR-058 Q12 (accepted) |

### Stages

The rollout is the one in ADR-058 §9. The first code stage is Stage 1 (single-member group, encrypted
at rest, sealed spec, logical-dump export). **Stage 1 is not allowed to start until this gate, ADR-051
and the mesh gate are all accepted.** The export path must exist before any group can be created.

### What this gate does not decide

- The Control Plane's own database, the event log (ADR-039), the Agent's `sled` state, Redis, and the chain
  are unchanged.
- The event-log encryption move to the hybrid KEM (ADR-058 Q13) is a separate change.
- Any proto change. A later change needs consumer analysis (AGENTS.md).
- Any runtime change. The epoch record and the manifest root are new on-chain items. Each needs its own
  accepted gate and a `spec_version` bump under the repository's runtime rules (#255).

## Consequences

- #350 becomes plannable. Its first code work waits on the three dependencies above, so it is blocked, not
  silently stalled.
- Writes depend on chain finality (ADR-058 §5.6). The owner accepts that cost by accepting this gate.
- Provider-visible plaintext is not solved by this gate. It is stated to tenants. Only TEEs (ADR-022, #60) address it.

## Verification

This draft was checked against `docs/adr/058-managed-databases.md` (full read), the numbering policy in
`docs/adr/012-decentralization-roadmap-and-trust-boundaries.md` (submission order), the branch list on
`origin` (073 claimed), the Status sections of ADR-051 and ADR-068 on `main`, and GitHub PRs #447 (open)
and #453 (merged). ADR-055 was re-read on `main` (status Accepted, gates G1 to G8). No build or test was run: this
is a docs-only change.

## Amendment 1: a database ends with its lease

Status: Accepted 2026-12-22, decided by the coordinator under the owner's delegation for technical ADR
acceptances (delegation given 2026-12-21). The 7-day retention is the accepted value. The cap is revised
by the same coordinator decision (DP12, see item 4). Refs #350, #341 (findings DP8, DP9, DP12, DP13, DP14, DP15).

This amendment ties a managed database to its lease. No database may be placed for a tenant on any Agent
until the code of items 1 to 7 and their tests are on main.

1. **Stop at lease end.** When the lease ends, the database stops at once, and its secrets (the role password
   and the server key) are wiped from the Agent's secret store.
2. **Retained volume.** The database's volume is kept for 7 days after the lease ends, then wiped. The retention
   period is a fixed Stage 1 value, matching the 7-day backup retention in Q6 above.
3. **Capacity.** A retained volume still counts against the provider's disk capacity until it is wiped, so the
   same capacity is not sold twice.
4. **Per-tenant cap on database volumes.** At placement, one tenant account may hold at most 4 database volumes
   on one provider, live and retained together. The tenant counted is the lease's consumer account, read from the
   chain, never an identifier from the spec. Every volume that still uses disk counts towards the cap and towards the
   capacity, including a volume left by a failed create or by a withdrawal. Counting and placing happen in one step,
   under one lock, so two placements cannot both pass the count. This replaces the earlier cap of two retained volumes. It is a
   provider capacity limit: it has no effect on price. Decided by the coordinator under the owner's delegation
   (technical ADR decision, 2026-12-22). The count is taken when the database is placed, so leases that end
   together cannot take the tenant past the cap. A tenant cannot get free storage by chaining short leases.
   A retained volume holds only its disk: it takes no workload slot and no CPU or memory.
5. **Same tenant only.** Within the 7 days, only the same tenant account may place a database that takes over the
   retained volume. Any other account is refused. After 7 days the volume is wiped and the data is gone. Until the
   reuse path is accepted, the Agent refuses every reuse request. The request field is `reuse_lease_id`
   (DatabaseBlock field 12); it is inside the signed block and empty by default.
6. **Restart.** The stop and the wipe are recorded on disk before they are carried out. An Agent that restarts
   resumes both, so neither is lost to a restart.
7. **Capacity of the database.** The database's CPU, memory and storage are counted with the workload's own
   within the lease's on-chain commitment, and a live database holds its own capacity slot on the Agent.
8. **Failure and withdrawal.** A database whose create fails keeps no slot. A database placed for a lease is
   withdrawn when the workload's own deploy under the same lease fails. The volume of a failed create, or of a
   withdrawn database, has an immediate deadline, not seven days: it holds nothing to keep. The wipe pass retries it
   at every round until it is removed, and that volume is never reused. Until it is removed it still counts towards
   the cap and the capacity (item 4), so a failed deployment cannot block a tenant for a week.

Consequences: the first code stage for a database ships with items 1 to 7 and their tests.

## Amendment 2 — the resource id of a database group (Accepted, decided by the coordinator under the owner's delegation, 2026-12-23)

The epoch record of ADR-076 is keyed by `(tenant account, resource_id)`. This amendment says how the
`resource_id` of a managed database is made, so that the Agent and the tenant derive the same value.

1. **Group id.** The tenant's client draws a random 32-byte group id once, when the group is created, and
   keeps it. It goes into the database block of the signed spec (a new field of `DatabaseBlock`), which the
   lease's commitment covers. An empty, short, long or all-zero group id is refused.
2. **Why not the lease or the definition.** The id must stay the same when the database moves to another
   provider under a new lease, or when its settings change. Otherwise the old writer would never be fenced off.
3. **Derivation.** `resource_id = blake2b-256("openinfra/managed-database/resource/v1" || genesis hash || group_id)`,
   a full 32 bytes, so it fits `ResourceId` of `pallet-epoch` without cutting.
4. **Owner.** The account in the lookup is the tenant that owns the lease, read from the finalized chain, never
   from the request.
5. **One per Agent.** Two databases on one Agent with the same tenant and group id: the second is refused.
6. **Shared vectors.** `protocol/testdata/managed-database-resource-vectors.json`. The Rust (`agent-chain`
   `epoch_reader`) and Go (`control-plane/internal/tenantdbkeys`) functions both test against it.

ADR-076 does not define how a resource id is made, so this amendment contradicts nothing there.
The protocol field and the timer that reads the record are not in this amendment; they follow in code.

### Amendment 2, note: the same provider still keeps the old volume

When a database's lease ends, its volume is kept for the retention period (Amendment 1), and its group id
stays claimed on that provider. Until that volume is removed, a new lease on the same provider for the same
(tenant, group id) is refused: the Agent does not reattach a retained volume (the reuse path is not accepted,
ADR-075 Amendment 1). The wipe that removes a retained volume when its deadline passes is not written yet
(DP22), so today the claim is held until the wipe exists. When the wipe is written, it must release the
claim in the same step that removes the volume. Until then, a tenant that wants a new database on the same
provider takes a new group id, and the refusal says why.
