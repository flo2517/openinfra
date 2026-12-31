# ADR-058: Replicated managed databases (RDS equivalent)

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended
answers to the questions in the Decisions section were accepted, except the economy questions,
which stay open). This acceptance does not authorize implementation: the new ADR-012 §6 gate for a
tenant-facing database still has to be accepted separately, and so do ADR-055 and ADR-057. This
document authorizes no implementation, changes no code, adds no database, and adds no Control Plane
authority. Refs #350.

A tenant-facing managed database is a new database offered to tenants. `AGENTS.md` prohibits
introducing another database until the ADR-012 §6 gate is accepted, and ADR-039 (which accepted
the ADR-024 gate) covers only the Control Plane's own replicated off-chain data plane. **This ADR
names the gate that a managed database needs and does not satisfy it.** That gate is a new
ADR-012 §6 gate, "tenant-facing managed database (replicated lease group)", to be numbered when it
is submitted, under ADR-012's numbering policy. No code, schema, Compose service, protocol
surface or runtime change for a managed database may land before that gate is accepted.

Dependencies, with their status at the time of writing:

- **ADR-055** (object and block storage): Proposed, on branch `claude/adr-055-object-and-block-storage`,
  not on `main`. Its replicated-volume fencing (§6.2–§6.3) and its object storage (§5) are the
  mechanisms this ADR reuses. This ADR depends on it.
- **ADR-057** (snapshots and backups): no branch exists on `origin` at the time of writing
  (`git ls-remote origin 'refs/heads/claude/adr-057*'` returns nothing). This ADR does **not**
  depend on it. Its backup design (§7) is self-contained apart from ADR-055's object store. If
  ADR-057 is later accepted, the reviewer should check its §7 against it.
- **ADR-051** (tenant secrets and key management): Proposed, on `main`. Its key hierarchy is the
  tenant key custody this ADR needs (gate G3 in ADR-055 §7). This ADR depends on it; it is not
  accepted.
- **ADR-039** (replicated off-chain data plane, accepted): on `main`. It is the precedent for the
  event log and witness model. It does not authorize a tenant-facing database.

## Context

### What #350 asks

Issue #350 is part of the roadmap toward a fully decentralized AWS-equivalent (tracked in #255,
section P4). Its equivalent is RDS and Aurora. It asks for:

1. an ADR in which a managed database is a **lease group**: one primary and replicas on distinct
   providers and distinct zones, with synchronous or semi-synchronous replication and automatic
   failover;
2. data encrypted at rest with a key the tenant holds (#344, which is ADR-051);
3. encrypted backups to object storage (#58) and point-in-time restore;
4. an operator on the tenant side, not on the Control Plane, that drives replication and failover.

Its acceptance criteria are: killing the primary provider lets the database fail over **without
losing validated transactions**, and a restore to a given instant works from a backup.

### What exists today (checked against source)

- **The Control Plane has one PostgreSQL, opened from one URL.** `control-plane/cmd/controlplane/main.go:61-65`
  reads `DATABASE_URL` and calls `pgxpool.New`. There is one pool and no replica or read-routing
  configuration in that file.
- **The local stack runs one PostgreSQL service.** `deployments/docker-compose.yml:4-5` defines a
  single `postgres` service, pinned to `postgres:17.6-alpine3.22`, with one data volume
  (`postgres-data`, line 13). The Compose services listed in the file (`postgres`, `redis`,
  `toxiproxy`, `ipfs`, `blockchain-node`, `control-plane`, `docker-socket-proxy`, `provider-agent`,
  `networkvalidator`, `docker-executor`) include no second PostgreSQL and no standby.
- **No failover, standby or promotion code exists for any database.** A search of non-test Go and
  Rust code under `control-plane/` and `provider-agent/` for `failover`, `standby` and `promot`
  matches only comments (for example `control-plane/cmd/eventwitness/main.go:24`, a comment about
  ADR-039 §9's witnesses, and `provider-agent/crates/agent-core/src/local_state.rs:685`).
- **The Control Plane's replicated log is the only replication code.** `control-plane/internal/eventlog/`
  implements ADR-039's append-only, hash-chained log. It is not a database service and is not
  offered to tenants.
- **The Agent's state is local.** `provider-agent/crates/agent-core/src/local_state.rs:315-323`
  opens a `sled` database at a local path. It is never replicated and never leaves the node.
- **Redis is cache only.** `control-plane/cmd/controlplane/main.go:78-79` reads `REDIS_URL`.
- **The existing event-log encryption is X25519-only.** `control-plane/internal/eventlog/encryption.go:62`
  (`EncryptPayload`) uses `ecdh.X25519()`. ADR-050 §2 forbids new X25519-only stored encryption.
  This ADR does not change that code. It is recorded here so the reviewer can decide whether the
  existing use must move to the hybrid KEM.
- **Control Plane PostgreSQL is not affected by this ADR.** Its role stays as ADR-039 §10 and
  ADR-043 §7 describe it.

### Why a managed database is a gate, not an implementation task

AGENTS.md: "Do not introduce another database (ADR-024 — accepted as ADR-039 for issue #33's
replicated off-chain data plane; ADR-021, see below)." ADR-039 §10 says its own work "does not add a
new database engine". It adds an insert-only table to the Control Plane's existing PostgreSQL, and
an export protocol. A tenant-facing database is different in kind. It holds tenant-private data
(ADR-012 §3), its failover decisions move authority away from the Control Plane, and it needs the
storage, identity, fee and private-network gates that ADR-012 §5 places in Stages 1–3. The stage
order is therefore:

- Stage 1 gates: tenant identity and spec delivery (ADR-045, accepted), fees and anti-spam (ADR-046,
  accepted), Agent chain access (ADR-044, accepted for its §2 scope only).
- Stage 2–3 gates: the P2P mesh (ADR-020, not written), which the replication network needs.
- Storage gate: ADR-055 (Proposed), for object backups and the fencing primitive.
- Key gate: ADR-051 (Proposed), for tenant key custody.

## Decision

This ADR decides the **design envelope** that the managed-database gate must satisfy. It does not
choose the engine, the SLOs, or the prices. Those are product choices and go to the open questions,
each with a recommendation.

### 1. Scope

- **In scope:** a tenant-facing relational database, provisioned as a lease group (§2). It is
  offered as a service; the tenant owns its data and keys.
- **Out of scope:** the Control Plane's database, the event log (ADR-039), the Agent's `sled` state,
  Redis, and the chain. None of these changes.
- **The engine is not chosen here.** The recommendation (open question 1) is PostgreSQL 17, matching
  the pinned image in `deployments/docker-compose.yml:5`, so that tenants use the tooling they know.
  Choosing it still falls under the gate in "Why a managed database is a gate" above.

### 2. The lease group

- A managed database is a **lease group** of `r` leases. Each lease is a normal lease (ADR-045
  §1): its consumer is the tenant's own account, and it is scheduled by the tenant's signed choice
  of providers, not by a Control Plane.
- Recommended size: `r = 3` (one writer and two standbys). Each member is on a **distinct on-chain
  `provider_id`**, enforced at placement as a hard rule (the same rule ADR-055 §6.7(a) gives
  replicated volumes). Where a provider declares an availability zone (ADR-026), members should be
  in distinct zones. The zone claim is checked by validators (ADR-011) and is not trusted from the
  declaration.
- The tenant signs the group definition (members, roles, engine version, epoch 1). Only its hash is
  committed on chain. The definition itself is tenant-private and travels in the sealed spec
  envelope (ADR-045 §3).
- If fewer than `r` distinct providers are available, group creation **fails with an explicit
  error**. It never runs with fewer members and reports success.

### 3. Placement of data (ADR-012 §3)

| Data | Placement | Why |
|---|---|---|
| Rows, indexes, WAL, temporary files | Encrypted at rest under a tenant-held key; replicated to the group's members | Tenant-private (ADR-012 §3) |
| Base backups and archived WAL | Encrypted client-side, stored as content-addressed ciphertext (ADR-055 §5) | Tenant-private, erasable by key destruction |
| Group definition (members, roles, engine version) | Sealed spec envelope (ADR-045 §3) | Tenant-private |
| Group definition hash, epoch records, backup manifest roots, checkpoint roots | On chain, as hashes or small integers only | ADR-012 §3's one-way rule |
| Member health and replication lag | Local to the group; any attestation by validators is hashes or outcomes only | Metrics never go on chain (AGENTS.md) |

No row, WAL byte, backup byte, plaintext key, or table or column name goes on chain.

### 4. Replication mode

- **Default: synchronous quorum.** A commit is acknowledged to the client only when `w = 2` of
  the `r = 3` members, including the writer, hold the log record. This is the mode that can meet
  the acceptance criterion "no loss of validated transactions".
- **Asynchronous mode is opt-in, never silent.** A tenant may choose it. The group then reports its
  recovery point objective as non-zero, and the reported value is the measured replication lag.
  Asynchronous mode must not be presented as zero-loss.
- **Refuse, do not degrade silently.** If fewer than `w` members are reachable, the group enters an
  explicit **read-only** state and refuses writes with an error (the same rule as ADR-055 §6.5). It
  does not acknowledge a commit it cannot make durable.
- **Latency budget.** The gate must state the added commit latency that synchronous replication
  costs, measured on the group's own links, and the ceiling it accepts (ADR-012 §7). This ADR gives
  no number.

### 5. Failover: who decides, and how it is fenced

This is the part that must be right. The rules below combine ADR-055 §6.2–§6.3 (epoch fencing for
replicated volumes) with quorum intersection.

**5.1 The decider.** A managed database has no Control Plane decider. The decider is a
**tenant-side operator**: a process the tenant runs, or runs as a workload in a lease it owns. It
signs with a key the tenant controls, or with a key the tenant has delegated under a signed
failover policy. The policy names the candidate members, the conditions for promotion, and the
latest epoch allowed. Members verify the policy's hash against the on-chain group definition. No
Portal and no Control Plane signs or relays a promotion as an authority. A Portal may relay a
signed record; it cannot create one.

**5.2 The epoch record.** Each group has a monotonic **epoch** `e`, starting at 1. Each epoch has
exactly one writer. A promotion to epoch `e+1` is a tenant-signed record, finalized on chain, that
names the new writer and the new epoch. The record is a new on-chain item and needs the gate that
covers it (see §10 and open question 3). Two writers cannot hold the same epoch, because epoch
assignment is a finalized event.

**5.3 The member accept rule.** A member accepts log records only for the epoch it has most
recently **verified as current against finalized chain state**. It refuses records for any lower
epoch. A member that cannot verify finalized state refuses new epochs and refuses writes (fail
closed). Wall-clock time is never used to order epochs or records. Local timers may only trigger a
*proposal* to promote. They never decide one.

**5.4 Why split-brain cannot acknowledge a write.** Let `w = 2` be the commit quorum and `w' = 2` the
number of members that must accept epoch `e+1` before it takes effect. With `r = 3`:

- Once `w'` members have accepted `e+1`, they refuse epoch-`e` records. At most `r − w' = 1` member
  can still accept epoch-`e` records. That is the old writer, at most.
- The old writer needs `w = 2` members to acknowledge a commit. It has at most 1. So **no commit in
  epoch `e` can be acknowledged after `e+1` has been accepted by `w'` members.** Its later local
  transactions are never acknowledged, and clients see an error.
- The new writer is chosen from the `w'` members that accepted `e+1`. Since `w + w' = 4 > r = 3`,
  every commit acknowledged in epoch `e` is held by at least one member that accepted `e+1` (the
  two quorums intersect). The new writer takes the most advanced log among those members, so it
  holds every acknowledged commit. Unacknowledged commits may survive or be discarded; clients must
  treat them as **indeterminate** and use idempotency keys to retry.

This is the quorum-intersection argument, not a claim that the chain alone prevents split-brain. The
chain provides the single ordering of epochs; the quorum overlap gives the no-loss property.

**5.5 Accepted residuals.**

- An isolated old writer can keep executing transactions locally. It cannot make them durable or
  acknowledge them. The design accepts this and makes it observable: the old writer must stop
  serving once it cannot verify its epoch.
- **Liveness is traded for safety.** If the tenant's operator is down, or the group has fewer than
  `w'` reachable members, no promotion happens and the database is unavailable for writes. It does
  not split. The gate must report this as unavailability.
- Storage fencing is by protocol, not by hardware. A provider that keeps a stale disk image cannot
  make it durable under a newer epoch, because members refuse it. The provider can still read what
  it holds (§6).

**5.6 Chain halt.** Epoch records need finality. If the chain stops finalizing, no promotion can
complete, and members refuse writes under §5.3's fail-closed rule. **A database write therefore
depends on chain finality.** That is a real cost. Reads during a chain halt are an open question
(question 5).

**5.7 Failover time.** The time to fail over is bounded below by the finality time of the epoch
record and by the failure detector's timeout. The gate must measure and state both. This ADR gives no
number.

### 6. Encryption and keys

- **Encryption at rest, with a tenant-held key.** Each group has a random 256-bit **data-encryption
  key** (DEK) for its data files and WAL, wrapped to the tenant's own X-Wing public key (X25519 plus
  ML-KEM-768, ADR-050 §2). The key hierarchy is ADR-051's (Proposed), and this ADR does not invent a
  different one. Destroying the DEK is the erasure of the group (ADR-012 §4).
- **Each member receives the DEK sealed to its own provider encryption key** (hybrid X-Wing, the
  ADR-045 §3 envelope as moved to the hybrid KEM by ADR-050 §2), so that members can decrypt in memory. The Agent keeps the unwrapped key in memory or tmpfs only,
  never on disk (the rule ADR-051 §5 sets for secrets).
- **Confidentiality from the provider is not provided by this ADR.** The writer and the standbys
  process plaintext in memory, so the providers that run them can read tenant data. This is
  inherent in any database a provider runs. The stated mitigation is encryption at rest, scoped
  placement, and short leases. Confidentiality from the provider needs TEEs (ADR-022, #60), and this
  ADR says so rather than claiming it.
- **Transport.** Replication and client traffic use TLS 1.3 with hybrid `X25519MLKEM768` key
  exchange. Plain X25519 is allowed only where AGENTS.md permits it. No NIST curve may be offered,
  including as a default (ADR-048 §2). Member peers authenticate with keys registered on chain (ADR-043 §3,
  transport row).
- **Key loss.** Loss of the tenant's key before rotation makes the data unrecoverable, and the gate
  must document it as such (ADR-012 §4). There is no escrow.

### 7. Backups and point-in-time restore

- **Base backups and WAL archive.** The tenant operator takes periodic base backups and archives WAL
  continuously. The backup producer should be a standby, not the writer (open question 6).
- **Encryption.** Each backup set has its own random DEK, wrapped to the tenant's X-Wing key. The
  object payloads are ciphertext only. They go to the object store of ADR-055 §5, which replicates
  them with `r = 3`, `w = 2` (recommended there).
- **Manifest.** Each backup set has a manifest listing its ciphertext digests and the WAL range it
  covers. The manifest is encrypted to the tenant. Its **root is committed on chain** at a stated
  interval, as a hash only. The tenant signs a monotonic manifest sequence number. A restore
  rejects a manifest whose sequence is older than the last one seen, which rules out rollback to a
  superseded backup.
- **Point-in-time restore.** The restore target is a **WAL position (LSN)**, selected by the
  tenant's signed manifest checkpoints. "Restore to time T" means the last WAL position covered by a
  checkpoint whose tenant-signed timestamp is at or before T. Wall-clock time is a selector, not an
  ordering. Granularity is therefore one archived WAL segment, and the archive lag bounds the most
  recent restorable point.
- **A restore creates a new group.** A restored group starts at epoch 1 with new members. It never
  resumes an old epoch, so a restore cannot revive a fenced writer.
- **Verification.** Every backup set must be restored to a scratch group on a schedule, and the
  restore compared against the manifest. An unverified backup is reported as unverified.

### 8. Acceptance against the kill test (ADR-043 §2)

| Row | Requirement for a managed database |
|---|---|
| K1 provider join | A provider joins through its own Agent; no Control Plane registration |
| K2 tenant submission | A tenant with a wallet and a chain node creates and funds a group without a Portal |
| K3 scheduling | The tenant's signed choice of providers, committed by hash; no Control Plane choice |
| K4 deployment | Members act on their finalized leases, not on a Control Plane push |
| K5 running and stop | The tenant stops or deletes the group by a signed record |
| K6 availability | Failover is decided by the tenant operator and fenced by epoch records (§5). Validators may attest member health; the group does not depend on it |
| K7 settlement | Payment settles from escrow (ADR-029), under ADR-046's fee model |
| K8 private networking | Replication runs over peer keys registered on chain. Until the ADR-020 mesh gate is accepted, K8 is **failing**, and the gate must report it as failing (ADR-043 §8) |
| K9 observation | Any party can rebuild the group's epoch, membership and backup manifest roots from chain and from the replicas |

The managed database passes the kill test only when K8 passes, which needs ADR-020. Until then, a
test that kills the Control Plane must report K8 as failing, not as passing with a fallback.

### 9. Staged rollout and rollback (ADR-012 §7)

| Stage | Scope | Gate | Rollback |
|---|---|---|---|
| 0 | This ADR, accepted as a design envelope. No code. | Owner acceptance | n/a |
| 1 | The managed-database gate ADR, accepted. Single-member group, no replication, encrypted at rest, sealed spec, explicit export by logical dump to the tenant | Stage 1 gates; ADR-051 accepted | Stop creating groups; existing groups keep serving; export stays available |
| 2 | Three-member synchronous group, manual promotion signed by the tenant | ADR-055 fencing primitive accepted; ADR-044 scope amended for the epoch read; ADR-020 for K8 | Switch to single-member groups; no data deleted |
| 3 | Automatic promotion under a tenant-signed failover policy | Stage 2 measured against §4's latency budget and §5.7's failover budget | Disable automatic promotion; manual promotion stays |
| 4 | Continuous WAL archive with signed manifests and PITR (§7) | ADR-055 §5 accepted; ADR-057 if it is accepted and applies | Disable new archives; restore of existing archives stays available |
| 5 | Opt-in TEE for the writer and members | ADR-022 (#60) | Non-TEE groups keep running; TEE is never network-wide (ADR-012 §7) |

Every stage keeps its predecessor operable for one release. The **export path** (a logical dump
from any group to the tenant, §9 Stage 1) must exist before any group can be created, so that a
tenant can always leave. A stage that cannot roll back has not met its exit criteria.

### 10. What this ADR does not lift, and what it names

- **It lifts no prohibition.** `AGENTS.md`'s database prohibition stays in force until the managed-database
  gate is accepted.
- **It names new on-chain state.** The epoch record, the group-definition hash and the manifest root
  are new on-chain items. They need a runtime change, a pallet or an extension, and their own accepted
  gate. This ADR recommends one shared fencing primitive for replicated volumes (ADR-055 G4) and
  managed databases, so the epoch mechanism is designed once. That is open question 3.
- **It needs an ADR-044 scope change.** ADR-044 §2 lists the storage the Agent may read through its
  light client. Members must verify the epoch record, so the list must grow. AGENTS.md requires a
  further ADR for any other chain read by the Agent.
- **It needs ADR-051 accepted** for key custody (ADR-055 G3), and **ADR-020 accepted** for the
  replication network (K8).

## Threat model

| Threat | Effect | Mitigation |
|---|---|---|
| Primary provider dies or is cut off | Writes stop; promotion needed | Failover by tenant operator and epoch record (§5); `w = 2` acknowledgements mean no acknowledged commit is lost (§5.4) |
| Network partition between writer and standbys | Old writer keeps running locally | It cannot acknowledge a commit once `w'` members accept the new epoch (§5.4); its transactions are indeterminate to clients |
| Two operators promote at once | Two writers | Epoch assignment is a single finalized event; only one `e+1` can be finalized (§5.2) |
| Stale or replayed epoch record | Old writer revived | Members refuse lower epochs (§5.3); the record is signed and finalized |
| Stale standby promoted | Acknowledged commits lost | Promotion needs `w'` members; quorum intersection gives the most advanced log (§5.4) |
| Tenant operator key stolen | Attacker promotes a member it controls and reads data | Failover policy names candidate members in advance, verified by members; key rotation per ADR-012 §4; a stolen key is a stated residual |
| Chain halt | Writes stop | Fail closed (§5.6); reads are an open question |
| Provider reads plaintext | Data disclosed to the provider | Inherent. Mitigated by encryption at rest, scoped placement, short leases. Only TEEs (ADR-022, #60) address it. Stated, not solved |
| Two members run by one operator | Quorum counts one party twice | Accepted gap (ADR-012 §2). Mitigated by distinct providers and zones; not solved |
| Backup tampered or rolled back | Wrong data restored | AEAD on ciphertext; manifest root on chain; monotonic tenant-signed sequence (§7) |
| Control Plane compromised | Could misdirect groups | No authority: it holds no key or origin and is not on the required path (ADR-043 §1) |
| Erasure requested | Ciphertext still held by members and object store | Key destruction is the erasure (ADR-012 §4); ciphertext is documented as retained |
| Size and timing of WAL and backups | Access pattern leaked | Residual. Padding is an open question |
| Failover flapping | Epoch churn and fee cost | Each promotion is a finalized, fee-bearing record (ADR-046); the failover policy bounds promotions per period |
| Logs leak plaintext or key material | Disclosure | Only error codes and hashes in logs; canary test (Tests required, item 9) |

## Tests required

A future implementation must pass these. Each runs without the Control Plane process, and each
reports its result separately.

1. **Kill the primary, zero acknowledged loss.** Kill the writer during a write load in synchronous
   mode. After promotion, every acknowledged commit is present. Unacknowledged commits are reported
   as indeterminate, and idempotency-key retries are applied once.
2. **Partition the writer from `w` members.** The writer cannot acknowledge a commit. Its local
   transactions are never reported as committed.
3. **Race two promotions.** Two `e+1` records are submitted. Exactly one finalizes. The other is
   refused.
4. **Stale and replayed epoch.** A record for an epoch below the verified current epoch is refused
   by every member.
5. **Fail closed without finality.** With chain finality stopped, members refuse writes and report
   the cause. No write is acknowledged.
6. **Quorum intersection property, randomized.** Randomized failure schedules over `r = 3`, `w = 2`
   never acknowledge a commit that the new writer lacks.
7. **Async mode reports its RPO.** Asynchronous mode reports a non-zero recovery point objective equal
   to the measured lag. It is never reported as zero.
8. **Placement.** Two members on one `provider_id` are refused at placement. Creation with fewer than
   `r` distinct providers fails with an explicit error.
9. **Canary and key handling.** A canary value never appears in logs, on disk outside encrypted
   files, or in an error. The DEK is never written unwrapped to disk.
10. **Encryption uses the hybrid KEM.** A group's DEK wrap uses X-Wing (X25519 plus ML-KEM-768). A test
    fails on any X25519-only wrap for new stored data, and on any NIST curve.
11. **Transport offers no NIST curve.** TLS configuration for replication and client connections
    lists no P-256, P-384 or P-521 (ADR-048 §2).
12. **PITR to a given LSN.** A restore to a checkpointed LSN equals the state recorded at that point
    in a reference run.
13. **Backup integrity.** Tampered ciphertext is rejected. A manifest older than the last seen sequence
    is rejected. A backup that has not been restored is reported as unverified.
14. **Erasure.** After DEK destruction, backup ciphertext held by the object store is unreadable.
15. **Control-Plane-down run.** Every flow in §8's rows K1–K9 runs with the Control Plane stopped.
    K8 is reported as failing until ADR-020 is accepted.
16. **Docker baseline.** Member containers keep the CPU, memory and PID quotas, `no-new-privileges`, and
    the workload-count limit that AGENTS.md requires.

## Out of scope

- The engine choice, the SLO numbers, the prices, the fee model, and the failover-time budget. These
  are product or economic decisions (open questions).
- Connection pooling, client libraries, endpoint naming and DNS (ADR-012 §5, ADR-020).
- Multi-region groups, cross-provider load balancing, and read replicas for tenants.
- Snapshots (ADR-057, not on `origin`) and object-store mechanics (ADR-055 §5).
- Key custody (ADR-051) and TEEs (ADR-022).
- Any `protocol/proto` change. This ADR changes no proto file. A later change needs consumer analysis
  (AGENTS.md).
- Any change to the Control Plane's own database, the event log, or the Agent's `sled` state.

## Consequences

- A tenant database becomes a lease group, with a named failover decider and a named fencing rule.
  Issue #350 becomes plannable: it names the gate it waits on instead of being silently blocked.
- Writes depend on chain finality (§5.6). That is a real availability cost, and it is accepted only
  if the gate says so and reports it.
- The database depends on three unaccepted gates (ADR-051, ADR-055, ADR-020) and on one that does not
  exist yet (the managed-database gate). It cannot ship before those are accepted, and the
  rollout in §9 orders them.
- The epoch mechanism is shared with replicated volumes (ADR-055 G4). Designing it once is cheaper,
  and it keeps one fencing rule for both.
- A new on-chain item and an ADR-044 scope change are required. Each is a gate of its own.
- `AGENTS.md`'s prohibition list does not change.

## Decisions (accepted 2026-12-18)

- Q1 (engine): PostgreSQL 17, matching the pinned image. Reason: its replication has no fencing, which §5 supplies. A second consensus database is prohibited.
- Q2 (replication default): synchronous `w = 2` of `r = 3` by default. Asynchronous only as an explicit tenant choice that reports its RPO. Reason: no silent data loss by default.
- Q7 (failover): manual by default. Automatic promotion is opt-in under a tenant-signed policy, after the Stage 2 measurements. Reason: no automatic promotion before it is measured.
- Q10 (interim network): no automatic failover before ADR-020 is accepted. Reason: the replication path would otherwise depend on the Control Plane.
- Q11 (key custody): accept ADR-051 first. No second key path. Reason: a second key hierarchy would be a second source of risk.
- Q12 (minimum group size): `r = 3`. Reason: with `r = 2` and `w = 2` there is no tolerance for a member loss.
- Q13 (event-log encryption): moving `control-plane/internal/eventlog/encryption.go` to the hybrid KEM is a separate change, outside this ADR. Reason: ADR-050 requires it, and it is not part of the database design.
- Provider plaintext visibility (provider can read database plaintext): the provider can see the plaintext of database data during the lease until Stage 4 TEE work (ADR-022, #60). Accepted, and to be stated in user-facing documentation. Reason: no current design can prevent it.

## Open questions for the accepting reviewer

3. **Where the epoch record lives.** A new pallet, an extension of an existing one, or the shared
   fencing primitive of ADR-055 G4? **Recommendation:** one shared primitive, settled once in the
   ADR-055 G4 gate, and used by volumes and databases alike.
4. **Who decides promotion.** A tenant-signed operator with a pre-signed failover policy, or members
   acting on their own? **Recommendation:** the tenant operator under a policy the tenant signed.
   Members verify and never choose. No Control Plane decides.
5. **Reads during a chain halt.** Refuse them as well, or serve reads from the last verified epoch?
   **Recommendation:** serve reads from the last verified epoch and label them stale. Writes stay
   refused (§5.6).
6. **Backup cadence, RPO and retention.** **Recommendation:** a base backup daily, continuous WAL
   archive with a stated maximum archive lag (the reviewer sets it after measuring; this ADR does not
   guess), backups produced by a standby, and 7 days of retention by default. These are product
   choices, not decided here.
8. **Pricing.** Not decided here. **Recommendation:** per member-hour, plus storage, plus backup
   storage, plus egress, settled from escrow under ADR-029 and ADR-046. The reviewer sets the numbers.
9. **SLOs.** **Recommendation:** publish availability and RPO as measured values for two release
   cycles before promising any target. Do not promise a number that has not been measured.

## Verification

Checked in this session, against the sources named:

- Read in full: `AGENTS.md`; `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md` (§§1–8 and the
  Consequences policy); `docs/adr/043-control-plane-optional-end-state.md` (§§1–8, the K1–K9 table, and
  the open questions); `docs/adr/039-replicated-off-chain-data-plane.md` (Status, §§7–8, §10, §12); issue
  #350 (`gh api repos/flo2517/openinfra/issues/350`).
- Read in part: `docs/adr/045-tenant-identity-and-spec-delivery.md` (headings, §§1, 3, 4), `docs/adr/046-transaction-fees-and-anti-spam.md`
  (Status), `docs/adr/048-no-nist-p256.md` (Status), `docs/adr/050-post-quantum-hybrid-signatures.md` (§§1–2),
  `docs/adr/051-tenant-secrets-and-key-management.md` (Status, §§2, 5, 7, threat model).
- Read from branch `origin/claude/adr-055-object-and-block-storage`, file `docs/adr/055-object-and-block-storage.md`:
  §§1–8, threat model, and gates G1–G8. Status there is Proposed.
- `docs/adr/057-snapshots-and-backups.md`: no branch on `origin` at the time of writing. Not read, not depended on.
- Not read in full: `docs/adr/046`, `docs/adr/048` and `docs/adr/045` bodies beyond the parts named above.
  `docs/adr/024` does not exist (grep of `docs/adr` for "024" found only references in ADR-012, 027,
  028, 030, 038 and 039).
- Code, by grep and direct read: `control-plane/cmd/controlplane/main.go:61-65,78-79`;
  `deployments/docker-compose.yml:4-5,13` and the service list; `control-plane/migrations/` (25 `.sql`
  files); `control-plane/internal/eventlog/encryption.go:1-12,55-64`;
  `provider-agent/crates/agent-core/src/local_state.rs:315-323`. Search for failover, standby and
  promotion in non-test code: comments only.
- Facts I could not check: the engine's replication and fencing behaviour, the chain's finality time
  on any network, and whether ADR-055's branch changes before its PR merges. The design makes no claim
  about any of them beyond what this document states.
- No build or test was run: this is a docs-only change (`git diff --stat` shows only this file).

## Amendment 3: tenant side of the single-instance database

Status: Accepted 2026-12-22, decided by the coordinator under the owner's delegation for technical ADRs. Refs #350, ADR-045 (amendment 6), ADR-051, ADR-057, ADR-076, ADR-079.
The tenant port of ADR-067 (amendment 2) and any public endpoint (ADR-069) are not part of this amendment and remain the owner's decision.
Scope: the Stage 1 database only: one member, PostgreSQL 18, hybrid TLS group only. Replicas and public endpoints are not covered.

### 1. The request
- The tenant places a `database` block (field 19 of the spec, ADR-045 amendment 6) in the sealed envelope of an ordinary lease. No new on-chain record.
- The block holds: engine (`postgresql`), major version (`18`), image digest, storage size in bytes, memory and CPU limits, username, database name, and the server key of section 4. Members = 1.
- The Agent validates it: digest pinned (64 hex), identifiers plain SQL, version 18 only.

### 2. Image and TLS
- PostgreSQL 18 by digest, one member. PostgreSQL 16 is not used: its build has no `ssl_groups` setting and its OpenSSL has no ML-KEM, so it cannot offer the hybrid group.
- Group: `ssl_groups = 'X25519MLKEM768'` only. Plain X25519 is not listed, so a client cannot fall back to it. Clients need OpenSSL 3.5 or newer.
- Certificate: Ed25519, self-signed by the tenant (Amendment 6, "Corrections"). NIST P-256 is prohibited by ADR-048. Channel binding is disabled on the tenant's connections, because a libpq client fails on it with an Ed25519 certificate (Amendment 6, point 3).
- Check: `tests/e2e/checks/pg18-hybrid-check-v2.sh`. One run on a PostgreSQL 18 server passed on 2026-12-22: a hybrid connection with TLS 1.3 and channel binding required succeeded, and a plain-X25519 client was refused. The script prints the image digest it tested; suite 93 records it.

### 3. Reachability
- The database is reachable only from the tenant's own workloads, on a network that belongs to that tenant alone.
- No port is published to the host. The Agent reports the database as "private, same provider network only".

### 4. Server key (option A)
- The tenant generates the server key (Ed25519, Amendment 6, "Corrections") and puts its public key in the signed definition. The hash of the definition is on chain.
- The key reaches the member as a secret file through the sealed envelope (read-only, memory-backed, ADR-051), never in the environment.
- On failover, the new member receives the same key, so client trust does not change.
- Cost: the tenant keeps the key. Losing it means reissuing it and re-pinning clients.

### 5. Password rotation
Steps, each recorded before the next:
1. Write the new password file atomically (rename).
2. `ALTER ROLE` with a SCRAM-SHA-256 verifier. The old password is refused for new connections at once.
3. End all sessions of the role at once (`pg_terminate_backend`). Decided: no grace period.

A crash resumes from the recorded step; a repeated step sets the same target.
Verified: unit tests with a fake admin (order, resume after step 1, empty password refused, SCRAM verifier against the RFC 7677 vector); and on a PostgreSQL 16 stand-in, the old password fails at once, the new one connects, and open sessions end.
Not verified: a crash between steps 2 and 3 on a real server; anything on PostgreSQL 18.

### 6. Limit of the design
The provider runs the database process, so the provider can read the data of a running database. The design does not prevent this. It protects the tenant's key material at rest and in transit, and the epoch fence (ADR-076) stops a stale writer. Confidentiality against the running provider is outside Stage 1.

### 7. Backup and restore
1. Method: a consistent base backup with `pg_basebackup -Ft -X fetch` to stdout against the running server, over TLS, verified against the database's own CA (amendment 4, items 3 and 8; `-X stream` cannot write a tar to stdout). A clean stop is not used for a current writer.
2. Fence: the backup checks the epoch fence first and is refused if the writer is not current. There is no clean-stop fallback. The fence is checked again when the stream ends; if the writer or epoch changed, no trailer is written.
3. Where it runs: a backup container on the tenant network (section 8), pinned by digest, with resource limits, no published port, and no route outside the tenant network.
4. Role: the backup role `openinfra_backup` is made at init with the replication attribute and no password, and is accepted only by one `pg_hba` line with a short-lived client certificate (amendment 4, items 1 to 5). It is not created per job.
5. No tenant key enters the backup container or the Agent. The stream is sealed on the tenant side (tenantobjects: 3 copies, quorum 2, trailer with epoch, length and SHA-256).
6. Transport to the tenant side: reuse the ADR-057 archiver if it fits. If the transport needs the tenant port of ADR-067 amendment 2, the build stops at that interface.
7. Restore: fetch into an empty data directory with mode 0700, start PostgreSQL on it, and read a row back. Suite 93 runs this on PostgreSQL 18.

### 8. Network rules (ADR-079)
8. The database runs only on the tenant network. The Agent refuses a database block when tenant networks are off (`OPENINFRA_AGENT_TENANT_NETWORKS`), and for an account on the denied list.
9. A database and its backup job set `ContainerSpec::network` from `ContainerEngine::ensure_tenant_network`. Nothing else attaches the network. Outside development, both are refused without an enforced disk quota (ADR-079 section 4); the development waiver (section 5) is refused outside loopback and private endpoints.
10. A tenant network is removed only when no workload record of that tenant has a container. A database keeps its workload record for as long as its data exists.
11. The `network` and `disk_quota` fields and `ensure_tenant_network` come from ADR-079 patches not yet merged; rules 8 to 10 take effect when they merge.
12. The tenant is taken from the lease read at a finalized block (`VerifiedSpec::tenant()`), never from a request field. The database is deployed through `Executor::deploy_for_tenant`.
13. `WorkloadRecord::tenant` keeps the network of the database, so the stop path and the removal of empty tenant networks can see it. Rule 10 depends on this record.

### 9. Conditions and open items
- A database is not offered to tenants before suite 93 has passed, quota included.
- Not yet proven: the enforced disk quota on the real image; a crash between rotation steps 2 and 3 on a real server; backup and restore on PostgreSQL 18 beyond suite 93.
- Decided here: option A for the server key; immediate session end on rotation; a backup role with one `pg_hba` line (amendment 4 replaces the per-job role).

## Amendment 4: the backup role (sections 7.1 and 7.4)

Status: Proposed. Security read the first text (verdict: right direction; no code before the MUST items below are in the text, labels BR1 to BR6). Sections 7.1 and 7.4 are changed by this amendment and point here.

Problem (review DP24). Section 7.4 created a role per job. The admin role is NOLOGIN after init, so the Agent cannot create a role later. A password would need a secret per backup. The job did not check the server's certificate, and `-X stream` cannot write a tar to stdout. A certificate login has no channel binding, so the channel-binding requirement of 7.1 is replaced by verification against the database's own CA.

Decision.
1. Names (BR1). At init the role `openinfra_backup` is created: `LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, with no password. Both name checks refuse any tenant role or database whose name starts with `openinfra_`, and the words `all`, `replication`, `sameuser`, `samerole` and `samegroup` as names. Names are written quoted; the unquoted form in init is removed.
2. Access file (BR2). One line, placed after the tenant's line and before the rejects: `hostssl replication openinfra_backup <tenant network subnet> cert clientcert=verify-full`, where the subnet is the one Docker gives the tenant network, read back at create and again before each start. Not `0.0.0.0/0`. Its database column is `replication`, so no normal connection by this role matches a line.
3. Two certificate purposes (BR3, BR8). One CA per database, with path length 0, signs two kinds of leaf and nothing else:
   - the server's certificate, with extended key usage serverAuth only and a SAN naming the host the job dials. It is issued for the public key the tenant made (section 4, option A: the tenant keeps the server key, the Agent never holds it). Clients pin that key and see no change; the job verifies the certificate through the CA. The server key is ECDSA P-256 as section 4 says;
   - the job's leaf, with extended key usage clientAuth only, CN `openinfra_backup`, valid ten minutes.
   The server trusts the CA for clients (`ssl_ca_file`). The job trusts the CA as its root with verify-full. Tests: the server's certificate is refused as a client, and the job's leaf is refused as a server.
4. Sessions (BR4, replaced). A certificate is checked at login only, so a session opened inside the ten minutes must not run unseen. Measured on PostgreSQL 16 and 18.7: `CONNECTION LIMIT` does not apply to replication sessions, and `wal_sender_timeout` does not end a session whose client is alive. So:
   - `max_wal_senders = 1` in the server's configuration. A second session is refused while the job's session runs, and a foreign session makes the next backup fail, which is seen.
   - `max_replication_slots = 0` (a slot holds WAL and fills the disk).
   - A hard maximum time for the job (the container's own timeout). The Agent then stops and removes the job's container.
   - At the end of each job, and before the next one, the Agent reads the process list of the database's container through the container engine. A walsender titled `walsender openinfra_backup ...` that is still there is a foreign session: the Agent restarts the database. No login is needed, and the Agent never logs in as admin.
   Tested (tests/e2e/checks/backup-role-cert-check.sh, PostgreSQL 16 and 18.7): with a session open, a second session with a valid leaf is refused, and the walsender's title names the role. Not tested yet: a foreign session from another container, and the restart.
5. Keys (BR5, BR8). The server's certificate is renewed by the Agent for the same key (ninety days), so the key never leaves the tenant. The job's leaf key is generated by the Agent for that job and placed in a tmpfs secrets mount, mode 0600, owned by the job's user, removed with the job. It is never on the Agent's disk. The CA key is a file of its own, created without overwriting (O_EXCL), mode 0600, excluded from logs, backups and snapshots, and destroyed with the database volume. The CA lasts two years; the Agent renews the server's certificate (ninety days) fourteen days before it expires and an expired server certificate stops backups and tenant connections, so the renewal is tested. A stolen CA key is replaced by a new CA: the Agent writes it, reloads the server's `ssl_ca_file`, reissues the server's certificate, and every leaf under the old CA is refused.
6. Algorithms (BR6, BR8). The server's key is ECDSA P-256 (section 4). The CA and the job's leaf are Ed25519. The key exchange is X25519 with TLS 1.3. The check must run with these on the pinned image.
7. Databases created before this amendment (no data exists yet): a database without the role is recreated, not migrated. The maintenance step for an existing database is not designed, and the feature is not opened to real tenants until it is.
8. -X fetch (section 7.1): if the server recycles a WAL file during the backup, the backup fails and no backup is recorded. `wal_keep_size` is set with a bound on disk.
9. A base backup holds the password verifiers of every role. The stream leaves the job over the tenant network and is sealed on the tenant side before it is stored anywhere (BR7). No tenant key enters the job's container.

Rejected alternative. Keep the admin's login window open for each job so the job creates its own role. This reopens the admin login that init closed for every backup, and a crash in that window leaves a login-capable admin.

Accepted limit. Whoever takes the leaf within its life can copy the whole database. Unchanged from section 6.

Tested (PostgreSQL 16.x and 18.7, tests/e2e/checks/backup-role-cert-check.sh, which starts its own server, makes its own authorities and runs each case): a valid certificate takes a base backup with -X fetch; no certificate, an expired one, another authority's, the scram requirement, the server certificate as root, -X stream, and a normal tenant connection are refused.

Not yet tested, and required before code merges (BR6): the algorithms of item 6; the ten-minute validity (accepted, then refused after); the two purpose cases of item 3; a tenant role named openinfra_backup refused by both checks; a session still open after the job ends; a replication connection by the tenant's role refused.

## Amendment 5: the private network connection (Proposed)

Status: Proposed. Accepting it is the coordinator's under the owner's delegation, except anything about access from outside a provider's network, which stays with the owner.

What ADRs 058, 065 and 075 already say, which this amendment keeps:
- Section 3 (Reachability): reachable only from the tenant's own workloads, on a network that belongs to that tenant alone; no port published to the host. The sentence "private, same provider network only" that section 3 and Amendment 3 section 3 give for the report is changed by decision 5 of this amendment.
- ADR-065 section 1: a network is a set of leases the tenant signs in with `join_network`; a lease in no network has no tunnel; a lease gets a slot when it joins; a terminal lease leaves through the existing hook.
- Section 4 (server key): unchanged. The server key is the database's identity for the tenant's clients.
- ADR-058 "Out of scope": endpoint naming and DNS stay with ADR-012 section 5 and ADR-020.

Decision:
1. The first way in is the tenant's private network. The database lease joins a tenant network with `join_network`, as any other lease does, and the customer's own containers in that network connect to it there. The TLS and the credentials are made on the tenant's side, as section 4 and the tenant tooling already do. No published port and no public address.
2. `tenantctl` prints the connection string from the helper `tenantdbkeys.ConnectionString`. The string names the database by the name written in the server's certificate, and the client checks the certificate against that name. On the tenant's network of the database's own provider, the name is an alias of the database's container, so it still leads there when a restart changes the address. An address is added only when the customer gives one; it goes separately, as `hostaddr`, and never replaces the name. An address alone would fail the check, and a check weakened to pass it is not allowed. The alias does not exist on another provider: a container there needs the mesh address, which the tool does not give before the database's server joins the mesh.
3. The first version has one server only. There is no failover in this amendment, so no client finds a new primary. The old and the new server would hold the same key, and the certificate cannot tell them apart, and the chain record holds no address. Failover needs its own amendment.
4. Access from outside the network, such as a customer's laptop, is not decided here. It needs the owner's decision, and no path to it is built.
5. The Agent's report changes. It reports the database as "private, on the tenant's network", with the tenant's leases that share the network listed as the peers that can reach it. The mesh is off by default. Without the mesh the database works on the local network only: the containers of the same host, and nothing else. Section 3's "same provider network only" no longer describes the database once the mesh is on.

Security notes, for the reviewer:
- Membership is the tenant's signature only. A provider cannot join a lease to a network for the tenant.
- A provider of another lease in the same network can reach the database too. ADR-065 puts every lease of the network on one overlay, so the database becomes reachable from one provider to another. The Agent limits which addresses may reach it, and before the attach is enabled, the access rules name the tenant network's own subnet instead of samenet (ADR-058 section 7.4 and Amendment 4).
- Opening a port on a real machine is the owner's decision (Florian). This amendment opens none.
- A lease that leaves its network loses its tunnel and its key (ADR-065 section 2); a database that is retained with its volume is not reachable after its lease leaves.

Not built: the join call for the database lease, the connection string output, and the address limit. Each needs its own PR after this amendment is accepted.

## Amendment 6: moves, reach, and the client's settings (Proposed)

Status: Proposed. This amendment settles the points Amendment 5 left open: moves, reach and the client's settings. Accepting it is the coordinator's under the owner's delegation, except the reach in point 2, which stays with the owner.

Corrections, in one place:
- Amendment 3 section 3 ("private, same provider network only") is replaced by decision 5 of Amendment 5 and by point 2 below.
- Amendment 4 item 3 says the Agent issues the server's certificate from the database's own CA. It does not. The tenant's server certificate is self-signed by the tenant for the public key it signed (section 4). The CA signs only the job's client certificate, and the job's trust root is the tenant's server certificate, pinned by the signed hash (`server_key`). A certificate issued by the provider's CA would let the provider stand in for the tenant's own key.
- Amendment 4 item 5 (stage 1): nothing renews the server certificate. It is issued once, with a ten-year lifetime; trust rests on the pinned server key, not on its date. Re-issue for a new key is a later decision.
- Section 4, Amendment 3 section 2 and Amendment 4 item 6 say the server key is ECDSA P-256. The tenant tooling makes an Ed25519 certificate and key. Read Ed25519 wherever those sections say ECDSA P-256; the pin rule of section 4 is unchanged. The backup check (Amendment 4 item 6, tests/e2e/checks/backup-role-cert-check.sh) uses an Ed25519 server certificate since this correction, and passes on PostgreSQL 16; it is still to be run on 18.

1. Moves. A move of a database makes a new server key, a new certificate, and a new password. The same database directory is never used again for a new lease. The old lease leaves its network before the new connection string is given out. The old provider keeps the old server key and the old verifier, so the old copy stays a credential for the old provider; a move therefore replaces all three, and nothing from the old copy is carried over.
2. Reach. The database is open to the leases the tenant signed into that network (up to 16, all of one account), and to the provider of each of them. Each such provider holds the tunnel key of its lease and can open connections to the database's port. The database's own provider holds its server key. Protection is therefore the TLS check and the password alone. Every other service in that network must ask for its own password. A member's host learns only that a database is there; the database's host learns the peers' provider addresses and the reach above, and no data it did not have. The customer container's host sees the password and the traffic in clear, as the host of any container does.
3. The client's check. A client checks the server against the tenant's own root, which is the server's certificate, by its name, with no fallback, and logs in by SCRAM only. The client settings go together: `channel_binding=disable` is allowed only with `sslmode=verify-full` and the database's own certificate as the only root. The tooling refuses one without the other. Channel binding is disabled because a libpq client fails on an Ed25519 server certificate when it binds the channel ("could not find digest for NID UNDEF").
4. Drivers. The string carries no `hostaddr` unless the customer gives an address, because some drivers refuse that setting. The driver must support TLS 1.3 with X25519, and check an Ed25519 certificate by name against the database's own root. A driver that refuses the string or the certificate is not to be answered by lowering `sslmode`. When the string has no address, the tooling lists the containers that still hold one, with the command that updates them.
5. The root in the container. The container's string names its root certificate at the mounted secret's path, and the root travels as a sealed secret. The printed string for the tenant names the tenant's local file.
6. Attach rules for the Agent (required before the attach is enabled): only the database's server container is attached, and only after its first start is complete; never the init, backup or probe container of the same lease. The attach is repeated after each restart. The attach is refused if the tenant network's subnet overlaps the mesh's address range (10.254.0.0/27).

Not decided here: point 2's reach is the owner's to accept. Before the attach is enabled, the access rules name the tenant network's own subnet instead of samenet, so the backup role is not open on every interface.

## Amendment 7: a database is confirmed when it first starts (Proposed)

Refs the managed-database lease rules of ADR-045 Amendments 7 and 11 and ADR-029 (escrow).

### Rule

1. A managed database's lease is confirmed on chain (`Created` to `Active`) only after the database has started successfully for the first time. Until then the lease stays `Created`.
2. Placing the database's container, its volume and its secrets does not confirm the lease. A placement that never starts therefore never makes the lease `Active`.
3. The escrow starts its clock at confirmation, as it does for any lease (ADR-029). A database whose first start never succeeds is closed as an unstarted lease, and the escrow owes the provider nothing for it.
4. The Agent retries a setup that fails for a reason on its own side. It does not retry a setup that fails for a reason the customer caused (a wrong image, a refused name, a refused spec); that order ends with a clear reason.
5. Each attempt is charged the order fee as before. The number of attempts is limited by that fee. The order ends by itself at its end time, as every lease does.
6. This version adds no setup fee. A setup fee may be added later by its own amendment, with its own price.

### Why

A customer should pay only for a database that runs. Confirmation is the point where the escrow begins, so it belongs at the first successful start, not at placement.

### Compatibility

Workloads without a database block are unchanged. A database that was confirmed before this amendment is not affected.

### Tests required

- A placement that fails before its first start leaves the lease `Created` and the escrow unstarted.
- A first start that succeeds confirms the lease exactly once.
- A setup that fails for the customer's reason is not retried and the order ends with the reason.
- The order ends at its end time without a further attempt.

## Amendment 8: a database and its connecting container on the same provider (Proposed)

Status: Part 1 Accepted (coordinator, under Florian's delegation of 30 Dec 22:15 UTC); Part 2 Proposed, needs its own ADR-038 amendment. Refs ADR-038 (placement), ADR-047 (Reward Points) and issue #1577.

### The gap

A database lives on one provider. Until the mesh of ADR-065 carries database traffic, only a container on that same
provider reaches it. The chain chooses each container's provider when the call is included, so a customer can pay for a
container that can never connect to its database.

### What an order costs, and when

Each step is a separate moment, and the texts of `tenantctl` keep them apart:

1. The scheduling call. Its transaction fee is spent, even when the chain refuses the call. When it is accepted, the
   scheduling deposit is held and the provider is known.
2. The delivery of the sealed specification. Without it, the provider cannot start the container.
3. The escrow, which the customer funds for the lease. This is the price of the container.

### Part 1: `tenantctl` stops before the escrow (no chain change)

1. Before the scheduling call, the notice says that the chain chooses the provider, that a container reaches the
   database only from the database's own provider, and what steps 1 to 3 cost.
2. After the scheduling call of a container that connects to a database, `tenantctl` reads the provider of both leases
   from finalized state. If they differ, or if one cannot be read, it delivers nothing and exits with an error. It names
   the two providers and says not to fund the escrow.
3. The same message says how to get the deposit back: `tenantctl stop`, with the whole deposit returned from the end of
   the cancellation fee window (ADR-045 Amendment 7). The transaction fees are not returned.
4. The database's lease must be live. An ended or unreadable database lease refuses the container before its scheduling
   call.

A customer on the wrong provider then loses the fees of two calls, and no more. Trying again may reach the same provider.

### Part 2: a named provider in the scheduling call (a later runtime version)

`schedule_workload` takes one more optional argument in its constraints: a provider's account. Unset, placement is as
today.

1. **Same checks.** A named provider goes through exactly the checks of an unnamed placement: the candidate set, activity,
   published encryption key, free CPU, memory, storage and GPUs, zone, VM support and minimum reputation. It is the only
   candidate, its score is not compared, and a refusal has its own error. Nothing is reserved or held on a refusal; the
   transaction fee is spent.
2. **What the chain cannot check.** It does not know whether a provider takes databases, or whether the machine answers. A
   named provider can still refuse the order, and the lease then stays pending until it is cancelled. The notice says so.
3. **Not its own customer.** The caller may not name its own account. This stops a mistake, not a provider with two
   accounts: see Reward Points below.
4. **The container follows the database.** `tenantctl` does not ask for the provider twice: a container that connects to a
   database names the provider of the database's lease, read from finalized state. The database is ordered first. If its
   provider has no room left for the container, the container is refused and the database stays paid, so the notice says
   that before the database is ordered.
5. **A repeated call.** A workload hash is placed once. A second call with the same hash and another named provider
   returns Ok and changes nothing (ADR-038 section 2). `tenantctl` therefore checks the lease's provider after every
   scheduling call, before it delivers or tells the customer to fund.
6. **Replica groups.** A group places its replicas on distinct providers, so a group call that names one is refused.
7. **Refunds.** No new rule: the lease has the ordinary scheduling record, so cancellation, abandonment and the escrow
   rules read it as they read any other.
8. **Encoding.** The constraints change shape, so `spec_version` and `transaction_version` go up, with the Go and Rust
   call decoders, the SDK metadata and the measured weight. An older client's call is refused, never read differently.

ADR-038 Amendment 1 and ADR-056 rest on the rule that no caller names a provider. Part 2 ends that rule for single
workloads, so it needs its own amendment to ADR-038 before its code. Two points are decided there, not here:

- **Reward Points.** ADR-047 leaves a residual: a provider that orders from itself through a second account. Today the
  chain's choice makes that uncertain; a named provider makes it certain. Proposed: a lease with a named provider earns
  no Reward Points until ADR-047's cap, points limited by the protocol fee the lease paid, exists.
- **Reserved room.** One order can hold a named provider's free capacity until it is cancelled or abandoned, for the fees
  and a returned deposit. Today it cannot aim at one provider. Proposed: the scheduled provider may give up a lease that
  has not started, at once, which frees its room and returns the customer's whole deposit. The same call answers point 2.

When the mesh carries database connections between providers, neither part is required any more. That needs its own
amendment.

### Tests required

Part 1:

- A container placed on another provider than its database: nothing is delivered, the exit is an error, and the message
  names both providers, the escrow and the way to the deposit.
- The same when either lease cannot be read. An ended database lease refuses the container before its scheduling call.
- A container placed on the database's provider is delivered as today.

Part 2:

- A named provider that fails any one check of rule 1 is refused, with nothing reserved and no deposit held, even when
  another provider would fit.
- The caller's own account and a replica group that names a provider are refused.
- A second call with the same hash and another provider leaves the first lease, and `tenantctl` stops before delivery.
- A named lease that never starts is cancelled and abandoned by the existing rules, with the same amounts.
- A call without a named provider gives the same placement as before, on the shared parity vectors.
