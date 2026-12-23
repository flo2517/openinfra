# Issue #51 — Stream real-time payments for consumed resources: design

**Status:** Phase-1 design document, for review by the main thread / repository owner. **No
implementation in this document's scope.** Branch: `feat/streaming-payments-design`.

**Revision 2 (PR #254 owner review):** aligned with ADR-043…049. §2.5 maps the owner's six review
items to the sections carrying them; substance lands in §2.3 (criterion-1 residual), §3.3
(postscript), §3.6 (dispute origin), new §3.11-§3.13 (CP-kill end state, fees, reward
eligibility), §4 (funding signer), §6 (Q1/Q4).

**Superseded in part (2026-12-23).** The Control Plane relay and its `escrow_settlements` outbox
(slice 1) are removed, and slice 2's collector and terminal enqueue were not built. The §3.11 end
state applies: a provider is paid by the signed statements its own Agent submits, which requires
`chain_mode` `verify` or `pull` (ADR-029 Amendment 2 §8). Read §3.2-§3.5, §3.9 and slices 1-2 as
design history.

**Scope note.** The on-chain half of #51 already landed via #183 (merged; see the issue comment by
the repository owner): `pallet-escrow` gained `stream_settle`, `cumulative_charged`,
`EscrowState::Degraded`, and 121/121 pallet tests pass. What remains open on #51 is exactly what
that comment names: **no control-plane wiring** — nothing in Go calls `fund_escrow`,
`stream_settle`, or `complete_and_payout` today (verified by grep across `control-plane/`). This
document therefore does two things: (1) it records and justifies the architecture decision the
issue asks for — *where streaming accrual lives* — against the seven acceptance criteria, and
(2) it designs the remaining end-to-end system (evidence relay, terminal settlement, degradation
response, funding flow, reorg/replay handling) as three reviewable implementation slices. It
deliberately touches no pallet and no runtime code: the shipped on-chain shape is ratified as-is,
and any gap discovered during implementation escalates to the main thread (which owns
`blockchain/runtime/**`) rather than being solved here.

---

## 1. Context and what already exists

### 1.1 What the issue asks

Issue #51 (milestone v3.0, gate #19/ADR-029 closed per ADR-012 §5 Stage 1) asks to pay providers
continuously as resources are consumed instead of settling in one lump at lease end, with seven
acceptance criteria (quoted in full in §7's mapping table). No new ADR is required; this document
is the design record the issue's own body invites.

### 1.2 Shipped: the trust model (ADR-029, ADR-030, ADR-036)

- **ADR-029** (`docs/adr/029-metering-billing-escrow-settlement.md`, Accepted) is the model this
  design extends, not replaces: signed `MeteringSummary` evidence (§6), per-escrow immutable
  `PriceSchedule` committed at `fund_escrow` (§1), payer decoupled from `pallet-lease`'s
  `consumer` so the bridge account is never the custodian of tenant funds (§3), on-chain Ed25519
  verification of evidence against the provider's registered key (§4.2/§6/§9), integer `checked_*`
  money arithmetic that errors rather than saturates (§1), and the monotonic-sequence replay
  pattern generalized from `pallet-availability` (§6, ADR-012 §4).
- **ADR-030** (Accepted): protocol usage fee, split at every settlement call including each
  streamed period (`pallet-escrow`'s `split_fee`,
  `blockchain/pallets/escrow/src/lib.rs:1839-1862`).
- **ADR-036 / issue #52** (Accepted, merged in #191): provider stake bonding and slashing. Its §
  "Context" states the seam this design must respect verbatim: a slash *"does **not** claw back
  escrow payouts — ... a slash here only ever touches a provider's bonded stake, never funds
  already repatriated through `pallet-escrow`"*
  (`docs/adr/036-provider-slashing-economics.md:40-47`).

### 1.3 Shipped: the off-chain evidence pipeline (issue #20)

- `control-plane/internal/metering/service.go:193-288` — `RecordUsage`: validates bounds
  (period ≤ `maxMeteringPeriodSeconds` = 3600 s, `service.go:20`; clock skew ±5 min,
  `service.go:26`; schema version whitelist, `service.go:31`), verifies the Agent's Ed25519
  signature against the provider's registered key, cross-checks workload↔provider↔lease, computes
  the charge with checked u64 arithmetic (`price.go` `ComputeCharge`, versioned price table v1),
  and accepts-or-quarantines atomically via `AcceptEvidence` behind a per-(provider, workload)
  row lock (`migrations/000016_metering_evidence_and_invoices.sql:31` `metering_cursors`,
  `:46` `metering_evidence` with `UNIQUE(provider_id, workload_id, sequence)` at `:74`,
  `:89` `metering_evidence_rejections`, `:108` `invoice_lines`, `:149` `metering_disputes`).
- `control-plane/internal/metering/signing.go:19-33` — the domain-separated canonical signing
  bytes (`openinfra-metering-v1\0` prefix) mirrored byte-for-byte with the Agent; off-chain
  `evidence_hash` is SHA-256 over those bytes.
- Agent side: `provider-agent/crates/agent-api/src/lib.rs:109` (`METERING_DOMAIN`) and `:118`
  (`MAX_METERING_PERIOD_SECONDS = 3600`); `provider-agent/crates/agent-core/src/local_state.rs:344`
  (`next_metering_period`) — a persistent, CAS-advanced per-workload (sequence, period_start)
  cursor in sled, so an Agent restart neither regresses nor skips a period.
- Transport: `control-plane/internal/agentmanager/client.go:190-219` — `FetchUsageSummary`, a
  pull from the Agent's `GetUsageSummary` RPC. Its doc comment names the gap this design fills:
  *"Deliberately not wired to any automatic polling loop in this PR — ... a periodic collection
  scheduler ... is scoped out as its own follow-up issue."*
- Wire contract: `protocol/proto/openinfra/shared/v1/shared.proto:197` `MeteringSummary`, whose
  `period_start`/`period_end` are **Unix seconds** (`:214-218`), with the conversion to on-chain
  `BlockNumber` explicitly delegated: *"A future #21 evidence-relay path converts these to
  BlockNumber when constructing pallet-escrow's own on-chain struct; that conversion is #21's
  job, not specified here."* §3.3 discharges that delegation.

### 1.4 Shipped: the on-chain streaming mechanism (issue #183, merged)

All in `blockchain/pallets/escrow/src/lib.rs` unless noted:

- **`stream_settle(lease_id, evidence)`** (call index 8, `:1580-1685`): verifies a signed
  `MeteringSummary` exactly like `complete_and_payout` (shared `verify_and_charge`, `:1726-1764`:
  schema match, on-chain Ed25519 verify against the provider's registered key,
  `sequence > last_evidence_sequence`, period bounds, and the new
  `period_start >= last_period_end` overlap check), computes the period charge itself
  (`compute_charge`, `:1775-1804`, entirely `checked_*`), repatriates it (net of the ADR-030 fee
  split) from the payer's reservation to the provider, and leaves the escrow `Funded` for the next
  period. Permissionless: any relayer holding the signed evidence may submit — the Control Plane
  is one relayer, not a trusted one.
- **Streaming state**: `EscrowRecord.cumulative_charged` (`:563`), `last_period_end` (`:574`),
  `last_streamed_at` (`:582`). Every pre-existing formula generalizes around
  `cumulative_charged` and reduces algebraically to the pre-streaming one when it is zero
  (`complete_and_payout` `:1044-1049`/`:1093`, `refund_escrow` `:1138-1165`, `resolve_dispute`
  `:1266-1274`/`:1296-1309`/`:1466-1476`); all 85 pre-existing pallet tests passed unmodified.
- **Explicit degradation**: a period charge exceeding `max_charge - cumulative_charged` caps the
  payout at the remainder, moves the escrow to terminal `EscrowState::Degraded` (`:500-514`,
  `:1600-1611`, `:1655-1664`), and emits `EscrowDegraded { capped_amount, requested_amount }`
  (`:820-825`) alongside `EscrowStreamed` (`:804-810`). No further settle call succeeds against a
  `Degraded` escrow; it remains disputable once within `DisputeWindow` like any settled outcome
  (`:1208-1225`).
- **Dispute mid-stream** needs no new mechanism: a streaming escrow stays `Funded` between
  periods, so `dispute_escrow`'s existing "disputable from `Funded` at any time" arm covers it;
  `resolve_dispute`'s `PayProvider` may never adjudicate below `cumulative_charged`
  (`PayoutBelowAlreadyStreamed`, `:924-930`, `:1296-1309`) and `RefundPayer` returns only the
  still-reserved remainder (`:1466-1476`).
- **Slashing seam** (`:184-206`): once a period's charge is repatriated, it is outside this
  pallet's reach — by design, and ADR-036 (§1.2) is the "future, separately-ADR'd mechanism" that
  seam anticipated; it slashes bonded stake only.
- **Bounded per-block work, restated** (`:208-213`): no `on_initialize`/`on_finalize` hook; one
  `stream_settle` is one extrinsic's worth of O(1) work, independent of the number of open
  escrows; `WeightInfo::stream_settle` exists (`:324`, `:352-354`).
- **Runtime wiring is complete** (main thread's territory, noted for integration only):
  `pallet_index(17)` (`blockchain/runtime/src/lib.rs:186-187`), constants `EscrowRefundWindow`
  14,400 / `EscrowDisputeWindow` 300 / `EscrowMaxMeteringPeriod` 14,400 / `MinEscrowAmount` 100 /
  `EscrowReliabilityPenaltyBps` 1,000 / `EscrowMaxFeeBasisPoints` 2,000 (`:220-250`), fee default
  100 bps with `TreasuryAccount` unset (`:677-699`), and the ADR-036 reserve-contamination bridges
  in both directions (`:325-335`, plus `fund_escrow`'s `PayerIsBondedProvider` guard at
  `lib.rs:973-978`).
- **Pallet tests**: `blockchain/pallets/escrow/src/tests.rs` — 141 test functions; the streaming
  suite (`:2288-2807`) already covers normal multi-period streaming, forged signatures, sequence
  replay, exact-message replay, period overlap, cap-and-degrade, exact-cap completion, fee split
  per period, `complete_and_payout` finalization of a streamed escrow, settle-exactly-once after
  streaming, and refund of only the unstreamed remainder.

### 1.5 Shipped: the bridge and the lease lifecycle

- `control-plane/internal/blockchainbridge/registrar.go` — the bridge's Ed25519 signer
  (`:95-99`), sudo-wrapped signed-extrinsic submission with nonce/tip/spec-version handling and
  bounded tip-bump retries (`submitSigned` `:328`, `signCall` `:490-504`, `:75-93`), the
  finalized-storage wait pattern (`EnsureLeaseActive` `:199`, `EnsureLeaseCompleted` `:114`), and
  the spec-version drift guard (`:53-56`).
- Lease identity: the Control Plane mints `workloads.lease_id` from
  `workload_lease_id_seq` (`control-plane/internal/workloadapi/postgres.go:364`,
  `migrations/000005_workload_lease_sequence.sql`, `UNIQUE` per workload at
  `migrations/000004_workloads.sql:12`) and creates the on-chain lease under that same id
  (`orchestrator.go:74` → `bridge.go:97-103` → `pallet-lease`'s `create_lease(lease_id, ...)`,
  `blockchain/pallets/lease/src/lib.rs:120-129`). So **off-chain `workloads.lease_id` and the
  on-chain `LeaseId`/escrow key are the same integer** — the correlation key this design relies on.
- `control-plane/internal/orchestrator/worker.go:430-453` — the STOPPING flow today:
  `StopAndConfirm` → overlay revoke → `EnsureLeaseCompleted` → `MarkStopped`. No payment step
  exists anywhere in it.

### 1.6 What is missing (the actual remaining scope of #51)

1. **No periodic usage collection** — `FetchUsageSummary` is unwired (§1.3).
2. **No evidence relay to chain** — nothing converts an accepted off-chain `MeteringSummary`
   (Unix seconds) into the on-chain struct (BlockNumbers) and submits `stream_settle`; nothing
   SCALE-encodes a `MeteringSummary` in Go at all.
3. **No terminal settlement** — the STOPPING flow never settles the escrow; `complete_and_payout`
   is never called.
4. **No funding flow** — `fund_escrow` is never called; no tenant-held on-chain key path exists
   yet (`walletlogin` is session auth, `control-plane/internal/walletlogin/`; ADR-029 §3 named
   real extrinsic signing as required, non-optional work). ADR-045 §1 (Accepted since this
   document was written) settles the signer: the tenant's own key becomes the lease's `consumer`
   and the natural escrow `payer` — §6 Q1.
5. **No degradation response** — nothing consumes `EscrowDegraded`/`EscrowStreamed`; the
   orchestrator cannot stop an under-funded tenant's workload.
6. **No relay idempotency/reorg handling** — no outbox, no finality-confirmed settlement state.
7. **Operational prerequisite**: with the shipped default `FeeBasisPoints = 100` and
   `TreasuryAccount` unset, *every* settlement call fails closed with
   `TreasuryAccountNotConfigured` (`lib.rs:1844-1845`). The dev chain must set a treasury or zero
   the fee before any of the above can succeed end-to-end (Slice 3).

---

## 2. Architecture decision: where does streaming accrual live?

### 2.1 The three options

- **Option A — on-chain accrual.** Accrual is an on-chain state machine extension of
  `pallet-escrow`: a per-tranche extrinsic pays out each verified metering period, bounded per
  call, idempotent per (lease, period); the Control Plane relays tranches.
- **Option B — off-chain accrual.** Accrual accumulates in Postgres from signed
  `metering_evidence`; the chain settles periodically or terminally via the existing
  `complete_and_payout`.
- **Option C — hybrid.** Off-chain evidence (shipped) plus on-chain accrual in bounded
  micro-units with a single settle.

### 2.2 Decision: **Option A** — and it is already the shipped reality

Option A is chosen, and the honest statement is that #183 already implemented its on-chain half
and this document ratifies that shape (§1.4) rather than proposing it. The remaining design work
(§3) is the Control Plane side that makes Option A operational end-to-end.

The decisive property of Option A: **the accrual ledger and the money ledger are the same object.**
`cumulative_charged` *is* the record of what has been paid; every cap check, refund, and dispute
arithmetic reads it (`lib.rs:552-563`). There is no second number anywhere that can disagree with
it. Options B and C each require a second accrual ledger (Postgres) whose relationship to the
on-chain money is only as good as off-chain code — precisely the dual-source-of-truth class of bug
this repository has already had to fix twice in this pallet (the reserve-contamination and
dispute-re-arming findings, documented at `lib.rs:26-68`).

### 2.3 Criterion-by-criterion rejection of B and C

| # | Acceptance criterion | A (on-chain, chosen) | B (off-chain accrual) | C (hybrid, single settle) |
|---|---|---|---|---|
| 1 | Accrual derives from attributable, verifiable measured usage — never provider self-reporting alone | **Met as to attribution; the correctness residual is stated, not claimed away (owner review, PR #254).** Every tranche is verified on-chain at payment time against the provider's registered key (`verify_and_charge`): the Ed25519 check proves *attribution* — these counters are the provider's own signed report — and the CP relays bytes the provider signed, it cannot assert an amount. It does **not** prove *correctness*: the usage figures remain provider self-reporting, which is ADR-029's accepted evidence model, with the tenant's once-only dispute (§3.6) as the only in-design backstop. **Named follow-up (out of this document's scope):** cross-check metered usage against independent validator round evidence (ADR-047's challenge/proof data; ADR-043 §3's own "Metering" row already anticipates "Agent-signed, validator-checked"), so correctness becomes verifiable too | Evidence is signed, but the *accrued payable* is a Postgres number; the chain only verifies at terminal settlement, so between settlements the provider is paid (or not) on the CP's word — the counterparty risk #51 exists to remove | Verified once, at the end; interim accrual trust story is B's, with worse cash flow for the provider |
| 2 | Integer, checked arithmetic consistent with `pallet-rewards`; no floats in the runtime path | `compute_charge` is `checked_*` u64, erroring on overflow (`lib.rs:1775-1804`), the same convention as `pallet-rewards` (`blockchain/pallets/rewards/src/lib.rs:126-136`, `ArithmeticOverflow` at `:86`) | Monetary arithmetic migrates into Go/Postgres bigint; a bug there is not constrained by consensus and not covered by the pallet's tested arithmetic | Same as A, plus a micro-units layer: extra precision machinery that no criterion asks for, since per-period charges are already exact integers |
| 3 | Accrual bounded per block; does not grow unbounded with lease count | No `on_initialize` hook; one `stream_settle` = O(1), independent of escrow count (`lib.rs:208-213`); the CP relay queue bounds *submission* rate (§3.10) | Chain work is zero, but the criterion is about the payment system: unbounded aggregation queries over `invoice_lines` grow with lease count, and "bounded" becomes a Postgres tuning question instead of a structural property | Same as A |
| 4 | Ends/disputes/early-terminates → settles exactly once; no double payment, no lost accrual | Structural: `sequence` monotonicity + `last_period_end` overlap + `Funded`-only state machine make replay impossible on-chain (tests `tests.rs:2402-2445`, `:2745`); over-cap periods cap-and-degrade instead of discarding verified usage (`lib.rs:138-156`) — no lost accrual | Exactly-once becomes a CP-only problem: the chain cannot dedupe what it never saw, so a CP bug (double submit, missed submit) is a double payment or lost accrual with no on-chain backstop | Single settle is a single point of failure: any period whose evidence is dropped at the end is lost accrual; disputes at the end freeze everything |
| 5 | Explicit interaction with escrow (#21) and slashing (#52) | Extends `pallet-escrow` in place — one custody model, one reservation released in steps (`lib.rs:92-108`); ADR-036's seam (`docs/adr/036-provider-slashing-economics.md:40-47`) is written against exactly this: streamed funds are the provider's, a slash burns bonded stake only | A second accrual ledger must be reconciled against escrow at every settlement — a new interaction surface neither ADR-029 nor ADR-036 anticipated | Two truths (Postgres accrual vs on-chain settle total) that must be reconciled by fiat |
| 6 | Under-funded tenant degrades the lease explicitly; no silent unpayable debt | `EscrowState::Degraded` + `EscrowDegraded` event are on-chain, unambiguous, and terminal for settling (`lib.rs:500-514`, `:820-825`); the CP's job (§3.8) is only to *act* on that signal | Degradation is a CP-side policy only: a CP bug keeps serving a tenant whose debt is unpayable, with nothing on-chain marking it | Terminal-only signal: the tenant can exhaust the cap with no mid-stream indication until the single settle fails |
| 7 | Tests: normal streaming, early termination, dispute mid-stream, insufficient balance, reorg before finality, settlement replay | Shipped pallet tests already cover 1-4 and 6 at chain level (§1.4); this design adds CP-side tests for 5 (reorg/finality) and the relay's replay classification (§3.4, §4) | All of it becomes CP test surface with no chain-level anchor | Split across both sides with the weakest guarantees of each |

### 2.4 The "bounded per block" question, answered precisely

The criterion could be misread as demanding a per-block accrual hook. It does not, and the design
should say so explicitly: a Substrate runtime iterating every open escrow once per block is
*exactly* the unbounded, lease-count-scaling work the criterion rules out (`lib.rs:72-76`). The
criterion's real demand — per-block work bounded and independent of lease count — is met by:

1. **No block hook at all.** Accrual advances only when an extrinsic is submitted.
2. **Per-extrinsic bound.** One `stream_settle` verifies one signature, does O(1) storage reads
   and writes, and moves at most `remaining_cap` — its weight does not depend on how many escrows
   exist.
3. **Per-(lease, period) idempotence.** At most one accepted accrual per evidence tranche, enforced
   on-chain (`sequence`, `last_period_end`).
4. **Submission-rate bound off-chain.** The CP relay worker is a bounded worker pool (§3.10) — the
   only component that can *create* per-block settlement load, and it is bounded by construction.

### 2.5 Alignment with ADR-043…049 (owner review, PR #254)

The design above predates the decentralization ADRs merged into `main` on 2026-12-08; this
subsection maps the owner's six review items to where each lands. Nothing below changes the
Option-A decision or the on-chain shape — all six are alignment of the *surrounding system* with
the accepted end-state architecture.

| # | Review item | Decision recorded here | Lands in |
|---|---|---|---|
| 1 | CP-kill end state (ADR-043, ADR-044) | `stream_settle` is permissionless, so the stated end state is the **Agent relaying its own signed evidence** via its `agent-chain` access (ADR-044 §1/§2/§4); the CP collector/relay of slices 1-2 is a **transitional** relayer, not a required one. One K-row added to the CP-kill story. | §3.11 |
| 2 | Funding signer (ADR-045) | `fund_escrow` is **tenant-signed** — the ADR-045 §1 tenant key (the tenant's own Ed25519/Sr25519 account, also the lease's `consumer`); the CP never signs for the tenant and never relays a modified extrinsic. Splitting funding into its own issue (option b) stays acceptable. | §3.1 funding line, §3.8, §4 Slice 3, §5 J4, §6 Q1 |
| 3 | Who pays the fee (ADR-046) | Provider pays when the Agent relays; the CP pays while it relays (transitionally). These calls are **not** ADR-046 §2 "mandatory" duties — no refund; the signer bears the fee. Reasoning in full. | §3.12 |
| 4 | Reward eligibility (ADR-047 Amendment 1) | The streaming relay **feeds reward eligibility** (escrow actually paid, no unresolved dispute, `DisputeWindow` elapsed, duration clipped to `last_period_end`); a stalled relay (J9's `failed_terminal`) costs the provider the rewards of the unsettled tail. | §3.13 (with §3.5's stalled-evidence path and §5 J9) |
| 5 | Dispute origin (ADR-049) | `resolve_dispute`: **root today, validator governance after ADR-049 Stage B** — the intended resolution flow is governance, not operator action. | §3.6, §6 Q4 |
| 6 | Criterion 1 wording | The on-chain Ed25519 check proves **attribution, not correctness**; §2.3 row 1 no longer claims the criterion fully met, states the residual, and names the follow-up (cross-check against ADR-047 validator round evidence). Wording only — no design change. | §2.3 row 1, §7 row 1 |

---

## 3. Detailed design

### 3.1 System overview

```
 Provider Agent                    Control Plane                                Chain (pallet-escrow, idx 17)
 ==============                    ==============                                ============================

 [funding — Slice 3 / open Q1]
 tenant wallet key ── signs raw fund_escrow(lease_id, provider,
                      max_charge, price, schema) ──▶ relayed UNMODIFIED ────▶ fund_escrow: reserves
   (ADR-045 §1 tenant key; CP transports bytes, never signs for                  max_charge from payer
    the tenant, never sees or holds the key — ADR-029 §3, ADR-045 §1)

 [streaming loop — Slice 1+2]
 GetUsageSummary (signed,          Collector (Slice 2): hourly pull per
   hourly periods, agent cursor) ◀── FetchUsageSummary            RUNNING workload with a funded escrow
                                  RecordUsage (#20, shipped):
                                    sig/bounds/lease cross-checks
                                    metering_evidence + invoice_lines   (one tx)
                                    + escrow_settlements outbox row     (same tx, §3.2)
                                  Relay worker (Slice 1):
                                    claim row (SKIP LOCKED)
                                    unix→block conversion (§3.3)
                                    SCALE-encode evidence, bridge-signs
                                    the extrinsic (direct signed call,
                                    NOT sudo — §5 judgment call J6)
                                                              ─────────────▶ stream_settle(lease_id, evidence)
                                                                                verify agent sig on-chain,
                                                                                compute period charge,
                                                                                repatriate (net of fee),
                                                                                EscrowStreamed{...}
                                                                                (or Degraded: cap + event)
                                  finality poll (registrar pattern) ◀── finalized block
                                    outbox → finalized;
                                    Degraded seen → orchestrator stops the
                                    workload explicitly (§3.8)

 [terminal / early termination — Slice 2]
 worker.go STOPPING:
   StopAndConfirm → final summary → RecordUsage → outbox(complete_and_payout)
                                                        ─────────────▶ complete_and_payout(last evidence)
                                                                          pays final period (cumulative-aware),
                                                                          unreserves true remainder,
                                                                          state = Completed
   → EnsureLeaseCompleted (shipped, unchanged)
```

Funding happens once per lease, before the workload starts; the streaming loop runs for the
lease's lifetime; the terminal step runs once, at stop. Every arrow to the chain is permissionless
and verifiable without trusting the CP: the evidence signature is the Agent's, checked on-chain
against the provider's registered key; the CP is a relayer, not an authority.

### 3.2 Data shapes

**On-chain: no new state.** The shipped `EscrowRecord` (§1.4) already carries everything streaming
needs. This is deliberate: keeping #51's remaining scope CP-only means no runtime migration, no
spec-version bump, and nothing for the main thread's runtime wiring to reconcile.

**Off-chain: one new table — the settlement outbox** (migration `000024_settlement_stream.sql`,
Slice 1):

```sql
CREATE TABLE IF NOT EXISTS escrow_settlements (
    settlement_id   uuid PRIMARY KEY,
    lease_id        bigint NOT NULL CHECK (lease_id > 0),
    sequence        bigint NOT NULL CHECK (sequence > 0),
    evidence_id     uuid NOT NULL REFERENCES metering_evidence (evidence_id),
    kind            text NOT NULL CHECK (kind IN ('stream', 'terminal')),  -- stream_settle vs complete_and_payout
    period_start    timestamptz NOT NULL,   -- Unix-second periods as accepted off-chain
    period_end      timestamptz NOT NULL,
    charge_total    bigint NOT NULL CHECK (charge_total >= 0),  -- off-chain computed charge (audit copy)
    onchain_start   bigint,                 -- filled at conversion time (§3.3), nullable until submitted
    onchain_end     bigint,
    status          text NOT NULL DEFAULT 'queued' CHECK (status IN
                      ('queued','submitting','finalized','superseded','failed_terminal')),
    tx_hash         bytea,
    block_number    bigint,
    block_hash      bytea,                  -- finalized-block hash, for reorg detection (§3.9)
    attempts        integer NOT NULL DEFAULT 0,
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (lease_id, sequence)             -- the dedupe key; ON CONFLICT DO NOTHING on enqueue
);
CREATE INDEX IF NOT EXISTS escrow_settlements_pending_idx
    ON escrow_settlements (status, created_at) WHERE status IN ('queued','submitting');
```

Properties, each tied to a criterion:

- `UNIQUE (lease_id, sequence)` is the **exactly-once enqueue key**: a retried or duplicated
  `RecordUsage` (OutcomeDuplicate is expected traffic, `service.go:41-46`) cannot create a second
  settlement row. The chain's own dedupe (`sequence` + `last_period_end`) is the second,
  independent layer (§3.4).
- `kind` decides which extrinsic the relay submits; a workload's *last* period (workload in
  STOPPING/COMPLETED) is enqueued `terminal`, everything else `stream` (§3.5).
- `evidence_id` FK keeps the "invoices reproducible from source evidence" property
  (`000016`'s own header comment) intact across the chain boundary: every on-chain payout traces
  to exactly one archived, signed evidence row.
- Status machine: `queued → submitting → finalized`; `submitting → queued` on a detected reorg
  (§3.9); `submitting → superseded` when the chain rejects because the evidence was *already
  accepted* (another relayer got there first, or our own pre-reorg inclusion survived) — that is a
  success for the accrual, not a failure (§3.4); `failed_terminal` only for rejections that can
  never succeed on retry (e.g. `MeteringSchemaVersionMismatch`, `LeaseDoesNotExist`), each
  operator-visible, never silently dropped — the same "reject/quarantine, never silently drop"
  discipline #20 established.

**Correlation keys — and a deliberate non-unification.** The off-chain `evidence_hash` (SHA-256
over domain-separated bytes, `signing.go`) and the on-chain `evidence_hash` (blake2_256 over the
SCALE encoding, `lib.rs:1102`/`:1647`) are **different hashes of different encodings and stay
that way** — `000016`'s comment (`:65-72`) already flags the coordination need. This design's
answer: correlate on **`(lease_id, sequence)`**, which both sides share and both sides enforce
monotonically, and carry each domain's hash in its own ledger for its own audit purpose. Forcing
one hash algorithm across the Rust/Go boundary would mean re-deriving the on-chain encoding in Go
for no operational gain. `EscrowStreamed.evidence_hash` remains the chain-side handle; the
outbox's `evidence_id` is the off-chain handle; `(lease_id, sequence)` joins them.

### 3.3 Evidence relay: Unix seconds → BlockNumber conversion

The proto delegates this conversion to the relay path (§1.3); here is the design that discharges
it.

> **Postscript (revision 2, PR #254 review).** Two merged changes supersede most of this section
> as *specification*: #234/#248 moved `pallet-escrow`'s on-chain `MeteringSummary` to carry the
> Agent's signed Unix-second period endpoints and `workload_id` verbatim — the signed bytes and
> the on-chain-verified bytes are now the same bytes (`METERING_SIGNING_DOMAIN`,
> `blockchain/pallets/escrow/src/lib.rs:242`; the period bound is compared in raw seconds) — so
> the **signed payload needs no conversion at all**; and slice 1 (#235) shipped the relay. The
> mapping below therefore survives only as CP-side bookkeeping for settlement records and
> pre-submission sanity bounds (`control-plane/internal/blockchainbridge/escrow.go`), whose slot
> derivation also corrected this section's 6 s assumption against the real dev-chain block time.
> Read the rest as design history, not instruction; §3.11's Agent-relays-itself end state makes
> the CP-side conversion moot in any case.

- **Mapping.** The CP reads a finalized header (block `N0`, timestamp `T0`) and maps
  `block(ts) = N0 + floor((ts - T0) / slot)`, with `slot = 6s` — the chain's Aura slot time (the
  runtime's own comments consistently size windows in "~1 day at 6s blocks", e.g.
  `blockchain/runtime/src/lib.rs:220-235`; `deployments/docker-compose.yml:141-143` confirms real
  Aura production + GRANDPA finality). The anchor is re-read at the start of every relay batch, so
  drift accumulates over at most one batch, not over the lease's lifetime. Block numbers are
  `u32` at today's runtime; the encoder re-verifies this at implementation time and fails closed
  on mismatch (same discipline as the spec-version drift guard, `registrar.go:53-56`).
- **Pre-submission checks** (fail before wasting a transaction): `onchain_end >= onchain_start`;
  `onchain_end - onchain_start <= EscrowMaxMeteringPeriod` (14,400); `sequence > last accepted
  sequence for this lease` per the outbox; `lease_id` fits `u64` (PG bigint is signed — the value
  comes from a positive sequence, so this is a formality, checked anyway).
- **Why conversion error cannot change what is paid.** The on-chain charge is computed from the
  signed *usage counters* (`compute_charge`, `lib.rs:1775-1804`), never from the period length.
  Period fields feed only bounds and overlap checks. So a conversion off by a block can at worst
  cause a *rejection* (overlap/bounds) — never a mispriced payout. The security of the amount
  rests entirely on the Agent's Ed25519 signature over Unix-second periods, verified on-chain;
  the conversion is CP-side bookkeeping. This is the load-bearing argument for keeping the
  mapping simple instead of building a drift-proof clock protocol.
- **Boundary continuity.** The Agent's cursor makes periods contiguous in Unix seconds
  (`period_start = previous period_end`, `local_state.rs:344-365`), and the on-chain overlap check
  accepts `period_start == last_period_end` (`tests.rs:2469`), so contiguous conversion is
  accepted by construction.

### 3.4 Idempotence and exactly-once

Three independent layers, each sufficient on its own for "no double payment":

1. **Enqueue (off-chain).** `UNIQUE (lease_id, sequence)` + `ON CONFLICT DO NOTHING` inside the
   same transaction as evidence acceptance. A duplicated collection, a CP crash-restart replaying
   a batch, or an Agent resubmission (OutcomeDuplicate) produces at most one outbox row.
2. **Submission (CP relay).** The relay worker claims rows `FOR UPDATE SKIP LOCKED` (the same
   claim pattern `migrations/000007_workload_worker_claims.sql` established for the orchestrator),
   so two CP instances never submit the same row concurrently. A crash between "submitted" and
   "recorded" is recovered by the chain-side layer: a resubmission of the same evidence is
   rejected as `EvidenceSequenceReplay` and classified `superseded` (§3.2) — the money moved at
   most once.
3. **Acceptance (chain).** `sequence > last_evidence_sequence`, `period_start >= last_period_end`,
   and `state == Funded` (`verify_and_charge`, `lib.rs:1745-1761`) — shipped and tested, including
   the exact-message replay case (`tests.rs:2424`).

**"No lost accrual"** is covered by: the Agent's persistent cursor (a CP outage delays collection,
never drops a period — periods are bounded by the 3600 s cap and the Agent keeps producing); the
`superseded` classification (a rejection because the evidence is already on-chain is a success);
and cap-and-degrade instead of discard for over-cap periods (`lib.rs:138-156`). The one
acknowledged loss path: evidence that arrives *after* the escrow reached a terminal state is
rejected by the chain, and the payer's refund window is the safety net — the same "late evidence
never becomes silent billable success" rule ADR-029 §6 already established, now with the provider
protected symmetrically by the `last_streamed_at` refund anchor (`lib.rs:1138-1150`): an actively
streaming lease cannot be refunded out from under the provider.

**Replay of a settlement message (criterion 7).** Two distinct cases, both handled:
(a) the *chain* receives a replayed evidence message → rejected on-chain (shipped tests);
(b) the *CP* receives/reprocesses a settlement directive twice (e.g. an operator re-triggering, or
a queue redelivery) → the outbox key and the claim make the second attempt a no-op or a
`superseded` transition. Neither can move funds twice.

### 3.5 Terminal settlement and early termination

Wiring point: `worker.go`'s STOPPING branch (`:430-453`), between `StopAndConfirm` and
`EnsureLeaseCompleted`:

1. After the Agent confirms the container stopped, the CP pulls one final `GetUsageSummary` for
   the workload (the Agent's cursor guarantees it covers `[last_period_end, stop]`; the Agent is
   still serving after container stop — usage reporting is independent of the workload lifecycle).
2. `RecordUsage` accepts it (shipped) and the outbox enqueues it with `kind = terminal`.
3. The relay submits `complete_and_payout` with that final evidence: it pays the final period
   (cumulative-aware cap check, `lib.rs:1044-1049`), unreserves the true remainder
   (`:1093-1100`), and sets `Completed`.
4. **Idempotent-terminal rule:** if the escrow is already `Completed` (streaming exhausted
   `max_charge` exactly — `lib.rs:1660-1664`) or `Degraded`, `complete_and_payout` returns
   `EscrowNotFunded`; the CP classifies that as *success* (the accrual is fully settled; there is
   nothing left to pay or refund) and proceeds to `EnsureLeaseCompleted`. This is what makes the
   terminal step safe to retry forever.
5. **Bounded wait, honest failure:** the final summary is pulled with bounded retries (a few
   attempts over minutes — the Agent's evidence is durable in its sled cursor, so a slow Agent
   still produces it). If it never arrives, the outbox row goes `failed_terminal`, the lease
   completion proceeds anyway (a stalled payment must not brick the lease lifecycle), and the
   payer's `RefundWindow` self-service refund (`lib.rs:1129-1180`, anchored at `last_streamed_at`)
   is the documented safety net for both sides.
6. **Early termination is the same path, cheaper:** stop at any point → the final period covers
   actual usage to the stop instant → nothing is charged for the unspent remainder (it is simply
   unreserved). This is the "early termination is cheap for both sides" property the issue asks
   for, and it costs no new mechanism — it is `stream_settle`'s per-period payout plus the
   existing `complete_and_payout` terminal step.

Ordering note: the escrow pallet checks only `LeaseExists` (at funding, `lib.rs:961-964`) and
never reads lease state, so terminal settlement does **not** need to wait for
`EnsureLeaseCompleted`; the design keeps them sequential only for a clean STOPPING narrative.

### 3.6 Dispute path (mid-stream and terminal)

- **Raising:** unchanged on-chain — either party, from `Funded` at any time (mid-stream
  disputes need no new arm, `lib.rs:172-175`), or once post-settlement within `DisputeWindow`
  (300 blocks ≈ 30 min), one dispute per escrow lifetime (`disputed_once`, `:1182-1239`).
  Off-chain, #20's `metering_disputes` table (`000016:149`) is the human-inspectable record;
  `metering.Service.RaiseDispute` (`service.go:373-393`) already exists.
- **During a mid-stream dispute:** the escrow is `Disputed`, so `stream_settle`/`complete_and_payout`
  fail `EscrowNotFunded` — collection continues off-chain (evidence keeps landing in
  `metering_evidence`/`invoice_lines`), the relay worker holds those rows `queued` (it must not
  spam doomed submissions: on `EscrowNotFunded` for a *disputed* escrow the row stays `queued`
  with a backoff, not `failed_terminal`), and the CP surfaces the dispute to operators.
- **Resolution:** `resolve_dispute` is `EnsureRoot`-gated **today** (the sole sudo surface in the
  pallet, ADR-029 §4.5), and ADR-049 migrates `DisputeOrigin` to validator governance in its
  **Stage B** — the adjudication-origin migration
  (`docs/adr/049-decentralized-identity-governance-validators.md:276`, `:478-484`) that also
  closes ADR-047 Amendment 1's named residual. So: **root today, validator governance after
  ADR-049 Stage B**; either way it is not automated by the CP, and the intended resolution flow is
  governance adjudication, not operator action (Q4). Streaming-aware arithmetic is shipped:
  `PayProvider` may not go below `cumulative_charged` (`PayoutBelowAlreadyStreamed`) and only ever
  moves the still-reserved remainder; `RefundPayer` returns only the remainder plus the bounded
  reliability penalty. The CP's job post-resolution: read the terminal `DisputeResolved` event
  (point-read, §3.8's mechanism), mark the outbox rows for that lease accordingly, and let the
  orchestrator's state reflect the resolution.
- **Degraded + dispute:** `Degraded` is disputable exactly once within `DisputeWindow` like any
  settled state (`lib.rs:1208-1225`, tested); resolving it follows the same rules. (The #184
  informational finding about `shortfall` reporting on settled-escrow disputes is tracked
  separately and does not change this design.)

### 3.7 Slashing interaction (#52 / ADR-036) — what happens to streamed funds

The question the criterion asks — "what happens to streamed funds when a provider is later
slashed for the same period" — has a shipped, explicit answer that this design ratifies and does
not extend:

- **Streamed funds are the provider's.** Once `stream_settle`/`complete_and_payout` repatriates a
  period's charge, it has left the escrow's reservation and is outside `pallet-escrow`'s reach
  (`lib.rs:184-206`). ADR-036 honored that seam exactly: a slash burns the provider's **bonded
  stake** (`slash_reserved`-style burn, `docs/adr/036-provider-slashing-economics.md:176`), never
  funds already repatriated through escrow (`:40-47`).
- **"For the same period" does not exist as a clawback concept, by design.** ADR-036 slashes on
  *consecutive availability-round breaches* (3 consecutive rounds below the 8,000 bps confidence
  threshold, `:170-172`), which is a different time axis from lease metering periods. There is no
  per-period correlation between a streamed payment and a slashable breach, and #51 deliberately
  does not invent one: adding a clawback would require re-opening the custody boundary ADR-029
  §3/§9 and ADR-036 both closed. The economic deterrent for "delivered badly while being paid" is
  the existing stack: `pallet-rewards` scales rewards linearly by availability, degraded delivery
  reduces streamed charges (the provider is paid for *measured* usage only — under-delivery pays
  less automatically, ADR-029 §9 "Under-delivery paid in full"), upheld disputes penalize
  reliability, and sustained non-delivery gets slash-eligible via availability rounds.
- **Role separation is enforced both directions** (shipped): an escrow payer may not be a bonded
  provider (`PayerIsBondedProvider`, `lib.rs:973-978`) and `bond_stake` refuses accounts with open
  escrows (`runtime/src/lib.rs:325-335`) — so a provider's slash can never touch a tenant's
  reserved `max_charge` through the shared untagged reserved balance (the #160 contamination
  class), and vice versa.
- **What #51 adds here: nothing on-chain, one off-chain note.** The CP's dashboard/audit view must
  present a lease's history as: streamed payouts (from `EscrowStreamed`/outbox) + terminal
  settlement + any independent slash events (from `pallet-provider-slashing`), with no implied
  netting between them. That is a reporting requirement, not a mechanism.

### 3.8 Under-funded tenant: explicit degradation

Two halves — the on-chain signal (shipped) and the CP response (this design):

- **On-chain (shipped):** a period whose verified charge exceeds `max_charge - cumulative_charged`
  pays the affordable remainder, moves the escrow to terminal `Degraded`, emits
  `EscrowDegraded { capped_amount, requested_amount }`, and blocks all further settling
  (`lib.rs:138-156`, `:1600-1611`, `:1655-1664`). There is no negative balance, no unchecked
  subtraction, no silent debt — the requested-but-unpayable amount is recorded in the event, not
  owed anywhere.
- **CP detection:** the relay worker sees `EscrowDegraded` in the events of its own submitted tx
  for free; for completeness (escrows are permissionless — a payer or third party may fund or
  settle outside the CP), the CP also point-reads `Escrows` storage for the leases *it knows
  about* (its own `workloads.lease_id` set — bounded by the CP's own knowledge, never a full
  storage scan, so the "bounded, doesn't grow with lease count" property holds off-chain too) on
  each collection batch. A lease whose escrow reads `Degraded` (or `Completed`/`Refunded` while
  the workload is still RUNNING) triggers the response below.
- **CP response (explicit, never silent):** the orchestrator transitions the workload through the
  existing STOPPING flow (§3.5's terminal path still runs — the affordable remainder is settled
  and refunded honestly) with a dedicated, user-visible reason: `PAYMENT_FUNDS_EXHAUSTED`. The
  tenant sees "your prepaid funds are exhausted; the workload was stopped", not a mystery
  termination. New workload reason/code plumbing follows the existing retry-code pattern
  (`worker.go:466+` `w.retry` codes).
- **Pre-emptive soft signal (judgment call, optional):** the CP can project spend from
  `cumulative_charged` vs `max_charge` (both known: outbox sums + the `EscrowFunded` event) and
  warn the tenant at a threshold (e.g. 80%) before the hard cap. Product decision — open question
  Q3; the criterion is satisfied without it, because the on-chain degradation is explicit at 100%
  regardless.
- **Funding-time honesty:** `fund_escrow` already rejects dust (`MinEscrowAmount` = 100,
  `lib.rs:957-960`); the funding UX (Slice 3/Q1) should surface `max_charge` as an explicit
  tenant-chosen ceiling with a suggested value derived from the price schedule × expected
  duration, so "under-funded" is a visible tenant decision at funding time, not a surprise at
  runtime. The signer of that funding call is settled by ADR-045 §1: the tenant's own key —
  never a CP-held one (§4 Slice 3, §6 Q1).

### 3.9 Finality and reorg

- **Finality-gated state transitions.** The relay worker follows the registrar's established
  pattern (`registrar.go:114-116`, `:526+`): a settlement is `submitting` until its inclusion
  block is *finalized* (GRANDPA), then `finalized` with block number+hash. Only finalized state
  drives CP decisions (degradation response, terminal classification) — nothing reads a
  just-submitted tx's effect.
- **Reorg before finality.** If the worker recorded an inclusion that a reorg then reverted
  (detected by block-hash mismatch on the next poll, or by the tx vanishing from the fork), the
  row returns to `queued` with `attempts++` and is resubmitted with a fresh nonce. Double payment
  is impossible across the reorg because layer 3 (§3.4) is chain-side: if the original inclusion
  somehow survived on the winning fork, the resubmission is rejected `EvidenceSequenceReplay` and
  classified `superseded`.
- **Reorg after finality** cannot undo a payout (that is what finality means here); the
  `DisputeWindow`/`dispute_escrow` path remains the only post-hoc correction, as shipped.
- **Test model.** No multi-node harness exists anywhere in this repo for escrow; #183's reorg
  testing used a two-independent-forks model, and this design keeps that model for the CP-side
  reorg tests (fork A includes, fork B wins without it, worker resubmits, exactly-once holds).
  Flagged honestly as a model, not a live reorg (§4, Slice 1 tests).

### 3.10 Bounds (chiffrées)

| Quantity | Value | Source / enforcement |
|---|---|---|
| Metering period (off-chain) | ≤ 3,600 s | `service.go:20`, `agent-api lib.rs:118` |
| Metering period (on-chain bound) | ≤ 14,400 blocks (~24 h at 6 s) | `runtime/src/lib.rs:235` `EscrowMaxMeteringPeriod` |
| Clock-skew tolerance on `period_end` | ±5 min | `service.go:26` |
| Collection cadence | hourly per workload (aligned to the 3,600 s period cap), staggered | new Collector (Slice 2); judgment call J5 |
| Max payout per `stream_settle` call | `max_charge − cumulative_charged` (remaining cap); over-cap → `Degraded`, never more | `lib.rs:1598-1611` |
| Max accrual per escrow lifetime | `max_charge` (tenant-chosen at funding, ≥ 100) | `lib.rs:957-960`, reservation at `:980-981` |
| Per-block chain work from streaming | 0 hooks; one extrinsic's O(1) work per submitted `stream_settle`, independent of escrow count | `lib.rs:208-213`, `WeightInfo::stream_settle` `:352-354` |
| CP relay concurrency | ≤ 1 in-flight tx per lease; global pool ≤ 4 (tunable constant) | new relay worker (Slice 1); judgment call J7 |
| Escrows per lease | exactly 1 (`EscrowAlreadyFunded`) | `lib.rs:953-956` |
| Disputes per escrow | exactly 1 lifetime (`disputed_once`) | `lib.rs:1182-1239` |
| Refund window | 14,400 blocks (~24 h) since `last_streamed_at` (or `funded_at`) | `lib.rs:1138-1150`, `runtime/src/lib.rs:225` |
| Dispute window post-settlement | 300 blocks (~30 min) | `runtime/src/lib.rs:228` |
| Protocol fee | default 100 bps, hard cap 2,000 bps, split per streamed period | `lib.rs:677-690`, `runtime/src/lib.rs:250`; treasury must be set or fee 0 (prereq, §1.6.7) |
| Sequence space | u64 per escrow; outbox `UNIQUE(lease_id, sequence)` | `lib.rs:597-599`, §3.2 |
| Relay retry policy | bounded attempts per row before `failed_terminal` classification; tip-bump retries inherited from `submitSigned` (≤ 3 bumps, tip ≤ 100) | `registrar.go:75-93` |

### 3.11 CP-kill end state: the Agent relays its own settlement evidence (ADR-043/044)

`stream_settle` and `complete_and_payout` are permissionless (`ensure_signed`; any relayer
holding the Agent's signed evidence may submit — ADR-029 §4.2/§9's design, which §2.2 ratified).
The stated end state under ADR-043 is therefore:

- **The Agent relays its own signed evidence** through its `agent-chain` access: the embedded
  light client reading finalized state only (ADR-044 §1 — never a third-party RPC), submitting
  provider-signed extrinsics bounded to the leases naming this provider (ADR-044 §2's write-set
  discipline), in the Phase B posture where the Control Plane is not on any required path
  (ADR-044 §4). The Agent's identity key already signs extrinsics (ADR-044 §7's key reuse;
  Ed25519, per ADR-048's curve rule), and the evidence signature is the Agent's own — relaying one's
  own signed report is not a new trust and grants no new authority. `complete_and_payout`'s
  terminal step is in the same class: the Agent can submit the final period itself.
- **The CP collector and relay of slices 1-2 (§3.1-§3.5) are a transitional relayer, not a
  required one.** They exist because the Agent has no chain access yet; their removal is a
  configuration change, not a migration. Everything they do — conversion bookkeeping (§3.3),
  outbox dedupe (§3.4), finality gating (§3.9) — has a chain-side equivalent that works without
  them, because the exactly-once and Degraded properties are on-chain properties (§2.2), not CP
  properties.
- **Degradation response honesty:** with the CP down there is no CP to stop an under-funded
  tenant's workload (§3.8). In the end state that response belongs to the parties: the tenant
  stops its own workload with its own key (ADR-045 §5; ADR-043 K5), and the Agent can act on the
  same on-chain `EscrowDegraded` signal. The CP's stop is a convenience layered on an on-chain
  fact, never the only path to it.

The CP-kill story gains one row, in ADR-043 §2's K-row style (extending its K7 and §3's
"Metering — Agent-signed, validator-checked ... settled by escrow" row):

| # | Flow | Passes when |
|---|---|---|
| K7 (streaming extension) | Streaming payments | With the Control Plane down, the Agent relays its own signed metering evidence through `agent-chain` and the escrow settles period by period; the tenant funds, disputes, and stops with its own wallet (ADR-045 §1). Accrual, exactly-once, fee-bearing submission (§3.12), and Degraded behavior are unchanged — they are chain properties |

### 3.12 Who pays the settlement fees (ADR-046)

Once ADR-046 §1's `ChargeTransactionPayment` lands (replacing `ChargeTip`, fees burned), every
`stream_settle` and `complete_and_payout` costs its signer a fee (base + length + weight). Who
bears it, per ADR-046 §5's rule — *"Relayer of a signed extrinsic: nothing — the signer pays"*:

- **End state (Agent relays, §3.11): the provider pays.** The Agent signs with the provider key
  (ADR-044 §7), so the provider is the signer and the fee is its cost of getting paid —
  economically coherent, since the provider is the beneficiary of every settled period. ADR-046
  §2's operational-float rule applies: the provider keeps a small free balance next to its bond
  and reports degraded when it falls below the threshold, never failing silently.
- **Transitional period (CP relays, slices 1-2): the Control Plane pays** — ADR-046 §5's bridge
  row: *"fees for every call it relays, like any signer"*, with nothing free. Its account must be
  funded (as it already is at genesis on the local testnet), and this is exactly the "custodial
  path's cost made visible" ADR-046 intended.
- **Tenant funding is untouched by this:** `fund_escrow`'s fee is the tenant's as signer, on top
  of the `max_charge` it reserves (ADR-046 §5's tenant row).

**Mandatory? No — and the reasoning matters.** ADR-046 §2's refund rule covers *duties*:
extrinsics *"the protocol needs a specific party to submit"*, where *"charging an honest party for
doing its job would push it to skip the job"* — charged up front, refunded on success
(`Pays::No` post-dispatch). Its table enumerates them: `confirm_deployed_by_provider`, the Phase
B failure report, `submit_response`, `submit_heartbeat`, `submit_proof`/`submit_score`. Every
entry is a call *some specific party is obligated to make* for the protocol to function.
`stream_settle`/`complete_and_payout` are not that class and should not join it:

1. They are **relays of provider-signed evidence, not transactions the protocol obligates anyone
   to submit.** The protocol functions without any particular signer: the chain accepts the
   evidence from whoever holds it, and the beneficiary (the provider) has a direct economic
   incentive to submit its own — the duty rationale ("honest party would skip the job") does not
   exist, because the party whose job it is gets paid for doing it.
2. They are not tenant-mandatory either: the tenant's only payment obligations are funding the
   escrow and its dispute rights, both already covered without refunding anyone else's relays.
3. **No-refund is the correct anti-spam posture here.** ADR-046 §2's principle — *"A duty that
   fails, or repeats one already recorded, keeps its fee. Spam therefore costs money"* —
   generalizes without any duty classification: a replayed, overlapping, or otherwise rejected
   settlement attempt keeps its fee, so spamming settlement submissions costs the spammer money
   exactly as duties do, while honest successful relays are self-funded by their beneficiary.

Recorded decision: **not mandatory, no refund, the signer bears the fee.** Should the owner later
conclude settlement liveness *is* a protocol duty (e.g. to guarantee settlement when both provider
and CP are unavailable), the change is additive and pallet-free: add the calls to ADR-046 §2's
table with "refunded when it records a new period" — the refund is a `Pays::No` post-dispatch
decision, not an escrow change.

### 3.13 The streaming relay feeds reward eligibility (ADR-047 Amendment 1)

Provider rewards are no longer independent of payments. ADR-047 Amendment 1 (Accepted
2026-12-08) conditions a provider's reward on the escrow having been **actually paid by the
tenant**: a tenant-signed lease; an escrow whose `payer` is the lease's `consumer`; settled in the
provider's favour — `Completed`, **or `Degraded` for a streaming escrow**, never `Refunded`; the
dispute window closed (`now > settled_at + DisputeWindow`); any dispute resolved in the
provider's favour; and `cumulative_charged` non-zero, with the rewarded duration **clipped to
`last_period_end`** (`docs/adr/047-validator-driven-challenges-and-derived-rewards.md:123-125`,
`:244-252`). Consequences for this design, recorded as dependencies:

- **The streaming relay is what feeds reward eligibility.** Every accepted `stream_settle`
  advances exactly the fields Amendment 1 reads — `cumulative_charged` and `last_period_end`. A
  lease whose streaming never happens earns rewards for nothing beyond whatever terminal
  settlement occurred; the relay is not just a payment path, it is the rewards input path.
- **A stalled relay costs the provider rewards.** J9's `failed_terminal` path (final evidence
  never arrives, §3.5) leaves the escrow's tail unsettled: `last_period_end` stops short,
  `cumulative_charged` stays below what was actually delivered, and the reward duration clips to
  the last settled period. The same stall that costs the provider its payout costs it the
  rewards of the unsettled tail — one honest consequence, not two bugs: the provider's incentive
  is to keep evidence flowing and its fee float funded (§3.12). The refund-window fallback still
  protects the *payer* in that scenario; it does not recover the provider's reward.
- **Degraded counts as paid.** A streaming escrow ending `Degraded` satisfies Amendment 1's
  "settled in the provider's favour" (`:245`) — the cap does not zero reward eligibility for the
  settled portion. This matters for §3.8's under-funded case: the tenant's exhaustion costs the
  provider future periods, not the reward for periods already verifiably delivered.
- **Disputed leases wait on governance.** A disputed escrow blocks reward settlement until
  resolution (`:247`), and the resolution origin migrates to validator governance with ADR-049
  Stage B (§3.6) — reward timing for disputed leases now depends on governance latency. Named
  here so neither this design nor ADR-047 hides it; ADR-049 §2 is the ADR that closes Amendment 1's
  own named residual on this point.

---

## 4. Implementation plan — three reviewable slices

Constraint honored throughout: **no slice touches `blockchain/runtime/src/lib.rs`** (the runtime
is already wired for streaming; if implementation discovers a runtime gap, it escalates to the
main thread, which owns that file). No slice modifies any pallet — the shipped shape is ratified.
No slice touches `provider-agent/**` or `protocol/proto/**` (the Agent already produces signed
summaries; the proto already carries everything the relay needs).

### Slice 1 — Settlement relay foundation (CP ⇄ chain, no new policy)

**Files:**
- `control-plane/migrations/000024_settlement_stream.sql` (+ `ROLLBACK.md` entry) — the
  `escrow_settlements` outbox (§3.2).
- `control-plane/internal/blockchainbridge/scale.go` (+ test) — minimal SCALE encoder for the
  `stream_settle`/`complete_and_payout` call arguments: `MeteringSummary` as a SCALE tuple in
  declaration order (`lease_id u64, sequence u64, period_start u32, period_end u32, cpu u64,
  ram u64, storage u64, egress u64, ingress u64, gpu u64, schema u16, signature [u8;64]`), wrapped
  in the call envelope. Hand-rolled like `registrar.go`'s existing byte assembly, with golden
  vectors cross-checked against the pallet's own encoding expectations.
- `control-plane/internal/blockchainbridge/escrow.go` (+ test) — the relay: outbox claim
  (`FOR UPDATE SKIP LOCKED`), unix→block conversion with a finalized-header anchor (§3.3),
  pre-submission bounds checks, submission via `Registrar.submitSigned` (direct signed call —
  judgment call J6), finality poll, status transitions including `superseded`/reorg-requeue
  classification, and a narrow event reader for `EscrowStreamed`/`EscrowDegraded` on its own txs.
- `control-plane/internal/metering/service.go` (+ `postgres.go`) — extend the acceptance
  transaction to enqueue the outbox row atomically with evidence acceptance (`ON CONFLICT DO
  NOTHING`); no behavior change for rejected outcomes.
- Wiring: a new small runner (cmd or supervisor registration following the existing component
  pattern) that starts the relay worker when a chain endpoint is configured; disabled by default
  so nothing changes for existing deployments until opted in.

**Tests (Slice 1):**
- SCALE encoder golden vectors (hand-computed + a fixture generated from the pallet's test
  harness expectations); u32 block-number assumption guard test.
- Converter: anchor math, period boundaries, drift tolerance, over-bound rejection.
- Outbox: unique-key idempotence (duplicate enqueue), claim exclusivity (two workers, one row),
  status machine transitions including reorg-requeue and `superseded`.
- Relay against a mock/fork chain: happy-path `stream_settle` inclusion → `finalized`; replayed
  evidence → `EvidenceSequenceReplay` → `superseded` (money moved once); two-fork reorg model
  (§3.9): inclusion on losing fork → requeue → resubmit → exactly-once.
- `go test ./...` + `make lint` green; no runtime/pallet changes in the diff.

### Slice 2 — Collection, terminal settlement, degradation response

**Files:**
- `control-plane/internal/metering/collector.go` (+ test) — the periodic collection scheduler
  (the follow-up #20 explicitly scoped out, `agentmanager/client.go:196-200`): for each RUNNING
  workload with a funded escrow, `FetchUsageSummary` → `RecordUsage` hourly, staggered by
  `hash(workload_id)`; no new claim machinery needed — double-collection is safe by construction
  (judgment call J5: `RecordUsage`'s sequence dedupe + the outbox key make it idempotent, so
  multi-instance CP correctness does not depend on collector exclusivity).
- `control-plane/internal/orchestrator/worker.go` (+ test) — STOPPING branch (§3.5): final
  summary pull with bounded retries → `RecordUsage` → outbox(`terminal`) → bounded wait for
  finalization → `EnsureLeaseCompleted` (unchanged) → `MarkStopped`; `EscrowNotFunded` classified
  as terminal success; stalled-final-evidence path logs + proceeds + `failed_terminal` visibility.
- `control-plane/internal/orchestrator/` degradation response (§3.8): consume the relay's
  `Degraded` signal (own-tx events + periodic point-reads of known leases) → STOPPING transition
  with reason `PAYMENT_FUNDS_EXHAUSTED`, user-visible via the existing workload state/reason
  plumbing; dispute-held rows surface to operators (no automation of `resolve_dispute`).
- Dashboard/API (thin): expose per-lease settlement history (outbox rows + terminal escrow state)
  so "what happened to my money" is inspectable — reporting only, per §3.7.

**Tests (Slice 2):**
- Collector: mock Agent gRPC server; hourly pull produces evidence + outbox row; duplicate pull
  produces no new row; stopped workloads are not collected; stagger keeps per-batch load bounded.
- STOPPING flow: normal stream → stop → terminal `complete_and_payout` → `Completed` + remainder
  refunded (asserted via chain state in the integration env); stream-exhausted escrow →
  `EscrowNotFunded`-on-complete = success path; agent-silent stop → bounded wait → lease still
  completes, row `failed_terminal`, refund window is the documented fallback.
- Degradation: fund a small `max_charge`, stream past the cap → `EscrowDegraded` → workload
  stopped with `PAYMENT_FUNDS_EXHAUSTED`, no further `stream_settle` attempted; mid-stream
  dispute → rows held `queued` with backoff, operator-visible, resolution reflected post-hoc.
- Early termination e2e (criterion 7): stream 2 periods, stop early, final settle, assert total
  paid == measured usage × price, remainder refunded, exactly once.

### Slice 3 — Funding flow, dev-chain operations, full e2e

**Files / scope (contingent on Q1's answer — see §6):**
- Funding flow: tenant-signed raw `fund_escrow` extrinsic using the **ADR-045 tenant key** — the
  tenant's own Ed25519/Sr25519 account, which ADR-045 §1 makes the lease's `consumer` and the
  natural escrow `payer` (Ed25519/sr25519 per ADR-048's curve rule) — constructed and signed
  client-side and relayed **unmodified** at most. The CP never signs for the tenant, never sees or
  holds the key, and never relays a modified extrinsic (ADR-029 §3 and ADR-045 §1's hard
  requirements; owner review, PR #254). Splitting funding into its own issue (option b) remains
  acceptable for review size; **whichever slice ships it uses the ADR-045 tenant key, never a
  CP-held one.** Slices 1-2 can meanwhile be tested against escrows funded by a test payer key.
- Dev-chain bootstrap (`deployments/`): set `TreasuryAccount` or `FeeBasisPoints = 0` (prerequisite
  §1.6.7 — without one of these, every settlement fails closed), fund the test payer, document
  the streaming scenario in the local testnet scripts.
- `tests/e2e/`: the full criterion-7 suite against the real dev chain: normal streaming (≥ 3
  periods), early termination, dispute mid-stream + `EnsureRoot` resolution (PayProvider ≥
  cumulative; RefundPayer returns only remainder), insufficient balance → `Degraded` → explicit
  stop, reorg-before-finality (two-fork model, §3.9), settlement-message replay (chain-level and
  CP-level, §3.4).
- `make test` / `make lint` / `make fmt` gates; integration env documentation.

**Explicitly NOT in any slice:** `blockchain/runtime/src/lib.rs` (already wired — main thread's
file, named here as the integration point only); `blockchain/pallets/**` (ratified as shipped);
`provider-agent/**`, `protocol/proto/**` (no wire changes needed); automated `resolve_dispute`
(EnsureRoot stays human/governance, §3.6); protocol fee *rate* changes (governance, ADR-030).

---

## 5. Judgment calls

- **J1 — Ratify, don't redesign.** The accrual-location question is answered by Option A because
  #183 already implemented and merged it with owner review and 121 green tests. This document
  ratifies that shape and spends its design effort on the CP side. If the main thread disagrees
  with Option A, everything in §3 except the evidence pipeline changes — that is the one decision
  worth an explicit sign-off.
- **J2 — Conversion is bookkeeping, signature is security.** The unix→block mapping (§3.3) is
  allowed to be simple (fixed-slot linear map from a refreshed anchor) because the paid amount is
  computed from signed usage counters, never from period lengths. Drift can cause rejections,
  never mispricing.
- **J3 — Correlate on `(lease_id, sequence)`, not on a unified hash.** The two evidence hashes
  (SHA-256 domain-separated off-chain; blake2_256 SCALE on-chain) stay domain-specific; the shared
  monotonic pair is the join key (§3.2).
- **J4 — The CP never custodies funds and never gains settlement authority.** Funding is
  payer-signed (the ADR-045 §1 tenant key) and relayed unmodified; settling is permissionless;
  the CP's relay is one of many possible relayers — a transitional one, per §3.11's ADR-043 end
  state. This preserves ADR-029 §3/§9's custody model end-to-end.
- **J5 — No collector exclusivity machinery.** Collection idempotence is already structural
  (sequence dedupe + outbox unique key), so the collector needs no claim/leader-election layer;
  worst case is duplicate RPC load, fixed later by staggering if it ever matters.
- **J6 — Direct signed calls, not sudo-wrapped.** `stream_settle`/`complete_and_payout` are
  `ensure_signed`; wrapping them in `sudo` would widen the sudo surface for no benefit. The relay
  reuses `submitSigned`'s nonce/tip/spec-version machinery but submits the inner call directly.
  (Existing sudo-wrapping exists because those calls' origins *are* sudo-gated.)
- **J7 — Bounded relay pool (≤ 1 in-flight per lease, ≤ 4 global).** Bounds CP-created per-block
  chain load (§2.4.4) and keeps reorg handling serial per lease. Tunable constant, not governance.
- **J8 — `EscrowNotFunded` on the terminal call is success.** It means "nothing left to settle"
  (already Completed/Degraded/Refunded), which is exactly the idempotent-terminal semantics the
  criterion demands; treating it as an error would make the STOPPING flow retry forever.
- **J9 — Stalled final evidence does not brick the lease.** Bounded wait, then proceed to lease
  completion with an honest `failed_terminal` row; the payer's refund window protects both sides.
  A payment stall must not become an availability incident for the tenant.

## 6. Open questions for the main thread / owner

- **Q1 — Funding flow scope (partly settled by the owner review, PR #254).** The *signer*
  question is answered: under ADR-045 §1 the tenant signs and becomes the lease's `consumer`, and
  the same account is the natural escrow `payer` — so `fund_escrow` is **tenant-signed** (the
  tenant's own Ed25519/Sr25519 key per ADR-045 §1/ADR-048), the CP never signs for the tenant,
  and the CP never relays a modified extrinsic. `walletlogin`'s existing session-auth keys are
  not the funding path; ADR-045's tenant key is. What remains open is only *scope/transport*:
  (a) Slice 3 builds client-side raw-extrinsic signing + unmodified relay now; (b) split funding
  into its own issue (as ADR-029 §"Consequences" originally named it) and ship Slices 1-2 against
  test-funded escrows — the owner confirmed (b) remains acceptable for review size. Recommendation
  unchanged: (b), with (a) if the owner wants #51 closed end-to-end in one milestone. Whichever
  ships uses the ADR-045 tenant key, never a CP-held one. The runtime's `frame_system` derives
  from `SolochainDefaultConfig` (`runtime/src/lib.rs:284-290`); the exact signature-type wiring
  for a wallet key to *be* an extrinsic signer is re-verified at implementation time.
- **Q2 — `max_charge` sizing UX.** Who proposes it (dashboard estimate from price × expected
  duration? tenant-entered?), and does the CP refuse to start a workload whose escrow is below a
  computed minimum for the lease duration? The criterion only requires explicit degradation at
  the cap; a funding-time minimum is a product choice layered on top.
- **Q3 — Pre-emptive spend warning.** Warn at 80% of `max_charge` (J: optional §3.8), or keep the
  only signal the hard on-chain `Degraded`? Product decision; no architectural impact either way.
- **Q4 — Dispute ergonomics (partly settled by the owner review, PR #254).** Mid-stream disputes
  hold settlement rows `queued` with backoff (§3.6). The intended resolution flow is **governance,
  not operator action**: `DisputeOrigin` is root-gated today and migrates to validator governance
  under ADR-049 Stage B (§3.6). What remains open is only whether a dashboard-driven dispute
  *workflow* (filing, tracking, notification) sits on top of that governance path for v3.0.
- **Q5 — Degraded-lease restart.** After `PAYMENT_FUNDS_EXHAUSTED` stops a workload, may the
  tenant top up and restart? On-chain that means a *new* escrow (new lease) — the old escrow is
  terminal. Confirm the intended UX (new lease = new escrow, cumulative history visible in the
  dashboard) so the reporting view in Slice 2 matches.
- **Q6 — Dev-chain fee/treasury bootstrap.** Set `TreasuryAccount` to a dev treasury (exercises
  the ADR-030 split per period) or zero `FeeBasisPoints` (simpler, exercises less)? Recommendation:
  set a treasury in the e2e env so Slice 3's tests cover the fee path too.
- **Q7 — Reorg test model.** The two-independent-forks model (#183's precedent) is accepted as
  sufficient for CP-side reorg tests, given no multi-node harness exists in this repo? Flagged
  for the record so the limitation is explicit, not silent.

## 7. Acceptance criteria → design mapping

| # | Acceptance criterion (issue #51) | Where this design satisfies it |
|---|---|---|
| 1 | Payment accrual derives from metered usage that is itself attributable and verifiable, never from provider self-reporting alone | Satisfied as to **attribution**, with the correctness residual stated honestly per the owner review (PR #254): §1.3 (shipped signed-evidence pipeline), §1.4 (on-chain Ed25519 verification per tranche — proves the provider signed these counters, not that the counters are true), §2.3 row 1 (the residual + the named ADR-047 cross-check follow-up), §3.1 (relay carries, never asserts), §3.6 (the tenant's once-only dispute is the in-design backstop) |
| 2 | All reward and settlement arithmetic integer and checked, consistent with `pallet-rewards`; no floats in the runtime path | §1.4 (`compute_charge` checked u64; fee split checked), §2.3 row 2 (pallet-rewards convention cited), §3.2 (outbox amounts are bigint audit copies; the chain computes its own), §3.10 (all bounds integer) |
| 3 | Accrual bounded per block; does not grow with lease count in an unbounded way | §2.4 (no block hook; O(1) per extrinsic; per-(lease,period) idempotence; bounded relay pool), §3.8 (CP point-reads bounded by the CP's own lease set), §3.10 (chiffrées) |
| 4 | A lease that ends, is disputed, or is terminated early settles exactly once — no double payment, no lost accrual | §3.4 (three independent dedupe layers; replay cases a/b; no-lost-accrual paths), §3.5 (terminal step idempotent, `EscrowNotFunded`=success), §3.6 (dispute: held rows, resolution arithmetic shipped), §3.9 (reorg resubmit → exactly-once) |
| 5 | Interaction with escrow (#21) and slashing (#52) explicit: what happens to streamed funds when a provider is later slashed for the same period | §3.7 (streamed funds are the provider's; slash burns bonded stake only, ADR-036:40-47; no per-period clawback concept exists or is added; both-direction contamination guards shipped; reporting-only CP duty), §1.2 |
| 6 | An under-funded tenant degrades the lease explicitly rather than silently accruing unpayable debt | §3.8 (on-chain `Degraded` + `EscrowDegraded` shipped; CP detection + `PAYMENT_FUNDS_EXHAUSTED` explicit stop; optional pre-emptive warning Q3; funding-time honesty Q2), §1.4 |
| 7 | Tests: normal streaming, early termination, dispute mid-stream, insufficient balance, chain reorg before finality, replay of a settlement message | §4 Slice 1 (replay, reorg two-fork model, SCALE goldens), Slice 2 (early termination e2e, insufficient balance → degraded stop, dispute-hold), Slice 3 (full criterion-7 suite on the dev chain), §1.4 (shipped pallet-level coverage cited) |

## 8. Verification — sources checked for this document

All file:line references above were read directly in this worktree (branch
`feat/streaming-payments-design`, based on `origin/main` at `cfcd397`): `gh issue view 51`
(body + owner comment recording #183's merge and the remaining gap);
`docs/adr/029-metering-billing-escrow-settlement.md` (full);
`docs/adr/030-protocol-usage-fee.md` (head); `docs/adr/036-provider-slashing-economics.md` (grep
of the escrow/streaming/slashing seams); `blockchain/pallets/escrow/src/lib.rs` (full, 1,867
lines); `blockchain/pallets/escrow/src/tests.rs` (streaming test inventory);
`blockchain/pallets/rewards/src/lib.rs` (full); `blockchain/runtime/src/lib.rs` (escrow wiring,
constants, frame_system derivation, ADR-036 bridges);
`control-plane/internal/metering/{service,price,signing}.go` (full);
`control-plane/migrations/000016_metering_evidence_and_invoices.sql` (full), `000004`, `000005`,
`000007` (lease id, claim pattern); `control-plane/internal/blockchainbridge/registrar.go`
(indices, signer, submitSigned, signCall, Ensure* finality patterns, tip bump) and `bridge.go`
(CreateLease); `control-plane/internal/orchestrator/{orchestrator,worker}.go` (lease creation,
STOPPING flow); `control-plane/internal/agentmanager/client.go` (FetchUsageSummary + the
unwired-scheduler note); `control-plane/internal/workloadapi/postgres.go:364` (lease-id mint);
`provider-agent/crates/agent-api/src/lib.rs` + `agent-core/src/local_state.rs` (signing domain,
period bound, metering cursor); `protocol/proto/openinfra/shared/v1/shared.proto` (`MeteringSummary`
+ the delegated BlockNumber conversion); `deployments/docker-compose.yml:141-143` (Aura/GRANDPA);
`ROADMAP.md` (#51's gate row). Grep confirmed: no Go file calls any escrow extrinsic today;
`walletlogin` is session-auth only.

**Revision 2 (PR #254 owner review), re-read on the updated branch (which has `main` merged):**
`docs/adr/043-control-plane-optional-end-state.md` (§2 K-row table `:128-146`, §3 destination
table `:148-168`); `docs/adr/044-agent-chain-access-and-pull-dispatch.md` (§1 `:99`, §2 `:125`,
§4 `:184`, §7 `:224`); `docs/adr/045-tenant-identity-and-spec-delivery.md` (§1 `:63-81`, `:251`);
`docs/adr/046-transaction-fees-and-anti-spam.md` (§1 `:66`, §2 `:85`, §5 `:127`);
`docs/adr/047-validator-driven-challenges-and-derived-rewards.md` (Amendment 1 `:12`, §4
eligibility/duration `:123-125`, payment conditions `:244-252`); `docs/adr/048-no-nist-p256.md`;
`docs/adr/049-decentralized-identity-governance-validators.md` (§2 origin map `:276`, §8 Stage B
`:478-484`). Also re-verified against current code: `blockchain/pallets/escrow/src/lib.rs`
post-#234/#248 (`METERING_SIGNING_DOMAIN` `:242`, `verify_and_charge` `:1869` — period bounds now
compared in raw Unix seconds) and the shipped slice-1 relay
(`control-plane/internal/blockchainbridge/{escrow,scale}.go`, #235), which supersedes parts of
§3.3 — see that section's postscript. The paragraph above records the first-writing state; its
"no Go file calls any escrow extrinsic" finding was true then and is no longer true after #235.
