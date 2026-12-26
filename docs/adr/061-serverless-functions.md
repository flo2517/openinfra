# ADR-061: On-demand serverless functions (Lambda equivalent)

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended answers to the questions in the Decisions section were accepted, except the economy questions, which stay open). Prerequisites: the gateway ADR (#54) for phase 2, and the ADR-019 gate for runtime orchestration. Acceptance does not authorize any serverless code before those are accepted.
Refs #352.

It is **not** a gate that lifts a prohibition by itself. Its Decision names the gate that must be
accepted first: running a function on demand starts workloads on demand, which `AGENTS.md`
prohibits as "runtime orchestration" until the ADR-019 gate is accepted. ADR-038 accepted that gate
only for issue #50 and for the provider-reselection slice of #62. The serverless runtime therefore
needs its own accepted gate before any code lands (see Decision §1).

**Numbering note.** `061` is the number assigned by the requester for this submission. `origin/main`
at the time of writing has ADR files up to `051`. ADR-052 exists only on its own unmerged branch
(`origin/claude/adr-052-signed-image-registry`, file `docs/adr/052-signed-image-registry.md`,
status Proposed). Numbers `053`–`060` are not present on `main`; this ADR did not verify whether open
pull requests claim them. If another submission already holds a lower number, the accepting reviewer
renumbers this file under ADR-012's "strictly in submission order" rule.

## Context

### What issue #352 asks for

Issue #352 (titled "Fonctions serverless à la demande (équivalent Lambda)", part of the roadmap
tracked by #255, section P4) asks for:

- an ADR on the on-demand execution model: functions packaged as OCI images or as WASM modules,
  providers keeping warm instances, and invocation routing through gateways (#54);
- billing per invocation and per duration, settled as a stream (#51);
- limits on maximum duration, memory and per-tenant concurrency;
- strong isolation (microVM or WASM) and no persistent data shared between tenants;
- acceptance: a tenant deploys a function with its wallet, invokes it over HTTP, every invocation is
  billed, and the cold start is measured and documented.

This ADR answers the design part of #352. It does not implement the acceptance criteria.

### Dependencies named by the issue, and their state on `main`

- **#54 (ingress gateways).** There is no ADR for it. Searching `control-plane/internal` and
  `provider-agent/crates` for "gateway" finds only unrelated code (`control-plane/internal/frontendrelease`,
  `control-plane/internal/openstackapi/neutron`, `control-plane/internal/dashboard/assets/auth.js`).
  ADR-012 §6 places #54 under the ADR-020 gate (P2P mesh and DHT discovery). This ADR therefore
  cannot assume a gateway design; Decision §5 keeps invocation routing independent of it.
- **#51 (streaming payments).** The design document is not on `main`. Its file, `docs/51-streaming-payments-design.md`,
  is on the branch `origin/claude/adr-052-signed-image-registry` (938 lines, read in part). The branch
  named by the requester, `origin/feat/streaming-payments-design`, does not exist as a remote ref.
  PR #254 (head `feat/streaming-payments-design`) is closed. This ADR uses only the parts of that
  document that were read: its §1.6 (missing pieces), §2.2 (on-chain accrual is the money ledger) and
  §3.10 (bounds). It did not read §3.11–§3.13 or §5–§6 in full. Refs #51 for the billing unit only.

### What the code does today (read from source, checked for this ADR)

Nothing in the repository runs a function on demand. Grepping `control-plane/` and `provider-agent/`
for `serverless`, `lambda`, `wasm` and `invocation` finds no function-execution code. The matches for
"invocation" are `tc` command tests in `provider-agent/crates/agent-executor/src/rate_limit.rs`. The
relevant current behaviour is:

- **Deployment is push-based and per workload.** The Control Plane's orchestrator builds a
  `DeployRequest` (`control-plane/internal/orchestrator/worker.go:356`) and sends it through
  `ProviderAgentService.Deploy` (`protocol/proto/openinfra/agent/v1/agent.proto:15`; message at `:82`,
  `ResourceLimits limits` at `:86`). The Agent starts a container for that request; nothing starts it
  without a Control Plane push.
- **The Agent pulls images by reference, not by digest.** `pull_image` calls bollard's `create_image`
  for "any reference" (`provider-agent/crates/agent-executor/src/lib.rs:367-378`), called from
  `lib.rs:575`. This is the gap ADR-052 §3 describes; today a tag is accepted.
- **Container hardening exists and applies to every container.** `lib.rs:518-523` sets
  `memory`, `memory_swap`, `nano_cpus`, `pids_limit`, `security_opt: no-new-privileges:true` and
  `cap_drop: ALL`. The same baseline is required for VM workloads (`provider-agent/crates/agent-executor/src/vm/cloud_hypervisor.rs:156`).
- **Capacity is counted per workload slot.** `DockerExecutor::deploy` reserves a slot with
  `reserve_workload(&candidate, self.settings.max_workloads)` (`lib.rs:1435`). `validate_settings`
  refuses `max_workloads == 0` and non-positive CPU, memory, pids and egress limits (`lib.rs:843-846`).
  Defaults are `max_workloads: 8`, `max_memory_mb: 16_384`, `pids_limit: 128`, `max_egress_mbps: 10_000`
  (`provider-agent/crates/agent-core/src/lib.rs:438-441`).
- **The Control Plane enforces its own ceilings.** `control-plane/internal/providerjoin/bandwidth.go:14-15`
  and `service.go:432` state that the Control Plane enforces a bandwidth ceiling independent of the
  Agent's own `max_workloads`.
- **Retries are bounded.** `DefaultRetryPolicy` sets `MaxAttempts: 10`
  (`control-plane/internal/orchestrator/worker.go:174-175`), and `retry` marks the workload failed once
  the attempt count reaches it (`worker.go:481-492`). The "known gaps" section of `CLAUDE.md` says the
  retry path has no maximum-attempt cutoff. That statement does not match the code on `main` at
  `645b49f`; the reviewer should reconcile the two (see Open questions, Q10).
- **Usage metering is Agent-signed but Control-Plane-verified.** `control-plane/internal/metering/signing.go:1-10`
  says the Control Plane verifies each signed `MeteringSummary` from an Agent's `GetUsageSummary` RPC
  and writes an append-only invoice trail. Metering is therefore Control-Plane-held today, which
  ADR-043 §3 names as a row to move (Metering: "Agent-signed, validator-checked", ADR-029 follow-up).
- **The Agent's transport trust anchor is Control-Plane-operated.** The Control Plane's CA is in
  `control-plane/internal/pki/ca.go`; the Agent's mTLS client code is in `provider-agent/crates/agent-cli/src/mtls.rs`.
  ADR-043 §3 records this as "mTLS with a Control-Plane-operated CA (ADR-027 §1)".
- **Chain-side pieces are partly present.** `provider-agent/crates/agent-chain/src/` contains `pull.rs`,
  `delivery.rs` and `verifier.rs`, and `control-plane/internal/envelopesig` and `control-plane/internal/mailbox`
  exist. This ADR did not verify which ADR-044 or ADR-045 phases those files implement; their status lines
  say the implementation is tracked in #228 and #229.
- **Docker is the only runtime for containers.** ADR-006 (`docs/adr/006-docker-runtime.md:11`) defers
  "alternative runtimes" and forbids Kubernetes. A Cloud Hypervisor VM backend exists under
  `provider-agent/crates/agent-executor/src/vm/` (ADR-033).

### Why this is a gate, not a feature

A function that runs on demand is a workload that is started, stopped and scheduled by the Agent in
response to requests. That is runtime orchestration in the sense of ADR-012 §6 and `AGENTS.md`'s
"Prohibited changes": the start decision and its authority must be settled first. ADR-038 is careful to
keep the decision on-chain and the transport on the Control Plane (its §6). A serverless runtime
removes the Control Plane from the *dispatch* of each invocation, which ADR-038 did not cover.

### What the kill test requires (ADR-043 §2)

ADR-043 §2 defines the Control-Plane-kill test (rows K1–K9). A serverless runtime is only acceptable if:

- **K4 (deployment) and K5 (running and stop)** hold with no Control Plane: the Agent learns the
  function's lease from the chain (ADR-044 §4 pull dispatch) and reports its state from finalized
  chain state.
- **K9 (observation)** holds for each tenant's own invocations, which are not on chain (see Decision §4).
- **Invocation works with the Control Plane down.** This is an explicit requirement of this ADR, beyond
  ADR-043's rows.

## Decision

### 1. The gate: the serverless runtime cannot start before its own gate is accepted

No code for this ADR may land until the following are both accepted:

1. **An ADR under ADR-019 (on-demand runtime orchestration)** that covers starting a workload in
   response to an invocation, not only in response to a lease. ADR-038 covers issue #50 and the
   provider-reselection slice of #62; this is a new scope and needs its own ADR, per `AGENTS.md`.
2. **ADR-044 §4 (pull dispatch, Phase B)** implemented, because the Agent must learn a function's lease
   from the chain with no Control Plane push.

Until then, the only permitted work is the design documents in this ADR and its successors, plus
measurements that run without new runtime behaviour. A reviewer should treat any PR that starts
containers on invocation before these gates as a violation of `AGENTS.md`.

### 2. Unit of deployment: one function is one lease, not one lease per invocation

A deployed function is a **single lease** scheduled by `pallet-scheduling` (ADR-038) with a
`resource_hash` committed to its spec (ADR-045 §2, `openinfra-spec-v2`). The lease covers the function's
term. Invocations are **not** leases.

Reasons:

- ADR-047 §4 gives Reward Points only to leases scheduled on-chain. A lease per invocation would
  create millions of on-chain objects and fee events (ADR-046 prices each extrinsic).
- ADR-012 §3 forbids putting tenant payloads on chain; invocation inputs and outputs would be payloads.

The function's container is **absent while idle**. The Agent starts it when an invocation arrives,
inside the lease's term, and stops it when the invocation (or its timeout) ends. A missing container
is the normal idle state and is not an error.

### 3. Packaging and identity: an OCI image pinned by digest, signed under ADR-052

- **Packaging.** Slice 1 supports OCI images only, run by Docker (ADR-006). WASM is rejected for slice 1:
  it is a second runtime, and ADR-006 defers alternative runtimes. A WASM runtime needs its own ADR
  before it is considered. Kubernetes stays prohibited (ADR-006).
- **Reference.** The function is named by its OCI manifest digest `name@sha256:<64 lowercase hex>`, as
  ADR-052 §1 and §3 define for container images. A tag is never sufficient for a function. The digest is
  committed by the spec (ADR-045 §2) and checked by the Agent before any container is created.
- **Signatures.** ADR-052 §4 applies: the tenant signs the digest under the domain prefix
  `openinfra-image-signature-v1\0`. Ephemeral or per-function signing keys are Ed25519 (allowed by
  ADR-048). A long-lived publisher identity uses the composite Ed25519 + ML-DSA-65 signature of ADR-050 §1.
  ML-DSA-87 is not used for publishers. No NIST P-256, P-384 or P-521 is used at any point (ADR-048).
- **Status of ADR-052.** ADR-052 is Proposed and lives on its branch, not on `main`. Decision §3 depends
  on it; if ADR-052 is amended, this section follows.

### 4. Invocation data: encrypted to the Agent, with no Control Plane in the path

- **Code and input** (the function's spec and every invocation's request body) are encrypted to the
  Agent's X25519 key using the ADR-045 §3 HPKE envelope (RFC 9180 base mode). The envelope's `info`
  binds the context to the function's lease and to a per-invocation nonce, so an envelope for one
  invocation cannot be replayed as another.
- **Hybrid key exchange.** Where a long-lived key is involved, the KEM is the hybrid X25519MLKEM768 of
  ADR-048 §2 and ADR-050 §2. New stored encryption is never X25519-only (`AGENTS.md`).
- **Output** is encrypted back to the caller's key, which the caller supplies in the request.
- **What the Agent can read.** The Agent decrypts the input and runs the function, so the function's
  code and its input are in plaintext inside the Agent and its container while the invocation runs. This
  is an unavoidable trust in the provider for CPU-executed code and is stated in the Threat model. It is
  not solved by encryption. Only a TEE (ADR-022, not yet a gate) can reduce it.
- **On chain**: only commitments cross the chain boundary (ADR-012 §3):
  - the function's `spec_hash` and image digest (in the lease, per ADR-045 §2);
  - a per-period **billing commitment**: a Merkle root or hash over the period's invocation summaries
    (see Decision §6).
  - Never invocation bodies, outputs, per-invocation timings, logs or detailed metrics (`AGENTS.md`
    prohibits detailed metrics on chain).

### 5. Routing: invocations go directly to the Agent, with no gateway and no Control Plane

- An invocation is sent by the caller **directly** to the Agent that holds the function's lease. The Agent's
  address and key are read from the chain (as ADR-045 §3 already does for the spec envelope). The Control
  Plane is not in the path.
- An untrusted relay (for example a mailbox, ADR-045 §4) may carry an encrypted invocation and may only
  withhold it. It cannot read or alter it, because the envelope is authenticated (ADR-045 §4).
- **The transport is blocked.** Today the Agent's transport is authenticated by a Control-Plane-operated
  CA (ADR-043 §3, ADR-027 §1). A direct caller-to-Agent connection cannot be authenticated without the
  on-chain-key transport that ADR-043 §3 assigns to the ADR-020 mesh gate. So this design also depends on
  ADR-020's transport scope (or a narrower ADR that settles caller-to-Agent authentication). Without it,
  invocation cannot pass K4/K8 and this ADR cannot be implemented.
- **Gateways (#54)** are not designed. If a gateway is later accepted, it is an untrusted relay under this
  rule and gets no authority over the invocation's content.

### 6. Billing: per invocation and per duration, aggregated, settled through escrow

- **The measurement** is made by the Agent: invocation count, duration and memory-seconds per function, per
  period. The Agent signs a per-period summary with its Ed25519 key (ADR-029 evidence model). Validators
  sample it (ADR-043 §3, Metering row). Control Plane verification in `control-plane/internal/metering`
  is a convenience, not an authority, once the ADR-029 follow-up is done.
- **The on-chain record** is the summary's hash, anchored in the period's billing commitment (§4). The
  money moves through the escrow and streaming mechanism of #51 (design on the branch named above),
  which is the only on-chain money path. Fees follow ADR-046 §5 (who pays a provider's acknowledgements).
- **Per-invocation charge** is a parameter, not a new mechanism: it is an amount per invocation plus an
  amount per GB-second inside the period summary. The unit and rates are Open question Q2.

### 7. Limits: enforced by the Agent, bounded by existing Agent policy

Every invocation runs in a **fresh container**, started and removed per invocation, with:

- `memory` and `memory_swap` set to the function's limit, bounded by `max_memory_mb` (`agent-core/src/lib.rs:438-441`);
- `nano_cpus` bounded by `max_cpu_cores`; `pids_limit` as set (`lib.rs:520-521`);
- `security_opt: no-new-privileges:true` and `cap_drop: ALL` (`lib.rs:522-523`), unchanged;
- a hard **timeout** enforced by the Agent (the container is killed and removed when it expires);
- no network unless a lease-gated overlay (ADR-010) is attached; an egress limit is bounded by `max_egress_mbps` and applies to what the function sends, where the Agent can run `tc` ([ADR-025](025-bandwidth-usage-reporting-and-rate-limit-enforcement.md) §3).

**Maximum-count rule.** A warm or running invocation container occupies a `reserve_workload` slot
(`lib.rs:1435`). Concurrency is therefore bounded by `max_workloads` on each Agent, and the per-tenant
concurrency limit cannot exceed the Agent's own slot count.

**No persistence.** The root filesystem is discarded after each invocation. Volumes, state stores and
key-value storage are out of scope (see Out of scope): any such layer needs its own ADR under ADR-012 §6.

### 8. Isolation: Docker for slice 1; microVM before any public multi-tenant use

Issue #352 asks for "microVM ou WASM". Docker containers share the host kernel, which is weaker than a
microVM. This ADR's decision is:

- **Slice 1** (testnet, operator-controlled tenants): Docker, under the baseline of §7.
- **Before public multi-tenant use:** the function must run on the VM backend (ADR-033,
  `provider-agent/crates/agent-executor/src/vm/`) or on a microVM accepted by a new ADR. Shipping Docker
  alone as the public isolation boundary is not accepted here.

### 9. Warm instances: never shared across tenants

A warm instance (a provider keeping a container ready) is allowed only **per tenant and per function**,
for a bounded time, and only if the provider opts in. A warm container for tenant A is never used for
tenant B, and its state is discarded on reuse (§7, no persistence). Cross-tenant warm pools are prohibited
by this ADR; lifting that needs a new ADR and a threat-model update.

### 10. Staged rollout and rollback (ADR-012 §7)

Each stage keeps the previous one operable for one release, and a stage that cannot be rolled back has not
met its exit criteria.

- **Stage 0 — this ADR and its gates.** No code. Acceptance of the gates in §1 and ADR-020's transport scope
  (§5). Exit criteria: the open questions are decided.
- **Stage 1 — reserved-lease functions (no on-demand start).** The function's container runs as an ordinary
  lease workload (the existing push path, `DeployRequest`), and invocations are sent to it. This proves the
  encrypted invocation path, the per-invocation measurement (§6), and the limits (§7) without any new
  runtime orchestration. Rollback: stop the reserved lease; no state is kept.
- **Stage 2 — on-demand start.** The Agent starts the fresh container per invocation (§7), gated by §1.
  Rollback: switch the Agent back to Stage 1's always-running mode (a per-function setting), which keeps the
  lease and the invocation path.
- **Stage 3 — warm pool per tenant (§9).** Opt-in. Rollback: disable the warm pool; cold start returns.
- **Control Plane.** Throughout, the Control Plane remains a Portal (ADR-043 §1): it may index invocation
  summaries and relay signed requests, but it holds no origin, no key that changes what runs, and no
  authority over billing.

## Threat model

New exposure beyond ADR-012 §2 and ADR-043's threat model:

| Threat | Effect | Mitigation direction |
|---|---|---|
| Malicious tenant code escapes the container | Compromise of the provider host and other tenants | Fresh container per invocation (§7); `no-new-privileges`, `cap_drop: ALL`, pids and memory limits (`lib.rs:518-523`); microVM before public use (§8) |
| Cross-tenant data via warm reuse or a shared volume | Tenant B reads tenant A's inputs or outputs | No cross-tenant warm pool (§9); root filesystem discarded per invocation (§7); no shared volume in scope |
| Provider reads a tenant's code or input | Confidentiality loss to the provider | Not preventable with CPU execution; stated trust limit (§4). Only a TEE (ADR-022, not a gate yet) reduces it |
| Tag substitution (a mutable tag points to different code) | Different code runs than the one the tenant signed | Digest pinning and signature check before container creation (§3, ADR-052 §3); today's tag-based pull (`lib.rs:378`) must be removed for functions |
| Invocation replay | Work repeated or billed twice | HPKE `info` binds lease and nonce (§4); Agent keeps per-nonce idempotency; billing counts each nonce once |
| Invocation flood (denial of wallet and of the Agent) | Agent slots exhausted; tenant's escrow drained | Per-function and per-tenant concurrency bounded by `max_workloads` (§7); per-invocation charge paid from escrow before running (§6); rate limit at the Agent |
| Control-Plane-operated CA or relay reads invocations | Metadata or content leak | Invocations are HPKE-encrypted to the Agent (§4); the relay can only withhold (§5). CA dependency is a stated blocker (§5) |
| Billing summary forged or inflated by the Agent | Overpayment from the tenant's escrow | Agent-signed summary, validator sampling (ADR-043 §3, ADR-029); escrow caps (#51); the tenant may dispute |
| Billing summary withheld by the Agent | Provider underpaid | Summary commitment is on chain; the provider can re-submit within the window (#51 design §3.5 and §3.6) |
| On-chain leakage of invocation data | Permanent public record | Only hashes and commitments on chain (§4, ADR-012 §3); CI test (Tests required, T4) |
| Cold-start exploitation as a DoS amplifier | Container start cost paid by the provider | Per-invocation charge covers the start (§6); start rate limit per tenant at the Agent |
| Dead Agent holds a function's lease | Invocations never answered | ADR-038 `DeploymentTimeout` and `abandon_unstarted_lease`; the retry cap (Open question Q10) applies |

## Tests required

A future implementation must pass all of the following before it is enabled. Each test names the behaviour
it proves; none may be a mock of the path under test (`AGENTS.md`: no silent mocks, no placeholder success).

**Gate and dispatch**

- **T1 — Control Plane down.** With the Control Plane process stopped, a tenant invokes a deployed function
  and receives an encrypted output. A test that passes with the Control Plane running but fails with it
  stopped does not pass.
- **T2 — Pull-dispatch deploy.** The Agent learns a function's lease from finalized chain state (ADR-044 §4)
  without a `DeployRequest`, and reports `RUNNING` only after finalized confirmation (K4).
- **T3 — Gate refusal.** With ADR-019's on-demand scope not accepted (a feature flag set off), an invocation
  for a function whose container is absent is refused with a clear error and starts nothing.

**Packaging and signatures**

- **T4 — Digest only.** A function referenced by a tag is refused. A function referenced by a digest that
  does not match the manifest is refused before any container is created (ADR-052 §3 checks 1–5).
- **T5 — Signature.** A function signed by a key other than the tenant's (or a revoked key, ADR-049 §4) is
  refused. Ed25519 and composite Ed25519 + ML-DSA-65 signatures verify; a composite with one component
  stripped is refused (ADR-050 §1). A P-256, P-384 or P-521 key or signature is refused in every path.

**Encryption and data**

- **T6 — Envelope binding.** An invocation envelope encrypted for lease A, or for nonce N, is refused when
  presented for lease B or nonce N′ (HPKE `info`).
- **T7 — Chain holds no payload.** After a run, the chain state and events contain no invocation body,
  output, log or per-invocation timing. A test scans the extrinsic and event data.
- **T8 — Hybrid KEM.** Stored or invocation encryption is hybrid X25519MLKEM768; an X25519-only
  configuration is refused.

**Limits and isolation**

- **T9 — Timeout.** An invocation that exceeds the timeout is killed and its container removed; its output is
  not returned as success.
- **T10 — Memory and pids.** A function exceeding its memory or pids limit is killed; the container runs with
  `no-new-privileges:true` and `cap_drop: ALL` (verified by inspecting the created container).
- **T11 — Fresh container.** Two sequential invocations of the same function see no state from each other
  (a file written by the first is absent in the second).
- **T12 — Concurrency and slots.** With `max_workloads = N`, the N+1th concurrent invocation is refused, and
  a refused invocation holds no slot.
- **T13 — No cross-tenant warm reuse.** Warm containers are never reused for a different tenant, under a
  test that interleaves two tenants on one Agent.

**Billing**

- **T14 — Each invocation counted once.** A replayed invocation nonce is billed once; a duplicated summary is
  not double-counted.
- **T15 — Commitment matches summary.** The on-chain period commitment equals the hash of the Agent-signed
  summary; a tampered summary fails verification.
- **T16 — Dispute path.** A summary the tenant disputes is held and settled by the #51 mechanism, not paid out
  automatically.

**Rollout**

- **T17 — Rollback.** Disabling on-demand start returns the function to reserved-lease mode with no loss of
  invocations already accepted. Disabling the warm pool restores cold-start behaviour.
- **T18 — Cold start measured.** The cold-start time is recorded per run and reported as a distribution (p50
  and p95), not as a single number; the acceptance criterion in #352 is met only with that report.

## Out of scope

- **Any new database or storage layer** (function state, key-value, object store, invocation log store):
  each needs its own ADR under ADR-012 §6 before it is introduced (ADR-024 / ADR-021 gates).
- **Ingress gateways (#54).** No ADR exists. Routing here does not depend on a gateway (§5).
- **A WASM runtime.** A second runtime is out of scope for slice 1 (ADR-006). It needs its own ADR.
- **Kubernetes**, prohibited by ADR-006.
- **TEE-based confidentiality** against the provider (ADR-022, not yet a gate).
- **Governance of function publication or takedown** (ADR-023 gate).
- **Stream settlement implementation** (#51): its design is on a branch, not on `main`, and its implementation
  is a separate issue. This ADR names only the billing unit it needs.
- **Cross-tenant warm pools** (§9).
- **Volumes** (ADR-034 Cinder) and **networking between functions** (ADR-010 overlay, ADR-020 mesh).
- **Pricing values.** Rates are product choices (Open questions Q2–Q4).

## Consequences

- **Positive.** A function is one lease with one digest, so the chain fixes which code ran without storing
  it, and billing stays off-chain except for commitments. The design reuses existing pieces (ADR-006 Docker,
  ADR-045 envelope, ADR-052 digest and signature rules, ADR-029 metering) and adds no authority to the
  Control Plane.
- **Negative.** Invocation cannot be implemented until ADR-019's new scope, ADR-044 Phase B and a caller-to-Agent
  transport decision are accepted. Until then, the feature is only a design. Docker isolation is weaker than
  the issue asks for, so public use waits for the VM backend or a microVM ADR (§8).
- **Costs.** Fresh containers per invocation raise cold-start cost on every call; the provider must recover it
  through the per-invocation charge (§6), so the price must be set with cold-start measurements (T18).
- **Work deferred.** Each open question below is a product or economic choice and is not decided by this ADR.

## Decisions (accepted 2026-12-18)

- Q8 (isolation for public use): Docker for the testnet. A microVM ADR (ADR-033) before any public multi-tenant use. Reason: this is the most consequential security question for #352.
- Q10 (retry cap and known-gap note): the cap exists (RetryPolicy MaxAttempts default 10, control-plane/internal/orchestrator/worker.go:174-175). The CLAUDE.md note is corrected in PR #364, not in this ADR. Reason: the code is the fact.
- Prerequisite recorded: the gateway ADR (#54) must be accepted before phase 2. The ADR-019 gate must be accepted before any serverless code.

## Open questions for the accepting reviewer

Each question has a recommendation. None is decided by this document.

**Q1. Packaging: OCI only, or OCI and WASM?**
Recommendation: OCI only for slice 1 (§3). WASM is a second runtime (ADR-006) and needs its own ADR.

**Q2. Billing unit.**
Options: per invocation, per GB-second, or both. Recommendation: both. A fixed amount per invocation covers
the cold start (§6), and a per-GB-second amount covers the running time. Both are summed in the period summary
and committed by hash on chain.

**Q3. Maximum duration.**
Recommendation: default 30 s, hard cap 300 s for slice 1. Longer work belongs to a normal lease workload.

**Q4. Maximum memory and CPU per invocation.**
Recommendation: 512 MiB and 1 core for slice 1, inside the Agent's `max_memory_mb` (default 16 384,
`agent-core/src/lib.rs:440`) and `max_cpu_cores` (default 8.0, `:439`).

**Q5. Concurrency.**
Recommendation: at most 4 concurrent invocations per function per Agent, and at most 16 per tenant across
its Agents. Both stay inside `max_workloads` (default 8, `agent-core/src/lib.rs:438`), so the existing slot
rule (`lib.rs:1435`) is never exceeded.

**Q6. Cold-start target.**
Recommendation: no SLO in slice 1. Measure and publish the distribution (T18), then set a target from the data.

**Q7. Warm pool.**
Recommendation: per tenant only, opt-in by the provider, bounded idle time (for example 60 s), never shared
(§9). Whether to offer warm pools at all is a product choice.

**Q9. Caller authentication to the Agent.**
Recommendation: settle it in the ADR-020 transport scope (on-chain keys, §5). Until then, no invocation is
accepted from a caller that cannot be authenticated without the Control Plane's CA.

**Q11. Invocation authorization.**
Recommendation: a per-function invoke key, an Ed25519 key registered in the spec (committed by `spec_hash`), and
the tenant's composite signature delegating it. Rotation follows ADR-049 §4.

## Verification

- Read this session, from `origin/main` at `645b49f`: `AGENTS.md`; `docs/adr/012`, `038`, `043`, `044`, `045`,
  `046`, `047`, `048`, `050`, `051` (status, headings and the sections cited); `docs/adr/006`.
- Read from `origin/claude/adr-052-signed-image-registry` (not `main`): `docs/adr/052-signed-image-registry.md`
  (§§1, 3, 4) and `docs/51-streaming-payments-design.md` (§§1.6, 2.2, 3.10 in part).
- Issue #352 read through `gh api repos/flo2517/openinfra/issues/352`.
- Code locations above were checked with grep and `sed` on `645b49f`. No build or test was run: this change is
  documentation only.
- Not verified: open pull requests for numbering (`gh pr list` returned a GraphQL refusal); the implementation
  state of `agent-chain/src/pull.rs`, `delivery.rs` and `verifier.rs` beyond their file names; the streaming
  design's §§3.11–3.13 and §§5–6.
