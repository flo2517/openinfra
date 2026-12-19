# ADR-053: Tenant observability: logs, metrics and alarms without the Control Plane (CloudWatch equivalent)

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended answers to the questions in the Decisions section were accepted, except the economy questions, which stay open). This acceptance does not authorize implementation: every gate named in the Decision section still applies. Written in response to issue #343 (Refs #343); nothing here is implemented
by this document. Acceptance is the repository owner's decision, per the convention of ADR-043 to
ADR-050. Implementation issues are not opened by this ADR.

**Numbering note.** `053` follows ADR-050 in submission order. It is a gate ADR under ADR-043 §5 and ADR-012 §6 in the sense that it names what the
tenant-observability path must settle; it lifts no `AGENTS.md` prohibition by itself.

## Context

### The requirement

Issue #343 is part of the roadmap toward a fully decentralized equivalent of AWS (tracking issue #255,
section P4). Its equivalent is CloudWatch: logs, metrics and alarms. It states the gap as: the tenant
has no access to its logs or metrics without going through the Control Plane, and per-container
metrics are not real yet (#146). Its acceptance criteria are:

- the tenant reads live logs of its own workload with its wallet alone, without the Control Plane;
- a provider cannot read the logs of another tenant;
- Agent-collected metrics are signed by the Agent and usable by autoscaling and checkable by validator
  sampling (ADR-029);
- tenant-side alarms exist (CLI or console);
- retention and cost are bounded and billed.

### What exists today (checked against source)

Line numbers below were read on `main` at `17412b0`.

- **No tenant log path.** Neither `protocol/proto/openinfra/agent/v1/agent.proto` (RPCs at lines 11–44)
  nor `protocol/proto/openinfra/controlplane/v1/control_plane.proto` (RPCs at lines 15–56) defines a
  container log, log-stream or alarm RPC. The only workload RPCs on the Control Plane are
  `SubmitWorkload`, `GetWorkload` and `StopWorkload` (`control_plane.proto:37-39`).
- **No container log capture.** `provider-agent/crates/agent-executor/src/lib.rs` contains no call to
  bollard's container log API; a search for `LogsOptions` and `logs(` in `provider-agent/crates`
  returns nothing. The Agent's own `tracing` output is the process log of the provider operator
  (`provider-agent/crates/agent-cli/src/main.rs:1535`, `tracing_subscriber::fmt::init()`). It is not
  tenant data and is not forwarded to tenants by this ADR.
- **Metrics are stubs.** `provider-agent/crates/agent-api/src/lib.rs:168-175` states that the five usage
  counters are honest zero stubs because "no per-container CPU/RAM/storage/network metric collection
  exists yet", and that bollard's container stats API is unused. The same stub note appears in
  `agent-executor/src/lib.rs:1645-1652`. Real collection is issue #146; wiring `internal/metering` into
  a running scheduler with HTTP endpoints is issue #147.
- **`StreamMetrics` is unimplemented.** `agent.proto:18` declares `StreamMetrics`, its messages are at
  `agent.proto:305-307` (`metric_name`, `value`, `timestamp`), and the server returns
  `Status::unimplemented("StreamMetrics not yet implemented")` at
  `provider-agent/crates/agent-api/src/lib.rs:943-948`. There is no tenant-facing consumer of it.
- **Heartbeats are liveness, not telemetry for tenants.** `control_plane.proto:23` (`ReportHeartbeat`)
  is handled at `control-plane/internal/providerjoin/service.go:351`, and the accepted heartbeat is
  cached in Redis under `openinfra:heartbeat:` (`control-plane/internal/providerjoin/redis.go:13`, with
  the acceptance script at `:43`). Only the Control Plane reads it. A tenant cannot.
- **Dashboard is operator-facing and read-only.** `control-plane/internal/dashboard` is served at
  `/dashboard/` (`control-plane/cmd/controlplane/main.go:378`, `dashboard.New`). CLAUDE.md describes it
  as read-only: registered providers, heartbeats and chain progress. It is the only place any reader
  can see workload state today, and it passes through the Control Plane.
- **Encryption and signing building blocks exist, with the wrong primitives for new stored data.**
  Event-log payloads are encrypted with X25519 + AES-256-GCM (`control-plane/internal/eventlog/encryption.go:62-67`,
  `ecdh.X25519()`), and event-log entries are signed with Ed25519 (`control-plane/internal/eventlog/eventlog.go:234`,
  per ADR-050 Context). ADR-050 §2 requires new stored encryption to be hybrid X25519 + ML-KEM-768, never
  X25519-only; this ADR follows that rule for anything new.
- **Per-lease metering evidence is signed and bounded.** ADR-029 §6 defines the signed metering
  evidence that `pallet-escrow` verifies. `agent.proto:32` (`GetUsageSummary`) and
  `provider-agent/crates/agent-api/src/lib.rs:168` show the current shape: real sequence and period
  bounds, stubbed counters.
- **Tenant state and delivery already have ADRs.** ADR-045 gives a tenant an on-chain `AccountId` that
  becomes the lease's `consumer` (§1), commits a salted spec hash (§2), encrypts the spec to the
  provider's X25519 key with HPKE and a `lease_id`-bound `info` (§3), and delivers it through untrusted
  mailboxes (§4). ADR-045 §3 still says X25519-only, but the code already uses the hybrid X-Wing KEM
  (`provider-agent/crates/agent-chain/src/hybridkem.rs`, `control-plane/internal/hybridkem/hybridkem.go`).
  This ADR treats the envelope as hybrid and records the stale ADR-045 text as open question 10. ADR-045 §7 defines the `off` / `verify` / `pull` modes that ADR-044 introduced. ADR-044
  gives the Agent finalized chain reads, including the lease state the Agent already uses to stop
  containers (ADR-044 §6, as cited by ADR-045 §5).

### Where this sits in the kill test

ADR-043 §2 defines the Control-Plane-kill test. Row **K9** ("Observation") requires that any party can
reconstruct the current state of every workload it is entitled to see. It speaks of workload state.
It does not name logs, metrics or alarms. This ADR argues that K9 cannot be met for a tenant without
observation data, and it asks the accepting reviewer to decide whether K9 is extended (Open question 1).
This ADR does not add a row to the kill test itself.

### What is not decided here

- Metrology is not decided here. Which counters are real, how they are sampled, and their units are
  the scope of #146 (per-container collection) and #147 (metering wiring). This ADR depends on their
  outcome and assumes only that a per-container counter set exists before any metric is shipped.
- Retention, pricing, and who hosts the log store are product choices (see Open questions).

## Decision

### 1. Who produces the data: the Agent, and only the Agent

The Agent that runs a container is the only component that sees its stdout, stderr and resource
counters. Therefore:

- The Agent collects logs and metrics per **lease** (not per container name), using the persistent
  workload-to-container mapping the Security section of `AGENTS.md` already requires. The Agent stamps
  every record with the `lease_id` from its own mapping. A container cannot choose the lease a record
  is filed under.
- No Control Plane, Portal or validator is in this path. The Agent pushes or serves its output directly
  to the tenant-chosen sink (§2). No new RPC is added to the Control Plane, and no origin or key is
  added to it (ADR-043 §1; "do not add new Control Plane authority, even transitionally").

### 2. Destination: a tenant-chosen sink, reached with ciphertext only

The tenant chooses where its observation output is stored. A sink is any service the tenant can reach:
a mailbox of the ADR-045 §4 shape, a tenant-operated endpoint, or later a content-addressed or object
store (see §9). The sink is untrusted by design:

- Every batch is encrypted to the tenant's **observation key** with HPKE (RFC 9180) in the hybrid
  X25519 + ML-KEM-768 KEM (ADR-050 §2). The HPKE `info` binds the batch to
  `"openinfra-observation-v1\0" || genesis_hash || lease_id || stream || sequence`. A batch cannot be
  moved to another lease, stream or position without failing decryption. No NIST curve is used at any
  point (ADR-048).
- The sink learns only what the wire already reveals: `lease_id`, batch size, timing, and the number of
  batches. This leak is stated, not solved (see Threat model).
- The tenant's locator list is bounded, as ADR-045 §4 bounds `delivery`: at most two locators of at
  most 128 bytes each, in the lease's committed spec.

### 3. The tenant's observation key lives inside the committed spec

To keep the chain unchanged, the tenant's observation **public** key is carried in the
`WorkloadSpec` reserved for it by ADR-045 §2. Because the spec is covered by `spec_hash`, the Agent
cannot be given a different observation key than the one the tenant committed to. The key is:

- a dedicated hybrid X25519 + ML-KEM-768 key, separate from the tenant's account key and from the
  provider's encryption key (ADR-045 §3);
- generated and held by the tenant. The Control Plane never holds it. Erasure is key destruction
  (ADR-012 §4).

**Custodial (v1) workloads.** A workload submitted through the Control Plane's custodial path (ADR-045
§1, "The custodial path stays") has no tenant-held key under this design. Its observation output is
not enabled by default. Whether a Portal may hold an observation key for an opt-in custodial tenant is
Open question 3. This ADR does not allow the Control Plane to hold one silently.

### 4. Logs

- The Agent captures container stdout and stderr through bollard's log API, which is not used today
  (§Context). Each line becomes a record with `lease_id`, stream (`stdout` or `stderr`), a monotonic
  `sequence` per `(lease_id, stream)`, and the Agent's receive time.
- Records are batched, compressed and encrypted under §2. A batch is sealed by a per-batch digest that
  §5 signs.
- **Confidentiality boundary.** The Agent sees log plaintext before encryption, because it captures the
  stream. This ADR therefore protects logs from sinks, the chain, the Control Plane and other tenants,
  but **not** from the provider that runs the workload. That protection needs Stage 4's TEE work
  (ADR-022, #60). The tenant-facing documentation must say so.
- The Agent does not redact tenant logs by default. Secret material is delivered only through the
  encrypted spec (ADR-045 §2) and must never be written to the Agent's own `tracing` output. The Agent
  must not log the observation key, the HPKE shared secret or any decrypted spec field.

### 5. Metrics and signed batch digests

- Metrics are per-container counters that the Agent samples itself. Their set, units and sampling
  period are owned by #146 and #147, not by this ADR. Until #146 lands, no metric is shipped to a
  tenant sink, and `StreamMetrics` stays unimplemented. A zero stub is never presented to a tenant as a
  real reading.
- Each batch of metrics and logs has a **digest**: `sha256` over the encoded batch bytes, the `lease_id`,
  the stream and the `sequence` range. The Agent signs `(lease_id, stream, sequence range, digest)`
  with its **Agent identity**, which is a long-lived identity and therefore uses the composite
  Ed25519 + ML-DSA-65 signature of ADR-050 §1 once ADR-050 stage 1 lands. Until then it uses the
  Ed25519 form that ADR-050 §3 allows during dual-accept. This is a signature on a digest. It is not a
  new key type.
- **Only the digest may cross the chain boundary**, and only when a consumer needs to verify usage.
  Detailed metrics, log lines and alarm values never go on-chain (`AGENTS.md`; ADR-012 §3). The digest
  is a commitment. It contains no tenant payload and no personal data. Whether digests are posted, and
  how often, is Open question 5. It is not decided here.
- **Validator sampling** (ADR-029) works on digests. A validator asks the Agent for one batch of a
  lease, checks it against the signed digest, and reports the result to the chain as an attributable
  score (ADR-011). The validator does not need the tenant's key, because it verifies the digest and
  does not read the metric values.
- **Autoscaling** is out of scope. The issue asks that signed metrics be usable by autoscaling. Any
  autoscaler that reads a tenant's metrics is a tenant-side consumer that holds the observation key, so
  it is a separate design (Out of scope).

### 6. Alarms

- Alarm rules are part of the committed `WorkloadSpec`, so the Agent can evaluate them without asking
  anyone. Rules are bounded: a fixed maximum number of rules per workload, each with a fixed set of
  operators, a fixed window, and no user-supplied code.
- The Agent evaluates rules locally against its own counters. It writes **alarm-state events** as
  signed, encrypted records to the same sink, under §2 and §5. An alarm therefore fires with the
  Control Plane down, because nothing in its evaluation or delivery calls the Control Plane.
- The Agent takes no provider-initiated action on an alarm. Remediation, including autoscaling, notifies
  the tenant or runs on the tenant's own side. The Agent does not reschedule or restart a workload on an
  alarm. That would be runtime orchestration, which needs ADR-038 and ADR-019 gates.
- The tenant's CLI or console reads alarm-state events from the sink and decrypts them with the
  observation key.

### 7. Tenant reads: pull, live tail and CLI

- The tenant reads from its sinks directly, with its own client (CLI or console) that holds the
  observation key. No Control Plane session, login or API key is needed. The tenant's wallet signs
  nothing for reads, so read access does not depend on any chain write.
- **Live tail** is a long-poll on the sink, resuming from the last verified `(stream, sequence)`. The
  client checks the sequence, the digest signature and the AEAD tag before it shows a record. A
  sequence gap is shown as a gap, never silently skipped.
- The Agent honours the chain state that already governs stopping (ADR-044 §6): when a lease is
  terminal, the Agent flushes or drops the buffer as §8 says and stops pushing.

### 8. Buffers, retries and timeouts

Observation must never affect the workload. The rules are:

- **Bounded buffers.** Each lease has a local ring buffer with a fixed byte cap and a fixed age cap.
  When it is full, the oldest records are dropped and a **signed gap record** states how many records
  and bytes were dropped and for which sequence range. A drop is never silent.
- **Bounded retries.** Sink pushes retry with exponential backoff and a fixed attempt limit. After the
  limit, the batch is dropped with a gap record, not retried forever. This avoids the unbounded-retry
  pattern that CLAUDE.md flags for the orchestrator's retry path (`internal/orchestrator/worker.go`).
- **Timeouts.** Every sink request has a timeout. Collection never waits on a sink.
- **Degraded state is reported.** The Agent reports sink failure through its own state, as ADR-028's
  disconnected mode does for the Control Plane. It does not report a sink that is down as healthy.
- **Isolation.** Buffers, sequences and gap records are keyed by `lease_id`. There is no shared buffer
  across leases on the same Agent.

### 9. Storage: no new layer is introduced

This ADR introduces **no** database, time-series store, log index or object store. Specifically:

- A sink is a delivery endpoint for ciphertext. The ADR-045 mailbox shape is the first choice, and it
  holds envelopes only transiently (ADR-045 §4). Any sink that retains observation output for a retention
  window is a storage layer. Such a layer needs its own ADR under ADR-012 §6, since `AGENTS.md` prohibits
  another database and decentralized storage until that gate is accepted. This applies to a log store, a
  time-series store, and the object-store path of #58 (ADR-021 for decentralized storage).
- Until such an ADR is accepted, a tenant may only use a sink that it operates itself or that the
  accepting reviewer approves as a mailbox.

## Threat model

New exposure this design creates, beyond ADR-012 §2 and ADR-043's threat model:

| Threat | Effect | Mitigation |
|---|---|---|
| Sink reads the batches | Tenant learns metadata and volume: sizes, timing, counts, `lease_id` | Payloads encrypted (hybrid HPKE); the metadata leak is stated and accepted. Padding is an open option (Open question 6) |
| Sink withholds or drops batches | Tenant sees gaps and no logs | Sequence numbers and signed gap records make drops visible; the tenant may configure two sinks (§2) |
| Sink alters a batch | Tenant reads forged output | AEAD tag and the signed digest (§5); the client refuses any record that fails either |
| Sink replays an old batch | Stale output shown as live | Sequence in the HPKE `info` and in the signed range; the client checks monotonicity |
| Batch moved to another lease or tenant | Cross-tenant disclosure | `lease_id` and stream bound in `info` and in the signature; no shared buffer; per-lease keys by construction (§3) |
| Provider reads the tenant's logs | Confidentiality lost to the host | **Not solved.** The Agent sees plaintext before encryption (§4). Solved only by Stage 4 TEE work (ADR-022, #60) |
| Provider fabricates metrics | Tenant or validator sees false counters | Agent-signed digests (§5); validator sampling (ADR-029, ADR-011); the tenant cannot verify counter truth alone, and this ADR does not claim it can |
| Provider suppresses records | Missing history | Signed gap records; sequence gaps visible to the tenant; validator sampling of digests |
| Workload floods logs or metrics | Sink cost, Agent CPU and memory exhaustion | Byte and age caps (§8); per-workload rate cap; the tenant pays for sink bytes (§Consequences); compression with a fixed budget |
| Container impersonates another lease's records | Misattributed logs | Agent stamps `lease_id` from its own mapping; the container writes only to its own stdout |
| Secrets leak through logs | Secret disclosure to the tenant's sink | The Agent never logs decrypted spec fields or key material (§4). What the tenant's own workload prints is the tenant's responsibility |
| Alarm spoofing | False alarm or suppressed alarm | Alarm events are signed (§5, §6) and the client verifies them |
| Observation key lost | Tenant cannot read its history | No escrow (ADR-012 §4); documented as unrecoverable |
| Key compromise after the fact | Past output exposed | Key rotation and destruction are the erasure mechanism (ADR-012 §4). Rotation within a lease is not supported by this ADR (Open question 4) |
| Linkability across leases | Tenant activity is linked by key or timing | Inherited from ADR-045 §1 (stated, not solved); one observation key per lease |

## Tests required

A future implementation must pass the following, each as a separate test, not as a single end-to-end
check:

1. **No Control Plane in the path.** An end-to-end run with the Control Plane stopped: a tenant reads
   live logs, reads metrics and receives an alarm event. The test reports each result separately.
2. **Ciphertext-only sink.** A sink test that scans every stored byte for the plaintext of a known log
   line and fails if any appears.
3. **Cross-lease refusal.** A batch sealed for lease A, moved to lease B's sink or stream, fails HPKE
   decryption and is rejected by the client.
4. **Cross-tenant isolation.** Two tenants on one Agent. Tenant A's client cannot decrypt, list or
   infer tenant B's records, and the Agent's buffers for A and B never share memory or a sequence.
5. **Digest signature.** A tampered batch, a batch with a wrong digest and a batch signed by a
   different Agent identity are each refused.
6. **Replay and reorder.** Replayed, reordered and duplicated batches are detected by sequence. A
   duplicate is accepted at most once.
7. **Gap visibility.** Forced sink outage beyond the byte cap produces a signed gap record covering the
   exact dropped range, and the tenant client shows it.
8. **Bounded retry.** A sink that always fails stops being retried after the configured attempt limit.
   The workload keeps running.
9. **Non-interference.** A workload that writes to stdout at a high rate does not slow or stop its
   container's start, stop or status reporting beyond a stated bound. A sink that hangs does not block
   collection.
10. **Stopped lease.** When a lease reaches a terminal state, collection stops, the buffer is flushed or
    dropped with a gap record, and no further batch is pushed.
11. **Alarm without Control Plane.** A threshold breach produces a signed alarm-state event with the
    Control Plane unreachable.
12. **Custodial path off by default.** A custodial (v1) workload produces no observation output unless
    the Open question 3 decision is accepted.
13. **No secrets in Agent logs.** A test submits a spec with a known secret and verifies the secret
    never appears in the Agent's `tracing` output, its buffers, or its gap records.
14. **Chain boundary.** A test asserts that no log line, alarm value or per-container metric value is
    written to any extrinsic or chain storage item. Only a digest may appear, and only where §5 allows it.
15. **Hybrid primitives only.** A test asserts that the observation encryption uses the hybrid KEM and
    that the signature uses the composite form once ADR-050 stage 1 is live. The KEM part depends on
    ADR-050 stage 0 (hybrid KEM) being in place. It also asserts that no
    NIST curve is accepted (ADR-048).
16. **Metric honesty.** While #146 is open, the tenant-facing metrics path reports "not available"
    rather than zero counters.
17. **Erasure.** After observation-key destruction, previously stored ciphertext cannot be decrypted by
    the tenant's client.

## Out of scope

- **Metrology**: which counters exist, their units, sampling and aggregation. Owned by #146 and #147.
- **Autoscaling** and any control loop that reads tenant metrics. Needs its own design and gate.
- **Any new database, time-series store, log index, object store or decentralized storage layer.** Each
  needs its own ADR under ADR-012 §6 before implementation. This ADR introduces none. The object-store
  path of #58 is not decided here.
- **Provider confidentiality for logs and metrics** from the host. Needs Stage 4 TEE work (ADR-022, #60).
- **Direct tenant-to-Agent delivery and reachability**, which belong to ADR-020's mesh gate.
- **Retention periods, pricing, billing and cost recovery.** Product choices (Open questions).
- **Console and UI design.** The CLI and console are product work.
- **Changes to ADR-029, ADR-043, ADR-044, ADR-045 or ADR-050.** This ADR refers to them. Any amendment
  is made in its own document.
- **Tracing output of the Agent and the Control Plane for operators.** It stays operator-facing.

## Consequences

- K9 can be judged for observation data once the open questions are settled. Without this, "any party
  can reconstruct the state of every workload it is entitled to see" covers state but not logs or
  metrics.
- Tenants gain a read path that needs only their key and a sink. The Control Plane is not on it.
- The Agent gains new, bounded responsibilities: log capture, per-lease buffers, encryption, signing
  and local alarm evaluation. Its resource budget (CPU, memory, disk for buffers) must be stated in the
  implementation PR and tested under test 9.
- Tenants pay for sink bytes. The byte caps make the cost bounded, which is what the issue asks for.
  Pricing is not decided here.
- Observation depends on ADR-045 and on the spec commitment. It cannot ship for custodial workloads
  until the custodial question is decided.
- The metrics path remains a stub until #146 lands. This ADR does not change that.
- The one-way rule (ADR-012 §3) is kept: only digests cross the chain boundary, and no log line or
  metric value is on-chain.

## Decisions (accepted 2026-12-18)

- Q3 (custodial workloads): no observation output for custodial workloads, and no Portal holds an observation key for custody. Reason: a custodial Portal would be an authority that ADR-043 forbids.
- Q10 (stale ADR-045 §3): amend ADR-045 §3 separately to match the X-Wing code. This ADR does not amend ADR-045. Reason: the code is the fact.
- Provider plaintext visibility (no question number): the provider can see the plaintext of logs and metrics before encryption until Stage 4 TEE work (ADR-022, #60). Accepted, and to be stated in user-facing documentation. Reason: no current design can prevent it.

## Open questions for the accepting reviewer

1. **Should K9 be extended** to cover logs, metrics and alarms, or should observation be a separate
   row (for example K10) in ADR-043 §2? This ADR does not decide it.
2. **Which sink ships first**: the ADR-045 mailbox shape, which holds envelopes only transiently and so
   cannot serve a retention window, or a tenant-operated endpoint only, deferring any hosted store until
   its own ADR?
4. **Key rotation within a lease.** The observation key is fixed in the spec (§3). Is that acceptable, or
   should rotation within a lease be specified, which would need its own mechanism?
5. **Digest posting.** Should batch digests ever be posted on-chain, and if so at what frequency and under
   which fee model (ADR-046)? The default in this ADR is never, except where a consumer needs verification.
6. **Padding and metadata.** Is the stated metadata leak (sizes, timing, counts) acceptable, or should
   padding be required, at a cost?
7. **Retention, pricing and billing.** Who sets the retention window, what does it cost, and how is it
   billed? These are product choices and are not decided here.
8. **Who hosts a hosted log store**, if one is ever added: the Portal operator, a third party, or the
   tenant only? Any hosted store needs its own ADR (§9).
9. **Alarm actions.** Are notifications only tenant-side (as this ADR states), or should a sink be able to
   send an alarm to a webhook? A webhook would expose alarm values outside the encrypted path.

## Verification

Checked for this ADR, on `main` at `17412b0`:

- Issue #343 body (`gh api repos/flo2517/openinfra/issues/343`). Issues #146 and #147 (open) and #58 and
  #255 (open) were checked by title and state only.
- `AGENTS.md` (Frozen Architecture, Staged Architecture, Integration rules, Security, Prohibited Changes),
  and `CLAUDE.md` (dashboard read-only, the Control Plane code map, the orchestrator retry gap).
- `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md` §2 (threat model), §3 (data
  classification: metrics and logs rows, the one-way rule), §4 (erasure, key rotation), §6 (gates), §7
  (rollout and rollback).
- `docs/adr/043-control-plane-optional-end-state.md` §1 (Portal), §2 (kill test rows K1–K9), §5 (Stage 1
  gates), §6 (staging).
- `docs/adr/045-tenant-identity-and-spec-delivery.md` §1–§4, §5, §6, §7 (identity, spec commitment,
  HPKE envelope, mailboxes, `delivery` locators, modes, rollback).
- `docs/adr/044-agent-chain-access-and-pull-dispatch.md` §6 and the mode names, as cited in ADR-045.
- `docs/adr/048-no-nist-p256.md` §1–§2 (prohibition, allowed primitives).
- `docs/adr/050-post-quantum-hybrid-signatures.md` §1–§4 (composite signature, hybrid KEM for stored
  encryption, stages).
- `docs/adr/046-transaction-fees-and-anti-spam.md` (style and fee context).
- Source, with the lines cited above: `protocol/proto/openinfra/agent/v1/agent.proto` (RPCs 11–44,
  `StreamMetrics` 18 and 305–307, `GetUsageSummary` 32);
  `protocol/proto/openinfra/controlplane/v1/control_plane.proto` (RPCs 15–56, `ReportHeartbeat` 23,
  workload RPCs 37–39);
  `provider-agent/crates/agent-api/src/lib.rs` (168–175, 943–948);
  `provider-agent/crates/agent-executor/src/lib.rs` (1645–1652);
  `provider-agent/crates/agent-cli/src/main.rs` (1535);
  `control-plane/internal/providerjoin/service.go` (351);
  `control-plane/internal/providerjoin/redis.go` (13, 43);
  `control-plane/cmd/controlplane/main.go` (378);
  `control-plane/internal/eventlog/encryption.go` (62–67);
  `control-plane/internal/eventlog/eventlog.go` (234, as cited by ADR-050).
- Searches: `grep` for log, metric, telemetry, dashboard, heartbeat, stdout and `LogsOptions` across
  `provider-agent/`, `control-plane/`, `protocol/` and `blockchain/`. No tenant log path and no container
  log capture were found.

Not verified: that ADR-044 §6 and ADR-029 §6 say exactly what ADR-045 and this ADR cite them for, beyond
the sections read in the references above. Each of those citations is to a section named by the
referring document and should be checked by the accepting reviewer.

No build or test was run: this change is documentation only.
