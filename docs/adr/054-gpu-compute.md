# ADR-054: GPU compute: attribution, measurement and proof of GPUs (EC2 GPU equivalent)

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended answers to the questions in the Decisions section were accepted, except the economy questions, which stay open). This acceptance does not authorize implementation: every gate named in the Decision section still applies. Nothing in this document is implemented, and no code, proto, runtime or
configuration changes with it. Refs #342 (the GPU row of the AWS-equivalent roadmap, tracked under
#255, section P4). The accepting reviewer decides the Open questions in §"Open questions for the
accepting reviewer" before any gate in this document is lifted.

This ADR does not lift any `AGENTS.md` prohibition by itself. It fixes the model that the
implementation slices must follow, and it names which other work (#146, #147, #57, ADR-029, ADR-033,
ADR-038) each slice depends on.

## Context

### What issue #342 asks for

Issue #342 asks for four things: a GPU model for Docker (whole-device passthrough first, MIG sharing
later), isolation and drivers; a real GPU inventory (model, VRAM, count) announced in the on-chain
offer; on-chain scheduling that accounts for requested GPUs; real measurement of `gpu_seconds`
billed through escrow; and a GPU resource proof by validators tied to #57. Its acceptance criteria
are: a workload asking for one GPU lands on a provider that has one and sees exactly that GPU, and
`gpu_seconds` is billed; a provider that announces a GPU it does not have fails a challenge.

### What exists today (verified in this worktree at `origin/main` 17412b0)

Every claim below was checked against the file named. Line numbers are as of that commit.

**Protocol (`protocol/proto/openinfra/shared/v1/shared.proto`).**

- `ResourceCapability` (`:36`) carries `GPUCapability gpu = 7` (`:43`) and
  `bool virtualization_capable = 10` (`:56`).
- `GPUCapability` (`:59-64`) has `model` (string, 1), `vram_total_mb` (int64, 2),
  `vram_available_mb` (int64, 3) and `count` (int32, 4). It has no per-device list, no device
  identifier and no driver or runtime version.
- `ResourceRequirements` (`:123`) has `int32 gpu_count = 4` (`:127`).
- `MeteringSummary` (`:260`) has `metering_schema_version = 6` (`:286`) and
  `uint64 gpu_seconds = 12` (`:297`), documented as "Reserved: priced at 0 and not charged in v1".

**Agent (`provider-agent/`).**

- `agent-inventory/src/lib.rs:219-230`: `SystemResources` has CPU, RAM, storage and
  `virtualization_capable` (ADR-033 §7). It has no GPU field. `agent-inventory/Cargo.toml:7` depends
  only on `sysinfo`. Nothing in `agent-inventory` mentions GPU, NVIDIA or NVML.
- `agent-cli/src/main.rs:1373-1398`: `resource_capability()` builds the `ResourceCapability` sent on
  `CompleteJoin` and on every heartbeat. It sets no `gpu` field, so the value is the proto default
  (unset). The GPU field is therefore never populated on the wire.
- `agent-executor/src/lib.rs:515-523`: the Docker `HostConfig` sets `memory`, `memory_swap`,
  `nano_cpus`, `pids_limit`, `security_opt: no-new-privileges:true`, `cap_drop: ALL` and `init`. It
  sets no `device_requests` and no device list. No GPU device is passed to any container today.
- `agent-executor/src/lib.rs:1653-1674`: `usage_summary` builds its `UsageSample` with
  `gpu_seconds: 0` as a literal (`:1673`). The same literal appears in `agent-executor/src/vm/mod.rs:705`.
  `gpu_seconds` is therefore always 0 on the wire.
- `agent-api/src/lib.rs:190` and `:401-432`: the `MeteringSummary` signing bytes already include
  `gpu_seconds` (`be_u64`).

**Control Plane (`control-plane/`).**

- `internal/workloadapi/service.go:422-423`: a workload with `requirements.GpuCount != 0` is rejected
  with "GPU unsupported in MVP". This is the only enforcement point for GPU requests today.
- `internal/scheduler/*.go`: no GPU reference (grep). Placement ignores GPUs entirely.
- `internal/metering/price.go:76`: `gpu_seconds` is "intentionally not priced" (ADR-029 §1).
- `internal/resourcemarket/reconciler.go:131-133`: the offer is built from CPU, RAM and storage only.
  `reconciler.go:195-196` states that this reconciler "never sets" offer `Capabilities`.

**Chain (`blockchain/`).**

- `pallets/resource-market/src/lib.rs:98-102`: `ResourceOffer` has `cpu: u32`, `ram: u64`,
  `storage: u64`, `capabilities: BoundedVec<u8, MaxCapabilitiesLen>` and the zone. It has no GPU
  field. `runtime/src/lib.rs:708` sets `MaxCapabilitiesLen = 256`. The string `"gpu,fast-nvme"` in
  `runtime/src/golden_fixtures.rs:115-121` is a test fixture, not a schema.
- `pallets/escrow/src/lib.rs:869` and `:2172` (`:2123` documents the payload): the signed escrow
  evidence carries `gpu_seconds`, and the field is not priced.
- `runtime/src/lib.rs:30-33` and `:68`: the repository's `spec_version` bump convention. Issue #255
  states the working rule: bump `spec_version` on every runtime code change (#255 body, "Règle de
  bump `spec_version`"; applied by #263).

**Virtualization and Docker.**

- `docs/adr/033-vm-execution-backend.md:250-251` (Accepted): "No host device passthrough by default:
  no VFIO/GPU passthrough". Any device passthrough for VMs is default-deny and needs explicit opt-in.
- `docs/adr/006-docker-runtime.md`: Docker through bollard is the MVP workload runtime.
- `docs/adr/029-metering-billing-escrow-settlement.md:111`: GPU is "reserved, `gpu_seconds` field
  present, priced at 0 and not billed in v1". `:114` says real GPU billing needs an explicit schema
  bump, and old evidence stays readable.

**Related issues (titles checked via `gh api`).** #146 "Real per-container usage-metric collection
for GetUsageSummary". #147 "Wire internal/metering into a running scheduler + HTTP endpoints". #57
"Implement the Proof of Resource protocol". ADR-012 §6 (`:223-226`) says #57 extends the challenge
model (ADR-007) and the evidence model (ADR-011 §3) to CPU, RAM and GPU, needs no new gate, and does
need a `protocol/proto` change with full consumer analysis.

### What is missing

GPU is a dead field end to end: the Agent cannot see a GPU, cannot announce one, cannot hand one to a
container, cannot count its use, and the Control Plane refuses any request for one. Filling in the
existing fields is not enough: the on-chain offer has no typed GPU capacity, and the Agent has no
rule for which device belongs to which workload.

## Decision

### 1. Scope of this ADR

This ADR decides five things and leaves four to the reviewer:

- **Decided:** the placement of every GPU fact (device inventory, on-chain capacity, assignment,
  measurement, proof); the attribution rule (one device, one workload, assigned by the Agent); the
  Docker isolation constraints; the measurement definition of `gpu_seconds`; the rollout order.
- **Left to the reviewer (Open questions):** the GPU classes offered, pricing, the proof economics,
  the exact Docker mechanism, and whether MIG or time-slicing ever ships.

### 2. Kill-test judgement (ADR-043 §2)

Against the Control-Plane-kill test:

- **K3 (scheduling)** and **K4 (deployment)** are the rows GPU touches. The GPU-aware placement
  decision belongs to on-chain scheduling (`pallet-scheduling`, ADR-038), not to
  `control-plane/internal/scheduler`. The Agent checks the claim locally before it accepts a lease
  (§4). With this split, no GPU decision needs a Control Plane.
- **K6 (proof)** is a validator-side check (§6). It adds no Control Plane role.
- **K7 (settlement)** is unchanged: escrow settles `gpu_seconds` like any other signed dimension,
  once the pricing decision (Open questions) exists.
- **No new Control Plane authority, even transitionally.** The Control Plane does not decide GPU
  placement, does not sign GPU proofs, does not hold a GPU origin, and does not store a GPU
  assignment as state of record. Its only GPU role is the existing relay of the Agent's
  `ResourceCapability` and the existing `workloadapi` gate at `service.go:422`. That gate stays until
  the slice in §8 that lifts it.

### 3. Inventory and announcement

**3.1 Agent inventory.** The Agent discovers GPUs locally (method: Open question, because the
NVIDIA-side discovery API is not checked in this repository) and reports, per device: model, total
VRAM, a stable local device identifier, and the device-node paths needed for passthrough (§5). The
Agent treats "no GPU found" and "discovery failed" the same way, as zero GPUs, and reports discovery
errors in logs and in its state. It never reports a GPU it has not positively enumerated.

**3.2 Wire (`shared.proto`, additive).** The change extends `GPUCapability` (`:59-64`) rather than
adding a parallel message. Proposed additive fields, using numbers not yet used in the message:

- `repeated GpuDevice devices = 5;` with `GpuDevice { string model = 1; int64 vram_total_mb = 2;
  string device_ref = 3; }`, where `device_ref` is an Agent-local index or opaque ID, not a PCI bus
  address or a vendor UUID (see §9, privacy).
- `string driver_version = 6;` (optional, informational only; never used for an access decision).

Existing fields 1-4 keep their meaning. `count` stays the authoritative device count, and `devices`
must have exactly `count` entries when present. Wire compatibility: all new fields are proto3
defaults. An Agent that predates this change omits them and is read as `count` 0 (fail closed). A
Control Plane that predates it ignores unknown fields. The Control Plane must not read an absent
`gpu` as "zero GPUs was verified". The consumer analysis (required by `AGENTS.md`) is in §10.

**3.3 Heartbeat.** The GPU inventory rides the existing `ResourceCapability` on `CompleteJoin` and
`ReportHeartbeat`, as `agent-cli/src/main.rs:1373` already does for other fields. No new RPC.

**3.4 On-chain offer (runtime, bounded).** The on-chain offer records only capacity facts, never
live telemetry. Proposed: `ResourceOffer` gains `gpu_count: u8` (bounded by a `MaxGpusPerOffer`
constant, for example 16) and `gpu_class: BoundedVec<u8, MaxGpuClassLen>` (a short class identifier
from a catalog the reviewer defines). Not on-chain: VRAM available, utilization, device identifiers,
driver versions, model strings beyond the class identifier. The existing free-form `capabilities`
bytes (`resource-market/src/lib.rs:102`) are not reused for GPU: they have no type, no bound per
field, and nothing reads them today (`reconciler.go:195-196`). A typed field is what the scheduling
pallet can check deterministically.

The runtime change is an extrinsic-signature and storage-layout change to `ResourceOffer`. It needs a
`spec_version` bump under the #255 rule. Migration of existing offers (default `gpu_count = 0`) is
part of that change and is tested (§"Tests required").

### 4. Attribution: one device, one workload, assigned by the Agent

- **Exclusive whole-device assignment (v1).** A GPU is assigned to at most one running workload at a
  time. Sharing (MIG, time-slicing) is out of scope (§"Out of scope").
- **Agent-side assignment.** On accepting a lease that names `gpu_count = N`, the Agent verifies
  locally that at least `N` unassigned devices exist and assigns them. If not, it refuses the lease
  (fail closed) and does not report `RUNNING` (`AGENTS.md`'s finality rule). This check runs on pull
  dispatch (ADR-043 §4) and on the transitional push path (ADR-043 §7), so both paths refuse the same
  overcommit.
- **Persistent mapping.** The Agent stores `workload_id → [device_ref]` in its local state, as
  `AGENTS.md` requires for every Docker workload. The mapping survives restarts. On restart, a device
  already mapped to a running container is not reassigned, and a mapping with no container is
  released only after the container state is confirmed gone.
- **No on-chain assignment record.** The assignment is Agent-local, derived from the lease and the
  Agent's own state. Only the lease (already on-chain) and the signed measurement (§6) leave the
  Agent.

### 5. Docker isolation

GPU passthrough is an addition to the Docker `HostConfig` in `agent-executor/src/lib.rs:515-523`. It
does not replace any existing constraint. Required, and not negotiable under `AGENTS.md`:

- `nano_cpus`, `memory`, `memory_swap` and `pids_limit` keep their current values, sized as they are
  for any container.
- `security_opt: no-new-privileges:true` and `cap_drop: ALL` stay. Passthrough must not add a
  capability.
- `privileged` is never set. No host `/dev` is mounted. The container receives only the device nodes
  of its assigned devices, taken from a fixed allowlist of device-node patterns owned by the Agent
  (not from the tenant's spec).
- The tenant's spec cannot name a device, a device path, or a device ref. The Agent picks devices.
- The Docker mechanism that exposes a GPU to a container (CDI through the NVIDIA Container Toolkit,
  or the older device-request interface through bollard) is **not verified** here: no
  `device_requests` or CDI code exists in `agent-executor`, and the bollard API version is not
  checked. It is an Open question, and the implementation must confirm it against the pinned bollard
  version.

VM workloads are not covered. VFIO passthrough for VMs stays default-deny under ADR-033 §6 (`:250`)
and needs its own ADR.

### 6. Measurement: `gpu_seconds`

**Definition (proposed).** For each workload, `gpu_seconds` is the integer count of seconds during
which at least one device is assigned to the workload and its container is in the running state,
summed over the metering period, with each device counted once per second regardless of its
utilization. Counting by assignment, not by utilization, means a tenant cannot be billed more by a
busy-looking GPU, and a provider cannot be paid for an idle device by reporting low utilization. If
the definition must change to price by device-seconds (`gpu_seconds × count`) or by utilization, that
is a pricing decision in Open questions, and the schema bump in §8 applies.

**Source.** The Agent observes container state and its own assignment, the same way it does for other
usage. Real per-container collection is #146's scope; this ADR depends on it and does not implement
it. The current literal `gpu_seconds: 0` (`agent-executor/src/lib.rs:1673`, `vm/mod.rs:705`) is
replaced only when #146 provides the counter.

**Signing and schema.** `MeteringSummary` already signs `gpu_seconds` (`agent-api/src/lib.rs:401-432`)
and `metering_schema_version` (`shared.proto:286`) exists for this purpose. Changing the meaning of
`gpu_seconds` from "reserved, zero" to "measured" is a schema change under ADR-029 §1 and §11 (`docs/adr/029-metering-billing-escrow-settlement.md:114`): old evidence
keeps its meaning and is not reinterpreted.

**Pricing.** `gpu_seconds` stays unpriced (`metering/price.go:76`) until the pricing Open question is
answered. Measuring it does not make it billable.

### 7. Chain-side check of the measurement

The escrow evidence already carries `gpu_seconds` (`escrow/src/lib.rs:869`, `:2172`). This ADR adds
no on-chain measurement. Escrow remains the only settlement path, and it settles only what the
pricing decision prices. No detailed per-device or per-second GPU metric goes on-chain
(`AGENTS.md`, ADR-012 §3).

### 8. Proof of GPU resource (#57)

Proof of Resource extends the challenge model (ADR-007) and the evidence model (ADR-011 §3). It needs
no new gate (ADR-012 §6). This ADR fixes only the boundary:

- The Agent's signed inventory (§3) is a **claim**. A validator challenge tests it. A GPU that the
  Agent announces but cannot run work on fails the challenge, which meets acceptance criterion 2.
- Only a **hash or commitment** of the challenge evidence goes on-chain, anchored by `payload_hash`
  as in ADR-011 §3. Raw challenge output, timing and per-device detail stay off-chain.
- The challenge workload (what computation a validator asks a GPU to run and how it checks the
  answer) and its cost are Open questions. This ADR does not choose them.

### 9. Privacy

Vendor device UUIDs and PCI bus addresses are stable identifiers. Putting them on-chain, or in a
public heartbeat, would let anyone correlate a provider's hardware across leases. They are therefore
kept Agent-local (`device_ref` is an opaque Agent-local value, §3.2). The model string and VRAM total
are public capacity facts and may go on-chain as the class identifier (§3.4), which carries no
device identifier.

### 10. Wire and consumer analysis (required by `AGENTS.md`)

Consumers of `ResourceCapability` and `GPUCapability` today:

- **Go:** `internal/agentmanager/directory.go:59` and `manager.go:18,33` (carry the message whole);
  `internal/providerjoin/service.go:558` (`validateCapabilities`, which does not read `gpu`);
  `internal/scheduler/rank.go` (reads CPU, bandwidth and `virtualization_capable`, not `gpu`);
  `internal/resourcemarket/reconciler.go:131-133` (reads CPU, RAM, storage only);
  `internal/dashboard/dashboard.go:103`.
- **Rust:** `agent-cli/src/main.rs:1373-1398` (builds the message, does not set `gpu`).
- **Protocol generation:** `protocol/generated/go/shared/v1/shared.pb.go` and the Rust bindings
  generated at build time. Both must be regenerated (`make proto`).

No consumer reads `gpu.count`, `gpu.model` or the VRAM fields for a decision today, so the additive
change changes no existing behavior. The field numbers `5` and `6` are unused in `GPUCapability`.
`buf` breaking-change checks must pass (`make proto`). The `workloadapi` gate at `service.go:422` is
not a consumer of the message and is lifted only by the slice that adds GPU placement.

### 11. Rollout (ADR-012 §7)

Each slice keeps its predecessor operable for one release, and each slice's rollback is a
configuration change, not a runtime re-grant.

- **Slice 1, inventory only.** Agent reports devices (§3.1–3.3). No placement, no assignment, no
  metering change. The `workloadapi` gate stays. Rollback: the Agent stops reporting `devices`;
  `count` reverts to 0.
- **Slice 2, on-chain capacity.** Runtime change (§3.4) with `spec_version` bump; offers carry
  `gpu_count` and `gpu_class`. Rollback: the field is not read by scheduling; the pallet keeps the
  bounded default 0.
- **Slice 3, assignment and placement.** Agent assignment (§4), Docker passthrough (§5), and
  `workloadapi` lifts its `GpuCount != 0` rejection for this slice only. Rollback: restore the
  rejection (a single line in `service.go`), and the Agent refuses GPU leases.
- **Slice 4, measurement.** `gpu_seconds` measured (§6) after #146. Still unpriced. Rollback: the
  Agent reports 0 again, and old evidence keeps its meaning.
- **Slice 5, proof.** Validator GPU challenges (§8) after #57. Rollback: the challenge type is
  disabled per the ADR-007 mechanism.

A slice that cannot be rolled back has not met its exit criteria (ADR-012 §7).

### 12. Runtime and security rules that apply to every slice

- Runtime code: bounded collections, checked arithmetic, no floats, explicit origin checks. The
  announcement origin is the provider's own signature (ADR-044 pattern), never a Control Plane root.
- Every runtime change bumps `spec_version` (#255 rule, §3.4).
- No new database or storage layer. Any proposal for one needs its own ADR under ADR-012 §6 (see
  "Out of scope").
- Docker stays the runtime (ADR-006). No Kubernetes.

## Threat model

New exposure this design creates, beyond ADR-012 §2 and ADR-043's threat model:

| Threat | Effect | Mitigation direction |
|---|---|---|
| Over-advertised GPUs (announces devices it does not have) | Tenant placed on absent hardware | Proof challenge (§8); Agent refuses leases it cannot satisfy (§4); slashing per ADR-036 |
| Double assignment (one device to two workloads) | Two tenants share a device they were not promised, or a workload is killed | Agent-local exclusive assignment (§4); persistent mapping; refusal on overcommit |
| Device escape from the container (privileged mode, host `/dev`, extra capability) | Tenant reads host or other tenants' data | `privileged` never set; allowlisted device nodes only; `cap_drop: ALL`, `no-new-privileges` kept (§5) |
| Tenant chooses a device or path in its spec | Tenant reaches devices it was not assigned | The spec cannot name a device; the Agent picks (§5) |
| Residual GPU memory between tenants (VRAM not cleared) | Data leaks from the previous workload | Open question: scrub policy; until decided, whole-device reuse is not offered across tenants without the scrub decision |
| Metering inflation by the provider (claims more `gpu_seconds`) | Tenant overcharged | Measurement by assignment and container state, signed by the Agent; validator sampling (ADR-029 follow-up); pricing stays at 0 until decided |
| Metering deflation by the provider | Provider underpaid, a commercial dispute | Same signed record; disputes via ADR-036 |
| Device identifier correlation | Provider hardware tracked across leases | Device IDs stay Agent-local; no vendor UUID or PCI address on-chain (§9) |
| Side channel between tenants on the same host | Timing or power inference across workloads | Not solved here. Whole-device exclusive assignment reduces but does not remove it. Open question |
| Driver or runtime mismatch between Agent and host | Workloads fail or behave differently | Driver version is informational; the Agent verifies the runtime before reporting a device (method: Open question) |

## Tests required

A future implementation must pass these, each as its own test, and report failures rather than
skipping them (`AGENTS.md`):

1. **Inventory.** The Agent with zero GPUs reports `count = 0`. The Agent with a discovery error
   reports zero and an error, never a guess. The Agent with N devices reports exactly N `devices`
   entries, and `count == len(devices)`.
2. **Wire compatibility.** A `ResourceCapability` encoded by a pre-change Agent decodes in the new
   Control Plane with `count = 0`. A new encoding decodes in the pre-change Control Plane without
   error. `buf` breaking-change check passes; `make proto` regenerates Go and Rust with no diff left
   uncommitted.
3. **Offer schema.** The runtime accepts an offer with `gpu_count` within `MaxGpusPerOffer`, rejects
   `gpu_count` above it, and rejects an unknown `gpu_class` length above `MaxGpuClassLen`. Migration
   of existing offers yields `gpu_count = 0`. Runtime `spec_version` is bumped in the same change.
4. **Placement and overcommit.** A lease for `N` GPUs on an Agent with fewer than `N` free devices is
   refused. A lease for one GPU on an Agent with one free device is accepted and assigned exactly that
   device. Two leases for one device: the second is refused.
5. **Attribution across restart.** Kill the Agent with a GPU workload running. On restart, the device
   stays assigned to the same workload; no second workload receives it. After the container is gone
   and confirmed, the device is released.
6. **Acceptance criterion 1 (from #342).** A workload requesting one GPU on a provider with one GPU
   runs; inside the container exactly that device is visible (for example, the container reports one
   device and its model string matches the Agent's report); `gpu_seconds` is non-zero over the run.
7. **Isolation.** The created container has `privileged = false`, `cap_drop = ALL`,
   `no-new-privileges`, the same `nano_cpus`, `memory`, `memory_swap` and `pids_limit` as a non-GPU
   container, no host `/dev` mount, and device nodes only from the allowlist. A spec that names a
   device path is rejected.
8. **Measurement.** `gpu_seconds` equals the assigned-and-running seconds in a controlled run within a
   stated tolerance of one sampling interval. Stopping the container stops the count. Assignment
   without a running container does not count.
9. **Signing.** A `MeteringSummary` with non-zero `gpu_seconds` verifies on the Go side and the Rust
   side using the same bytes (the existing `agent-api` and `metering` signing tests extended). A
   tampered `gpu_seconds` fails verification.
10. **Acceptance criterion 2 (from #342).** A provider that announces a device it does not have fails
    a validator GPU challenge (§8), and the failure is recorded as the challenge outcome, not as a
    pass with a fallback.
11. **Fail-closed workloadapi.** With slice 3 disabled, a `GpuCount != 0` request is rejected at
    `service.go:422` as before. With slice 3 enabled, the same request is accepted only when a
    provider with free GPUs exists.
12. **Degraded reporting.** A GPU request with no eligible provider reports "no GPU capacity" as a
    failure, never a silent success or a CPU-only fallback.

## Out of scope

- **MIG, time-slicing and any GPU sharing between workloads.** A later ADR.
- **VM GPU passthrough (VFIO).** Default-deny under ADR-033 §6 (`docs/adr/033-vm-execution-backend.md:250`).
  Needs its own ADR and its own threat model.
- **The proof workload and its cost** (§8). Part of #57's design, not decided here.
- **GPU classes offered, pricing, and proof economics.** Product choices (Open questions).
- **Any new database or storage layer** for GPU state, inventory or measurements. Under ADR-012 §6,
  any such layer needs its own accepted ADR before it is introduced. The inventory and measurements
  above use existing state (the Agent's local state, the existing metering path and PostgreSQL where
  it already holds metering rows).
- **The implementations of #146, #147 and #57.** This ADR depends on them and does not do them.
- **Changes to ADR-038's `pallet-scheduling` design** beyond the GPU-capacity check it needs. Those
  changes need a follow-up in ADR-038's own document.
- **Any change to `control-plane/internal/scheduler`** as a placement authority. GPU placement is
  on-chain (§2).
- **Tenant-visible device identifiers, attestation of GPU hardware (#60, #61), and TEE.** ADR-022's gate.

## Consequences

- **Kill test.** GPU placement and attribution run on-chain or in the Agent, so K3 and K4 stay
  Control-Plane-independent. The Control Plane gains no authority (ADR-043 §1 and §2).
- **Protocol.** `shared.proto` changes are additive only (§3.2, §10). Regeneration is required in both
  languages. No hand-written duplicate struct is introduced.
- **Runtime.** `ResourceOffer` changes (§3.4). Every runtime change in this series bumps
  `spec_version` under the #255 rule, so each slice that touches the runtime is a `spec_version` bump.
  All new runtime code uses bounded collections, checked arithmetic, no floats, and explicit origin
  checks.
- **Metering.** `gpu_seconds` becomes measured in slice 4, under the existing signed schema and the
  `metering_schema_version` path (ADR-029). It stays unpriced until the pricing decision. Old evidence
  keeps its meaning.
- **Security.** Docker constraints in AGENTS.md (CPU, memory, PID quotas, `no-new-privileges`,
  persistent workload-to-container mapping) apply to every GPU container without exception.
- **Order of work.** Slice 1 can start as soon as this ADR is accepted, because it touches only the
  Agent and the proto. Slices 3 and 4 wait on #146. Slice 5 waits on #57.
- **Product.** Until the Open questions are answered, the GPU path can be built but not offered
  commercially: no class catalog, no price, and no proof economics exist.

## Decisions (accepted 2026-12-18)

- Q6 (scrub policy): whole-device reuse across tenants is not offered until VRAM clearing is verified. Reason: residual data could leak between tenants.
- Provider plaintext visibility: not applicable to the GPU proof data itself; no decision here beyond the threat model already in the ADR.
- Q1 (GPU classes, decided by the owner 2026-12-21): a short list of named models, extended as providers bring other cards. At launch: `nvidia-t4`, `nvidia-rtx-4090`, `nvidia-a100-80g`, `nvidia-h100-80g`. An unlisted model has no class and is not offered. An offer carries one class, so a host with mixed classes declares no GPU. The Agent's mapping is `agent-inventory::gpu_class`.

## Implementation status

- Slice 1 (inventory and announcement): done. `driver_version` (§3.2) is not sent.
- Slice 2 (on-chain capacity): offers carry `gpu_count` and `gpu_class`; an Agent declares them only with passthrough on.
- Slice 3: the chain places a `gpu_count` request on a provider with that many free GPUs, the Agent refuses a spec asking for more than the chain reserved, and assigns and passes the devices. The `workloadapi` accepts GPU requests when on-chain scheduling is on. The tenant asks for a count, not a class. The weights are measured, the six calls that end a lease included. Not exercised on GPU hardware.
- Slice 4 (measurement): waits for #146; `gpu_seconds` is still 0.
- Slice 5 (proof): waits for #57.

## Open questions for the accepting reviewer

1. **Which GPU classes are offered at launch**, and what are the `gpu_class` identifiers? Decided, see §"Decisions".
2. **Pricing.** Is `gpu_seconds` billed per device-second, per device-second weighted by class, or
   by utilization? What is the rate, and which `price_version` covers it? (Product choice; ADR-029 §1.)
3. **Proof economics.** Who pays for a validator GPU challenge, how often, and what does a failed
   challenge cost the provider (slashing per ADR-036, or a smaller penalty)? (#57 and ADR-036.)
4. **Docker mechanism.** CDI through the NVIDIA Container Toolkit, or the older device-request
   interface through bollard? Which bollard version and which toolkit version are pinned? **Not
   verified in this repository.** The implementation must confirm it.
5. **Device discovery.** Which discovery API does the Agent use, and what does it do when the driver
   is present but the runtime is not? **Not verified.** Provisional (slice 1, PR #461): the Agent
   lists devices with `nvidia-smi --query-gpu=index,name,memory.total`, behind the `GpuProbe` trait in
   `agent-inventory::gpu`, chosen by the coordinator and not yet confirmed by the owner. Any probe error
   reports zero devices. Confirm or replace before slice 3 ships.
7. **Sharing.** Does MIG or time-slicing ever ship, and under which ADR?
8. **Multi-GPU topology.** Is a request for `N > 1` devices on one host allowed to require NVLink or
   a specific interconnect? If so, `gpu_class` or a topology field is needed.
9. **Challenge workload** for §8: which computation does a validator ask a GPU to run, and how is the
   answer checked without putting raw output on-chain?
10. **`gpu_count` ceiling.** Is `MaxGpusPerOffer` (suggested 16) the right bound?
11. **Offer schema.** Is a typed `gpu_count`/`gpu_class` on `ResourceOffer` acceptable, or should GPU
    capacity move to a separate pallet?
12. **Definition of `gpu_seconds`** (§6): is "assigned and running" the definition, or should it be
    "running with the device active"?

## Verification

Read in full: `AGENTS.md`; `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md` (§§1–3, 5–7,
Status Accepted); `docs/adr/043-control-plane-optional-end-state.md` (§§1–8, the kill test; Status
Accepted). Read in part: `docs/adr/049-decentralized-identity-governance-validators.md` (the v4.0
peer-auth note at `:140-175` and `:595-600`, and the `spec_version` convention at `:631`);
`docs/adr/036-provider-slashing-economics.md` (Status Accepted, Status section only);
`docs/adr/050-post-quantum-hybrid-signatures.md` and `docs/adr/048-no-nist-p256.md` (Status sections,
for style and the crypto rules); `docs/adr/046-transaction-fees-and-anti-spam.md` (Status section and
section headings, for style); `docs/adr/033-vm-execution-backend.md` (Status Accepted; `:245-256` and
`:309`); `docs/adr/029-metering-billing-escrow-settlement.md` (`:111-114`, `:365`, `:547`);
`docs/adr/006-docker-runtime.md`; `docs/adr/038-on-chain-workload-orchestration.md` (Status Accepted).

Checked against source at this commit: `protocol/proto/openinfra/shared/v1/shared.proto` (`:36`, `:43`,
`:56`, `:59-64`, `:123`, `:127`, `:260`, `:286`, `:297`); `provider-agent/crates/agent-inventory/src/lib.rs:219-230`
and `Cargo.toml:7`; `provider-agent/crates/agent-cli/src/main.rs:1373-1398`;
`provider-agent/crates/agent-executor/src/lib.rs:515-523` and `:1653-1674`;
`provider-agent/crates/agent-executor/src/vm/mod.rs:705`; `provider-agent/crates/agent-api/src/lib.rs:190`
and `:401-432`; `control-plane/internal/workloadapi/service.go:422-423`;
`control-plane/internal/metering/price.go:76`; `control-plane/internal/resourcemarket/reconciler.go:131-133`
and `:195-196`; `blockchain/pallets/resource-market/src/lib.rs:98-102`;
`blockchain/runtime/src/lib.rs:30-33`, `:68`, `:708`; `blockchain/runtime/src/golden_fixtures.rs:115-121`;
`blockchain/pallets/escrow/src/lib.rs:869`, `:2123`, `:2172`. Searches: grep for `gpu`, `nvidia`,
`nvml`, `sysinfo`, `ResourceCapability`, `ResourceOffer`, `device_requests`, `DeviceRequest` across
`protocol/`, `provider-agent/`, `control-plane/` and `blockchain/`. Issue #342 body read via `gh api`.
Issue #255 body read via `gh api` (spec_version rule). Titles of #146, #147 and #57 read via `gh api`.

**Not verified** (listed as Open questions, not asserted): the Docker GPU mechanism and the bollard
version that supports it; the NVIDIA discovery API; whether any GPU code exists on another branch;
the full text and acceptance status of #146, #147 and #57 beyond their titles.

Docs only. No build or test was run, because this change touches no code.
