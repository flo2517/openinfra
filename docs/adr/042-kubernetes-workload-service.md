# ADR-042: Kubernetes as an optional OpenStack-compatible workload service

## Status

Proposed — held for the repository owner's explicit acceptance per the convention established by
ADR-016/018/025/026/027/028/029/030/031/033/034/035/038/039. Nothing here is implemented yet by
this ADR itself; issue #27's implementation work is unblocked by this acceptance and now carries
it. This is the **last ticket of milestone v2.0 (OpenStack Compatibility)**: with this ADR
accepted, every issue #22-#27 has its architecture decision settled.

**Document history — owner ruling (2026-12-08).** Before acceptance, the repository owner ruled on
this draft's direction: *« je veux que ce soit décentralisé »*. That ruling resolved this
document's original Open question 1 (the tenant kube-apiserver access path) into a binding
architectural constraint — **no Control-Plane-fronted tenant access path, ever**; any future
access path must be peer-direct or via Stage 2's decentralized gateway nodes (§7's Owner-ruling
note; Out of scope; Open question 1, marked resolved). No other content of this draft was changed
by the ruling.

**Numbering note**, following the identical precedent ADR-036/037/038/039 each established for
themselves. `042` is the working number at the time this draft was written: `040` and `041` are
being drafted concurrently by other agents on separate branches (this document does not touch,
claim, or read their files), and per ADR-012 §6's numbering policy — *"an unplanned ADR always
takes the next integer... the next accepted ADR of any kind (gate or not) takes the next integer
regardless of what this table says"* — the **final number is whatever is next-free at
acceptance**. This ADR fulfills **no reservation in ADR-012 §6's gate table**: that table has no
Kubernetes entry at all, which ADR-031 §7 already confirmed (*"it is not decentralization-stage
work, it is a runtime-boundary question exactly like §4's VM backend, gated the same way"*). The
prohibition this document lifts is `AGENTS.md`'s own Kubernetes clause (*"Kubernetes remains
prohibited under ADR-006, which fixes Docker as the runtime; adopting it needs its own accepted
ADR"*), not a stage gate.

## Context

Issue #27 ("Add Kubernetes as an optional OpenStack-compatible workload service"), read in full:

> After VM, identity, network, image, and storage foundations are stable, add an optional
> Kubernetes service compatible with the accepted OpenStack integration plan. Kubernetes remains
> explicitly outside the MVP.
>
> Acceptance criteria:
> - ADR chooses cluster lifecycle and trust boundaries (for example Magnum-compatible API);
> - tenant-isolated control planes, worker nodes, CNI/CSI, load balancers, secrets, and upgrades;
> - clusters consume authorized leases and scheduler reservations;
> - no direct Kubernetes-to-chain authority;
> - bounded lifecycle reconciliation, deletion, and credential rotation;
> - conformance and multi-provider failure E2E tests.

### What exists today, verified against source before writing anything below

- **The v2.0 OpenStack surface is real and shipped, not aspirational.** `control-plane/internal/
  openstackapi/` contains working `keystone`, `nova`, `neutron`, `glance`, `cinder`, and `osauth`
  packages (plus `openstackapi.go`'s route-registration harness), behind ADR-031's architecture:
  real wire-compatible REST subsets inside the existing Control Plane binary, Keystone-bridged
  scoped tokens, `project_id`-scoped ownership-via-query isolation, static operator-configured
  flavors, a project-quota ledger, and the ADR-031 §1 convention that unsupported operations
  return OpenStack's own not-implemented/404/501 shapes, never a silent success. The Keystone
  service catalog (`keystone/response.go`'s `serviceCatalog`) lists identity, network, image, and
  — project-scoped — compute, placement, volumev3. **No `magnum`, Kubernetes, kubelet, containerd,
  or CRI reference exists anywhere in `control-plane/` or `provider-agent/`** (grepped explicitly):
  this ADR starts from the actual code, with no prior Kubernetes art to reconcile against.
- **ADR-006's exact text, the prohibition this ADR addresses.** Its Decision reads, in full:
  *"Use Docker through bollard for MVP workload execution. Kubernetes, VM orchestration, and
  alternative runtimes are deferred."* Its Consequences read: *"The Agent must enforce
  resource/PID limits, least privilege, image policy, workload-count limits, and persistent
  container mapping before reporting success."* `AGENTS.md:43` carries the matching prohibition
  (*"Kubernetes remains prohibited under ADR-006..."*), and `ROADMAP.md`'s v2.0 section names the
  gate (*"Kubernetes (#27) needs its own ADR — ADR-006 currently fixes Docker as the runtime"*).
- **The VM-execution half of the gate is already settled and implemented.** ADR-033 (Accepted)
  lifted ADR-006's *"VM orchestration... deferred"* clause additively, and the VM backend now
  exists end-to-end: `provider-agent/crates/agent-executor/src/vm/` (`cloud_hypervisor.rs`,
  `image.rs`, `tap.rs` — merged, not aspirational), `agent.proto`'s `Runtime` enum
  (`RUNTIME_UNSPECIFIED`/`RUNTIME_CONTAINER`/`RUNTIME_VM`) and `VmSpec{vm_image_url,
  vm_image_sha256}`, `RoutingExecutor` wiring both executors in `agent-cli`, `WorkloadConstraints
  .requires_vm`, and — load-bearing for this ADR — the scheduler's **already fail-closed** VM
  capability gate: `rank.go`'s `ReasonVmIncapable` excludes any provider not reporting
  `virtualization_capable = true` whenever `requires_vm` is set (proto3 default `false` =
  "cannot run VM workloads", never "unknown, try anyway", per ADR-033 §7).
- **ADR-033 §8's last bullet names this ADR as the second, still-open gate.** Its exact text:
  *"**Kubernetes-on-VM-nodes** — ADR-031 §7 already named this as gated on both its own dedicated
  ADR and (if the VM-node path is chosen) this ADR's acceptance. Accepting this ADR removes one of
  those two gates; it does not itself authorize Kubernetes in any form."* ADR-031 §7's sketch
  offered two worker-node options — *"containers-standing-in-for-nodes... likely too weak for a
  real conformant Kubernetes cluster"* or *"real VM-backed nodes (if §4's VM-backend ADR is
  separately accepted first)"* — and §8's sequencing table sequenced #27 *"last, gated on both its
  own ADR and (if the VM path is chosen for Kubernetes worker nodes) #24's VM-backend ADR."* Both
  of ADR-031 §7's named must-settle items for this follow-up ADR are addressed below: the
  cluster-lifecycle API choice, the tenant-isolated control-plane/worker-node trust boundaries,
  CNI/CSI within the existing WireGuard-based networking, and *"no direct Kubernetes-to-chain
  authority"* — *"which is really a restatement of this repository's existing 'the Provider Agent
  never talks to the chain directly' rule applied to a new component."*
- **The overlay is per-workload, single-address, and its VM half is a named unfinished
  prerequisite.** ADR-010/035's model: one WireGuard peer per workload, `AllowedIPs` programmed to
  exactly that workload's single `/32` (ADR-035 §3: the `AllowedIPs` ceiling is *"structurally
  outside and above anything a security-group rule can express"*), attached only after finalized
  lease confirmation **and** Agent RUNNING confirmation, revoked on stop. The agent-side VM tap
  mechanism exists (`vm/tap.rs`), but its own doc comment names the remaining half: *"Wiring an
  actual VM-specific Go `Backend` through to this tap device is Control-Plane-side follow-up work
  this change does not do."* `internal/wireguard`'s `CommandBackend.AttachNamespace` is
  container-specific today (requires a `ContainerID`). **Kubernetes node VMs depend on this
  prerequisite** — named as a hard dependency below, not assumed away.
- **Two shipped exclusions bound what the cluster can reuse.** ADR-034/§5 and its Out of scope
  exclude attaching Cinder volumes to VM workloads entirely (`DeployRequest.volumes`'s own proto
  comment: *"Only meaningful for RUNTIME_CONTAINER"*), so cluster nodes cannot get platform-
  managed block storage in this slice. ADR-035's security-group enforcement is nftables against a
  **container's veth** (`DeployRequest.security_context` — *"Only meaningful for RUNTIME_CONTAINER
  ... agent-executor's vm::VmExecutor does not read this field"*), so VM-based cluster nodes get
  **no platform-level per-node network ACL** today. Both are real gaps this ADR must name rather
  than paper over.
- **The wire protocol carries no secrets or bootstrap data.** `WorkloadDefinition`
  (`shared.proto:107-113`) is `workload_id`/`profile`/`requirements`/`constraints`/
  `duration_seconds` — no env vars, no user-data, no secrets field (confirmed by ADR-039's Context
  reading and re-verified here). A cluster's node-bootstrap material (join credential, CA hash,
  apiserver endpoint) has no existing delivery path; Decision §9 names the mechanism constraints
  and leaves the exact proto shape to implementation time, per the ADR-033 §8 pattern.
- **The tenancy/quota machinery this service plugs into already exists.** ADR-031 §3's `projects`,
  `project_memberships`, `project_quotas` (an absent quota row is unbounded **on the quota
  dimension specifically** — a deliberate, stated choice), the ownership-via-query isolation
  pattern, and the Nova-style static flavor list. The dev stack runs three provider agents
  (`deployments/docker-compose.yml`: `provider-agent`, `-2`, `-3`) — enough for genuine
  multi-provider failure testing, which #27's last criterion demands.
- **Governance context.** ADR-012 §5's proviso governs this whole milestone: the v2.0 track is
  acceptable *"provided it introduces no new central authority."* ADR-012 §6's ADR-019 row keeps
  *"#62's failure-detection/fencing/migration-retry scope... still needs its own follow-up ADR"* —
  i.e. **automatic workload migration is still gated and must not be smuggled into this service**
  (relevant: a lost cluster node is exactly the case where auto-migration would be tempting).
  ADR-027's bounded-blast-radius credential-rotation reasoning is what ADR-031's threat-model note
  already pointed cluster-credential rotation at (*"any cluster-credential-rotation design needs
  the same bounded-blast-radius reasoning ADR-027 already applied to Provider Agent leaf
  certificates"*).

### The question this ADR must settle first: runtime or service?

The task briefing names the fork precisely: **K8s as a RUNTIME** for tenant workloads on providers
(one pod = one workload, via CRI/containerd beside Docker/VM), versus **K8s as a hosted SERVICE**
(a tenant-isolated control plane per cluster, running over the OpenInfra network). This ADR reads
#27's own text and decides **service**, for reasons that are in the issue, not imposed on it:

1. #27's acceptance criteria are service vocabulary throughout: a *"Magnum-compatible API"*
   (Magnum is OpenStack's **cluster-lifecycle service**, not a runtime); *"tenant-isolated control
   planes"* (plural — one control plane per cluster; a pod-runtime question has no control planes
   to isolate); *"worker nodes"* (cluster topology, not pod topology); *"clusters consume
   authorized leases and scheduler reservations"* (a **cluster** is the scheduling consumer —
   service language); *"conformance"* tests (a Kubernetes conformance suite tests a full cluster
   implementation, not a pod-placement runtime).
2. A pod-as-workload runtime would answer a different question (#27 never asks it): making the
   platform's scheduler place pods would require a third host execution path (CRI/containerd on
   provider hosts) and, for any real node functionality, privileged containers (host namespaces,
   `CAP_SYS_ADMIN`, CNI/CSI host integration) — squarely violating ADR-006's Consequences clause
   (*"least privilege"*) and `AGENTS.md`'s security baseline inside the very containers that would
   host it. It would also collide with ADR-012 §6's still-open ADR-019 follow-up for #62
   (runtime orchestration of workload migration).
3. The service interpretation **reuses everything that already exists and ships** — the VM
   execution path (ADR-033, implemented), lease/scheduler machinery, the WireGuard overlay's
   per-workload model, project scoping and quotas, the `openstackapi` translation-layer pattern —
   and adds **no new host runtime at all**: provider hosts keep exactly their two execution paths
   (bollard Docker, Cloud Hypervisor VMs). The exception to ADR-006 this ADR makes (§3) is
   therefore narrow and exact, which is the posture every prior ADR-006-adjacent decision took
   (ADR-033 §1: *"Lifting ADR-006's Docker-only prohibition means 'VM orchestration is no longer
   categorically deferred,' not 'Docker is deprecated.'"*).

ADR-031 §7's own assessment of the container-as-node option — *"likely too weak for a real
conformant Kubernetes cluster"* — settles the remaining sub-question independently: **cluster
nodes are real VM workloads** (Decision §2), the option ADR-031 §7 itself conditioned on #24's
VM-backend ADR, which is now accepted and implemented.

## Decision

### 1. A hosted Kubernetes cluster **service**, Magnum-style — not a Kubernetes workload runtime

**Decision: Kubernetes is added as an optional, tenant-facing hosted service.** A tenant creates
a project-scoped Kubernetes cluster; the platform provisions it, tracks it, reconciles its
failures, and deletes it — and the tenant gets a cluster whose Kubernetes control plane and worker
nodes are ordinary OpenInfra workloads like every other tenant workload. The service is **off by
default** and opt-in at two levels (§5), matching #27's own *"Kubernetes remains explicitly
outside the MVP"* and ADR-033 §7's opt-in precedent.

**What this is not, stated with the same weight:** this ADR does **not** make Kubernetes a
workload runtime. There is no pod-as-workload, no CRI/containerd path on provider hosts, no K8s
scheduler integration with `internal/scheduler`, and no mapping of pods onto `DeployRequest`s. A
tenant who wants a Docker container or a VM submits it exactly as today. The in-cluster Kubernetes
scheduling that *does* exist (kube-scheduler inside each cluster) schedules the tenant's own pods
inside the tenant's own node VMs — it has no authority over anything outside that cluster, and the
platform neither consults nor influences it. Any future proposal to make Kubernetes a first-class
workload runtime (pods scheduled by OpenInfra's scheduler) is a **separate, much larger decision**
this ADR does not make or imply — it remains prohibited under ADR-006's untouched
*"alternative runtimes are deferred"* clause (§3).

### 2. Cluster nodes are real VM workloads (`RUNTIME_VM`), never containers standing in for nodes

Each control-plane node and worker node of a cluster is submitted through the **exact existing
workload path**: `workloadapi.SubmitWorkload` with `WorkloadConstraints.requires_vm = true`, an
image reference that is a **digest-pinned, curated Kubernetes node image** (qcow2, delivered by
ADR-033 §4's verified-HTTPS, verify-before-first-boot, content-addressed-cache model), and sizing
from a static, operator-configured **K8s node flavor list** (the Nova flavors precedent, ADR-031
§4). From there every existing mechanism applies unchanged:

- the scheduler ranks candidates with the **already fail-closed** VM-capability gate (`rank.go`'s
  `ReasonVmIncapable`: a provider not reporting `virtualization_capable = true` is excluded for
  `requires_vm` workloads — no new capability mechanism is needed for nodes);
- the node gets its own **on-chain lease** through the existing orchestrator/`blockchainbridge`
  path — this is literally how #27's *"clusters consume authorized leases and scheduler
  reservations"* criterion is satisfied, by construction rather than by new machinery;
- `worker.go`'s DEPLOYING dispatch sends `Runtime_RUNTIME_VM` + `VmSpec` exactly as it does for
  any VM workload today;
- the node is `RUNNING` only after the Agent's authoritative confirmation (AGENTS.md's rule,
  unchanged), gets its lease-gated WireGuard overlay peer (ADR-010 lifecycle, per node VM), and is
  subject to ADR-028's local lease-expiry enforcement and ADR-025's bandwidth accounting like any
  other workload.

**Why VMs and not containers-as-nodes** (ADR-031 §7's own two options): a real Kubernetes node
needs host-level privileges a container cannot hold without violating the security baseline —
kernel-module loading, cgroup/device management for the CRI runtime, its own network setup for the
CNI. A container-based node would need exactly the privileged-container escape hatches ADR-006's
Consequences clause and `AGENTS.md` forbid (*"least privilege"*), and ADR-031 §7 already judged
the result *"likely too weak for a real conformant Kubernetes cluster."* A VM gives the node a
real kernel boundary (KVM), so everything privileged inside the node lands **inside the tenant's
own VM**, not on the provider host — the isolation story §6 and the Threat model build on. This
choice is only viable because ADR-033 is accepted **and implemented**; this ADR adds no new
execution path to the Agent at all.

### 3. The exact exception to ADR-006 — clause by clause

ADR-006 is a 15-line ADR; this section quotes its clauses exactly and states what each becomes.
Following ADR-033's precedent, the lift is **additive and by this document's acceptance** — ADR-006's
text is not edited by this ADR (nor should it be: ADR-033 likewise left it untouched while lifting
its prohibition additively).

- **Decision clause 1 — *"Use Docker through bollard for MVP workload execution."*** Unchanged.
  Docker remains the default and primary execution path for every tenant workload that does not
  specifically require a VM. Nothing in this ADR touches it.
- **Decision clause 2 — *"Kubernetes, VM orchestration, and alternative runtimes are deferred."***
  Three items, three fates:
  - *"Kubernetes"* — **lifted additively, for the exact scope of this document only**: a hosted,
    opt-in, tenant-isolated Kubernetes cluster service whose nodes are VM workloads (§1-§2). This
    is the only lift. It does not authorize Kubernetes in any other form — no pod-as-workload, no
    CRI runtime on provider hosts, no Kubernetes-scheduler integration, no Kubernetes anywhere
    outside the hosted-service mechanism described here.
  - *"VM orchestration"* — already lifted by ADR-033 (Accepted, implemented); this ADR consumes
    that lift, it does not re-lift it.
  - *"alternative runtimes"* — **untouched, still deferred**. No CRI/containerd, no gVisor, no
    third host execution path. Provider hosts keep exactly two execution paths.
- **Consequences clause — *"The Agent must enforce resource/PID limits, least privilege, image
  policy, workload-count limits, and persistent container mapping before reporting success."***
  Fully inherited by every cluster node, because every node is a VM workload and ADR-033 §6's VM
  baseline **is** this clause's VM analog, already enforced by `VmExecutor` today: CPU/memory
  quotas (Cloud Hypervisor vcpu/memory + host cgroup), the PID-limit analog (mandatory seccomp +
  jailed/namespace-confined VMM), the `no-new-privileges` analog (dedicated unprivileged non-root
  VMM user, capabilities dropped to the minimum), `max_vm_workloads` as the workload-count ceiling
  (default 0 = VMs disabled), digest-pinned verified images, and the persistent
  `WorkloadRecord`-in-`LocalState` mapping. This ADR adds the cluster-level counterparts of the
  same clause (§6): a persistent **cluster↔node** mapping and a cluster-count ceiling — the
  mapping/ceiling discipline stated with the same weight, not a lighter one.

**At acceptance, `AGENTS.md:43`'s Kubernetes clause must be updated to point at this ADR** (the
same one-line treatment ADR-039's acceptance gave the "another database" clause). That edit is a
**separate change made at acceptance, not part of this document and not part of this PR** —
stated here so it cannot be forgotten, and deliberately not performed here.

### 4. Cluster architecture and the API surface: Magnum-style lifecycle REST + the cluster's own native Kubernetes API

**Two surfaces, deliberately, because a cluster genuinely has two APIs — this is the answer to
"Keystone/Nova or native K8s API?": both, at different layers, exactly as in a real OpenStack
deployment.**

**Platform side — a Magnum-style cluster-lifecycle REST subset** in a new
`internal/openstackapi/magnum` package, following ADR-031 §2's component-boundary reasoning
verbatim: a **translation layer inside the existing Control Plane binary** (no new deployable, no
new service, no new central authority — ADR-012 §5's proviso holds), authenticated by the existing
Keystone-bridged scoped tokens (`osauth`), every query `project_id`-scoped by the existing
ownership-via-query pattern. First-slice surface, deliberately small:

| Operation | Behavior |
|---|---|
| `POST /v1/clusters` | Create: name, K8s node flavor, node counts, Kubernetes version from the supported set (§5). Returns 202 + cluster object. |
| `GET /v1/clusters`, `GET /v1/clusters/{id}` | List/show, project-scoped, with node list and cluster state. |
| `DELETE /v1/clusters/{id}` | Bounded deletion (§9): stop every node workload, complete leases, revoke overlay peers, destroy node VMs and cluster secrets; idempotent. |
| `GET /v1/clusters/{id}/kubeconfig` | The cluster's admin kubeconfig (generated at creation, rotatable per §9). |
| `PUT /v1/clusters/{id}` (version) | Upgrade: rolling node replacement onto a newer digest-pinned node image (§9). |

Every other Magnum operation (baymodels, cluster templates, node-group operations, patching,
magnum's own bay/baymodel object model) returns the correct OpenStack not-implemented shape per
ADR-031 §1 — never a silent success, never a made-up field. **One fidelity simplification is
named explicitly, not hidden:** real Magnum's resource model is bay/baymodel (a baymodel is a
separate template object); this ADR collapses that into a single project-scoped `cluster` resource
whose create parameters carry the template role. Whether real-tooling fidelity (e.g.
`python-magnumclient`'s bay expectations) matters enough to warrant bay/baymodel objects is Open
question 3 below — the same honesty posture ADR-031 §4 took for Nova's stop-and-redeploy "reboot"
approximation: the approximation is stated in the API's own semantics, never silently claimed as
the real thing.

**Cluster side — the cluster's own native Kubernetes API** (kube-apiserver) is **not**
reimplemented, proxied, or terminated by the platform — in this slice, and, per the owner ruling
recorded in §7, **never on the tenant's packet path at any stage**. It runs inside the tenant's
own cluster (on the control-plane node VM, §9) and is the tenant's own Kubernetes, reached via the
kubeconfig. The platform's only jobs are the cluster's lifecycle, isolation, and reconciliation.
Any future tenant access path must therefore be designed peer-direct (a bastion workload over
peer-to-peer overlay connectivity) or via Stage 2's decentralized gateway nodes — the Control
Plane never terminates or forwards tenant API traffic (§7's Owner-ruling note). Nova is
deliberately **not** the cluster surface: Nova is compute; a cluster is a composite service,
which is exactly Magnum's role in real OpenStack.

**Cluster topology (first slice):** **1 control-plane node VM** (kube-apiserver, kube-scheduler,
kube-controller-manager, etcd) + **0..N worker node VMs** (kubelet + containerd), N bounded by a
hard, operator-configured `max_nodes_per_cluster` (proposed default 5) regardless of project
quota — so an unbounded-quota project (ADR-031 §3's convention) still cannot create an unbounded
cluster. Cluster count per project is bounded by `project_quotas` (`max_k8s_clusters`, proposed
default 1). A 3-node HA control plane (etcd quorum) is **not** the first slice — Open question 2;
the consequence of 1 master (master loss = cluster unavailable until deleted/recreated) is named
in §9 and exercised by the Tests required, not hidden.

**Cluster state machine** (Postgres-authoritative, new `k8s_clusters` + `k8s_cluster_nodes`
tables under the existing single Postgres instance — no new database):
`CREATING → ACTIVE → {UPDATING} → DELETING → DELETED`, with `DEGRADED` reachable from `ACTIVE`
when a node's provider is lost, and `ERROR` for unrecoverable provisioning failure. **`ACTIVE`
means exactly one thing: every node VM has received the Agent's authoritative RUNNING
confirmation.** It does **not** mean "the Kubernetes control plane is healthy" — the platform
asserts no in-guest readiness in this slice (no new Agent→guest probe mechanism exists, and
inventing one here would be a new protocol surface this ADR does not need); a cluster whose
apiserver crashed inside a RUNNING VM is, honestly, a `ACTIVE` cluster whose tenant-side
readiness check fails. Stated plainly rather than claimed beyond what is confirmed — AGENTS.md's
"never report RUNNING... before authoritative confirmation" rule applied at the cluster level:
**the cluster state never claims more than the platform can actually confirm.**

**Node provisioning is a bounded composite, not a new orchestrator state.** The cluster reconciler
(a new, bounded reconciler inside the existing Control Plane binary — new package alongside
`internal/orchestrator`, same fencing/idempotence discipline: `FOR UPDATE SKIP LOCKED`-style
claiming and version-fenced writes per the ADR-039 §1 pattern) submits each node workload through
the **existing** `SubmitWorkload` path and watches the existing workload state machine; it adds no
new lease, deploy, or dispatch mechanism. `CREATING` completes when all node workloads are
`RUNNING` (or fails bounded, §9); a cluster is never `ACTIVE` with a partially-provisioned node
set.

### 5. Fail-closed gating and rollout — mirroring ADR-033 §7 exactly

A new service with real cost and a new trust surface ships safe by construction, the same way
ADR-033 §7 shipped the VM backend:

- **Hardware capability: already fail-closed, unchanged.** Node workloads are `requires_vm`, so
  `rank.go`'s existing `ReasonVmIncapable` exclusion already prevents any cluster node from being
  offered to a provider that has not reported `virtualization_capable = true` (ADR-033 §7's
  ioctl-probe-backed capability). No new capability mechanism; a cluster simply cannot be created
  in a pool where no provider is VM-capable, and the create fails with an explicit error, never a
  partial provisioning.
- **Operator opt-in, distinct from capability** (ADR-033 §7's two-level pattern): a new
  `k8s_service_enabled` Control Plane setting, **default off**, plus the per-provider
  `max_vm_workloads` ceiling (already default 0) that caps how many node VMs any one host can run.
  Running clusters has real operational cost (VM capacity, reconciler surface, secrets custody)
  an operator should consciously accept; it never turns on because hardware happens to qualify.
- **Curated, digest-pinned node-image allowlist** — ADR-033 §7's narrow guest-image allowlist
  pattern extended, not replaced: the supported set is a small, operator-configured list of
  known-good Kubernetes node images (one digest-pinned qcow2 per supported Kubernetes version,
  kubelet/containerd/kubeadm preinstalled), fetched by ADR-033 §4's verified-HTTPS model.
  **Arbitrary tenant-supplied node images are refused** — the same allowlist discipline, for the
  same provenance reasons.
- **Supported Kubernetes versions are an explicit, bounded set**, each pinned to an image digest;
  a cluster create names a version from that set, never a floating tag. Upgrades (§9) move between
  digests in the set, never to an unpinned artifact.
- **Staged rollout**, matching ADR-033 §7's own posture: single control-plane node + worker nodes
  + WireGuard-overlay-only networking first; HA control planes, richer CNI choices, and any
  tenant-access path (§7, Out of scope) each as their own bounded follow-up, never opened all at
  once.

### 6. Security baseline: AGENTS.md's clause, inherited twice and extended once

The baseline is stated with the same non-negotiable weight as ADR-033 §6, because AGENTS.md's rule
is about the property (bounded, least-privilege execution), not the mechanism:

- **Per node VM: ADR-033 §6's VM baseline, verbatim and already enforced** — CPU/memory quotas
  (CH vcpu/memory + host cgroup), mandatory seccomp + jailed VMM (the PID-limit analog), dedicated
  unprivileged non-root VMM user with minimal capabilities (the `no-new-privileges` analog), no
  device passthrough (default-deny, unchanged), `max_vm_workloads` ceiling, digest-pinned verified
  images, persistent `WorkloadRecord` mapping. A node VM is a VM workload; it gets no lighter
  baseline and no heavier one.
- **Per cluster (new, the same discipline one level up):** a persistent **cluster↔node mapping**
  (`k8s_cluster_nodes`: cluster_id ↔ node workload_id ↔ provider_id, project-scoped) — the
  workload↔container mapping clause's cluster-level analog, durable in Postgres exactly the way
  `cinder_volumes`/`neutron_networks` are; a **cluster-count ceiling** per project (§4's quotas);
  and the rule that **a cluster is never reported `ACTIVE`/`DELETED` beyond what the platform has
  authoritatively confirmed** (§4).
- **Per cluster secrets (tenant-private class, ADR-012 §3/§4):** the cluster CA private key, the
  admin kubeconfig, and node join credentials are tenant-private data: stored in Postgres,
  project-scoped, **never logged** (the `wireguard.go` *"output is deliberately never logged"*
  convention extended to every cluster-secret path), **never on-chain** (only hashes/commitments
  may cross that line — and this design puts nothing cluster-related on-chain at all; node leases
  carry node-workload data exactly like any other workload), and **destroyed on cluster deletion**
  (§9) per ADR-012 §4's erasure guarantee. Encryption at rest for these rows is **deferred, named
  explicitly** — the same honest posture ADR-034 took for Cinder volumes (*"the most consequential
  deferred item"*); ADR-039 §7's envelope-encryption mechanism is the named future mechanism, and
  tenant key custody remains the same unsolved dependency ADR-039 §7 already names.
- **In-cluster pod security is the tenant's own, by design.** ResourceQuota/LimitRange, RBAC,
  network policies, and pod security standards inside a cluster are enforced by that cluster's own
  Kubernetes, inside the tenant's own node VMs. The platform's isolation boundary is **one level
  down**: cluster-per-project, VM-per-node, per-peer overlay separation (§7). A tenant misconfiguring
  their own cluster harms their own cluster; the structural reasons it cannot reach another
  tenant's cluster are in the Threat model, not left to kubeconfig correctness.

### 7. Networking: the platform guarantees one overlay peer per node VM; the in-cluster CNI is a node-image detail

- **What the platform provides, unchanged:** each node VM is a workload and gets the identical
  lease-gated WireGuard treatment every workload gets (ADR-010 lifecycle: peer authorized by a
  finalized lease, attached only after finalized confirmation + Agent RUNNING, revoked on stop/
  expiry; ADR-035 §3's single-`/32`-`AllowedIPs` ceiling applies per node). **Hard dependency,
  named, not assumed:** the VM-specific Control-Plane-side WireGuard `Backend` (attaching a peer's
  traffic to the node VM's tap device) is the unfinished follow-up `vm/tap.rs`'s own doc comment
  names; cluster node networking **cannot function until that prerequisite ships**. It is named
  here as a sequencing dependency (Open question 7), not silently inherited.
- **What the in-cluster CNI is:** an implementation detail of the curated node image (a simple
  VXLAN/overlay CNI, kubenet-class — the node image's choice, pinned with the image digest),
  routing pod traffic across nodes over whatever node-to-node connectivity the overlay provides.
  The platform does not implement, configure, or mediate the CNI; it guarantees the per-node
  overlay peer and nothing above it.
- **What this explicitly does not give the first slice, named plainly:** cross-node pod-to-pod
  reachability depends on the overlay's current per-peer routing model (single `/32` per peer,
  Control-Plane-mediated) being sufficient for node-to-node VXLAN — an implementation-time
  verification the Tests required exercise, not an assumption baked in. **NetworkPolicy** is
  enforced only inside a cluster by the tenant's own CNI; there is **no platform-level per-node
  security group** for VM workloads (ADR-035 is container-veth-scoped; `security_context` is
  ignored by `VmExecutor` — a named gap, follow-up, Out of scope). **LoadBalancer service type is
  unsupported**: there are no floating IPs (ADR-031 §5 defers them; ADR-012 Stage 2 gateway nodes
  are v4.0), and the overlay's per-peer `/32` model gives an in-cluster L2 LB (MetalLB-style ARP)
  nothing to work with; NodePort exists in Kubernetes but is reachable only from within the
  overlay. **Tenant interactive access to the kube-apiserver does not exist in this slice** — the
  service's defining limitation, and now governed by a binding architectural constraint rather
  than an open choice (§7's Owner-ruling note below). Conformance testing does **not** depend on
  it (§Tests required: the conformance harness runs as an in-cluster pod), so #27's test criterion
  is satisfiable without the access path — stated honestly, because a lifecycle-managed cluster a
  tenant cannot yet `kubectl` into is a real limitation, not a footnote.

**Owner ruling — the tenant kube-apiserver access path (2026-12-08, binding).** The repository
owner ruled on this draft's direction: *« je veux que ce soit décentralisé »*. Translated into an
architectural constraint on this service: **the Control Plane must never appear on the tenant's
kube-apiserver packet path.** The previously-considered candidate that would have done so — the
Control-Plane-fronted reverse proxy floated by ADR-031 §5's own Stage-0 floating-IP sketch — is
**formally excluded for this service, not merely deferred**: a CP-terminated proxy puts a central
authority on the tenant's data path (visibility into, and a kill-switch over, every tenant
Kubernetes-API call), contrary to this repository's vision (`AGENTS.md`: a decentralized provider
cloud) and to ADR-012 §5's Stage-2 direction, whose stated purpose is to *"remove the Control
Plane from the packet path"* (`ROADMAP.md` v4.0). This ADR does not amend ADR-031's text; it
simply forecloses that candidate for the Kubernetes surface. Every future access-path slice for
this service must therefore be designed **peer-direct** — a tenant bastion workload reaching the
cluster's control-plane node over peer-to-peer overlay connectivity (Control-Plane-mediated
*issuance* of overlay configuration is acceptable; Control-Plane *presence in the packet path* is
not) — **or** via Stage 2's decentralized gateway nodes (v4.0, ADR-020's gate). What remains
genuinely open is bounded implementation work — *which* decentralized candidate ships first, and
when (Open question 1, resolved as to direction) — not the architectural direction itself. Until
one ships, this service's first slice remains lifecycle-only; that limitation is accepted as the
cost of the decentralization constraint, not worked around.

### 8. Storage: no CSI in this slice — node-local storage only

Pod persistent storage via a CSI driver backed by Cinder is **out of scope**, structurally:
ADR-034 §5/Out of scope excludes attaching Cinder volumes to VM workloads entirely
(`DeployRequest.volumes` is container-only), and a cluster node is a VM workload. The first slice
therefore offers node-local storage only (the node VM's own disk: `emptyDir`/`hostPath` class),
which is honest for conformance testing (many conformance checks use it) and explicitly not a
promise of durable tenant data. Cinder-backed CSI becomes possible only when ADR-034's VM-volume
exclusion is itself revisited by a follow-up — named as a dependency, not designed here.

### 9. Lifecycle: bounded reconciliation, deletion, upgrades, credential rotation — and no chain authority

- **Bounded reconciliation.** The cluster reconciler uses the orchestrator's established
  discipline: bounded retries (`RetryPolicy.MaxAttempts`-shaped, terminal `MarkFailed`-equivalent
  per cluster — never an unbounded loop), version-fenced writes, and crash recovery that
  reconciles persisted cluster state against observed node-workload state on every restart (the
  `recover()` pattern ADR-033 §3 reuses). A Control Plane crash mid-create converges to a
  consistent state — no half-created cluster, no double-provisioned nodes (§Tests required).
  **No orphaned resources on any path**: a failed or abandoned create stops the already-deployed
  node workloads, completes their leases, and revokes their overlay peers before the cluster row
  reaches a terminal state — the double-attachment/orphan-prevention discipline ADR-034 established
  for volumes, applied to clusters.
- **Deletion** is bounded and idempotent: `DELETING` stops every node workload (existing
  `StopAndConfirm` path), completes leases (`EnsureLeaseCompleted`), revokes overlay peers,
  destroys node VMs, and **destroys the cluster's secrets** (CA key, kubeconfig, join credentials —
  §6's erasure guarantee). A delete for an already-deleted cluster succeeds (the same
  idempotent-at-the-boundary convention `Stop`/`DeleteVolume` already use).
- **Upgrades** are rolling node replacement onto a newer digest-pinned node image from the
  supported set: worker nodes first, one at a time, each replacement waiting for the new node's
  authoritative RUNNING confirmation before the next; the control-plane node last. With the
  first slice's single control-plane node, **the apiserver is briefly unavailable while the master
  node is replaced** — named plainly, not hidden behind an upgrade verb that implies zero
  downtime. Zero-downtime/HA upgrades arrive with the HA control plane (Open question 2).
- **Credential rotation** applies ADR-031's threat-model note's own instruction (ADR-027's
  bounded-blast-radius reasoning for leaf certificates): the admin kubeconfig is regenerable on
  demand, the old credential is invalidated within a bounded, stated window (never two
  indefinitely-valid admins), and node join credentials are **short-lived and single-use by
  construction** (a join credential is minted per node at provisioning time, expires, and is never
  reused) — so the standing secret surface of a long-lived cluster is exactly the regenerable
  kubeconfig plus the CA key, and nothing long-lived that leaks silently.
- **Node bootstrap delivery — mechanism constraints, shape deferred.** Node VMs need per-cluster
  bootstrap material (apiserver endpoint, CA hash, a single-use join credential). The wire
  protocol carries no such field today (§ Context). The constraints are decided here; the exact
  proto shape is **implementation-time work requiring full consumer analysis per AGENTS.md**
  (named, not pre-specified — the ADR-033 §8 pattern): single-use, TTL-bounded, scoped to exactly
  one cluster, delivered over an authenticated channel (the existing mTLS Agent channel or a
  bounded per-node bootstrap endpoint — either satisfies the constraints; neither is decided
  here), never logged, destroyed with the cluster.
- **No direct Kubernetes-to-chain authority — satisfied structurally, three ways.** (1) The magnum
  package and the cluster reconciler import **no** blockchain write path of any kind; node leases
  come exclusively through the existing orchestrator/`blockchainbridge` route every workload
  already uses, so the chain sees node workloads, never clusters, and no new on-chain state,
  pallet, or extrinsic is introduced. (2) The in-cluster Kubernetes components (apiserver,
  controllers, kubelet) run inside tenant VMs and are granted **no** chain access of any kind —
  nothing on the wire, in the node image, or in the platform's configuration gives them any;
  #27's criterion is this repository's existing "the Provider Agent never talks to the chain
  directly" rule (here applied to an entire new component class), held as a contract test, not a
  hope (§Tests required). (3) ADR-012 §6's ADR-020 gate (direct Agent-to-chain access) is
  untouched — this design grants the Agent nothing new on that axis.

### 10. Relationship to the existing scheduler

Cluster nodes are scheduled by `internal/scheduler` (or, once ADR-038's on-chain path ships, its
on-chain successor) **exactly as any workload is** — the cluster service adds no scheduling
logic, no new candidate filtering beyond the already-enforced `requires_vm` capability gate, and
no influence over other tenants' placement. Two honest limits of the first slice, named:

- **Distribution across providers is best-effort, not guaranteed.** The scheduler ranks each node
  independently; there is **no anti-affinity** concept today, so a cluster's nodes may land on the
  same provider. True anti-affinity/topology-spread scheduling is a real follow-up (it would be a
  new scheduler capability, reviewable on its own), and the multi-provider failure tests (§Tests
  required) are written against the best-effort reality: a cluster **may** span providers, and
  must degrade boundedly when one does.
- **A lost node is reconciled, not migrated.** When a node's provider is lost, the node is marked
  lost and the cluster `DEGRADED` within a bounded window; the tenant deletes and recreates (or
  the operator acts). **Automatic node migration/auto-healing is explicitly #62's gated scope**
  (ADR-012 §6's ADR-019 row: *"#62's failure-detection/fencing/migration-retry scope is still
  open and needs its own follow-up ADR"*) and is deliberately **not** smuggled into this service —
  the same anti-smuggling posture ADR-038 §9 took for #62's own partial fulfillment.

## Threat model

Enumerated concretely, per this codebase's established convention (ADR-029 §9, ADR-036 §7, ADR-038
Threat model, ADR-039 Threat model), not gestured at:

- **Pod/container escape.** A pod escape lands in the **node VM's kernel**, not the provider host's
  — the KVM boundary (plus ADR-033 §6's jailed-VMM baseline) is a second isolation layer the
  container path does not have. The blast radius of a compromised node is: that node VM, its
  lease, its overlay peer, and the cluster it belongs to — never the host, never another tenant's
  cluster. Inside a node VM, the kubelet/CRI run privileged relative to that VM — inherent to
  Kubernetes, bounded by the VM, and the tenant's own cluster's problem, not the platform's.
- **Kubernetes multi-tenancy: namespaces/RBAC/NetworkPolicy vs ADR-035 security groups.** These
  are different layers and must not be conflated. In-cluster isolation (namespaces, RBAC,
  NetworkPolicy) is the **tenant's own responsibility inside their own cluster** — the platform
  neither enforces nor mediates it. The **platform's** isolation boundary is one level down:
  cluster-per-project (ownership-via-query, ADR-031 §3's pattern, with the same cross-tenant
  denial tests Nova already runs), VM-per-node (KVM), and per-peer overlay separation. ADR-035's
  security groups do **not** apply to node VMs at all today (`security_context` is
  container-veth-scoped; `VmExecutor` ignores it) — a named gap. The structural argument that a
  misconfigured in-cluster policy cannot reach across tenants: ADR-035 §3's own ceiling
  reasoning holds — WireGuard's per-peer cryptokey routing and single-`/32` `AllowedIPs` are
  enforced by a different layer that no in-cluster Kubernetes policy can express or override; the
  worst a permissive NetworkPolicy can do is weaken the tenant's **own** cluster.
- **Trust in host providers.** A compromised provider host can see or tamper with the node VMs on
  it — the **same trust posture every VM workload already carries** under ADR-033 (no new
  category, no new trust silently expanded): host integrity is the provider's bonded,
  reputation-scored, slashing-exposed responsibility (ADR-036), and node placement is observable
  through the existing heartbeat/proof-of-availability machinery. The control-plane node of a
  cluster inherits this: its integrity rests on the host running it — named plainly, because a
  compromised master host is a cluster-compromise, and the first slice's single-master design
  (Open question 2) concentrates exactly that risk.
- **Secrets.** Cluster CA key, kubeconfig, and join credentials are the tenant-private class
  (ADR-012 §3/§4): Postgres + project-scoped + never logged + never on-chain + destroyed on
  deletion (§6, §9). Encryption at rest is deferred and named (ADR-034's posture); ADR-039 §7's
  envelope mechanism is the named future path; tenant key custody remains an unsolved dependency
  named by ADR-039 §7, not re-solved or hidden here. A leaked kubeconfig grants cluster-admin
  **inside that tenant's own cluster** — bounded by every structural argument above; rotation is
  bounded per ADR-027's reasoning (§9).
- **The Control Plane as a new responsibility, not a new authority.** The cluster reconciler is a
  new bounded responsibility inside the already-trusted Control Plane binary (ADR-031 §2's
  reasoning verbatim: a translation/orchestration layer, no new deployable, no new party who must
  be trusted — ADR-012 §5's proviso holds). A buggy reconciler can mis-provision or mis-delete;
  it is bounded by the same fencing/idempotence/recovery discipline the orchestrator already uses
  (§9) and by never asserting state beyond authoritative confirmation (§4). A compromised Control
  Plane can already affect every workload; this service adds no new privilege to it beyond
  cluster lifecycle — and no chain authority (§9), and, per the owner ruling (§7), no position on
  any tenant data path.
- **Centralized tenant access path — excluded by owner ruling, closed by architecture rather than
  mitigated.** A Control-Plane-fronted reverse proxy to a cluster's kube-apiserver would put the
  Control Plane on the tenant's Kubernetes-API *packet* path — a new central authority on the data
  path, exactly what ADR-012 §5's proviso and Stage 2's direction forbid. The owner has ruled it
  out (§7), so the risk is architecturally foreclosed for this service, not managed. The residual
  is forward-looking: any future access-path slice must re-prove the constraint (Tests required,
  item 11). The remaining decentralized candidates localize risk differently — a tenant bastion
  workload makes the exposure the tenant's own component inside the tenant's own overlay
  reachability (the tenant opts into it); Stage-2 gateway nodes distribute it across
  independently-operated gateways per ADR-012's own stage design. Both are the trade the ruling
  accepts; neither is designed here.
- **Resource exhaustion via clusters.** Bounded at three independent levels: `max_k8s_clusters`
  per project (quota), `max_nodes_per_cluster` per cluster (hard platform bound regardless of
  quota), and `max_vm_workloads` per provider host (already default 0, ADR-033 §6) — a tenant
  cannot exhaust a host's VM capacity through clusters any more than through direct VM workloads,
  and every node consumes a real lease and real scheduler reservation (nothing runs outside the
  capacity ledger).
- **Weight/complexity exhaustion.** The cluster surface adds no on-chain work at all (§9); its
  cost is entirely off-chain and bounded by the reconciler's retry policy — the standard bounded-
  work discipline, not a new risk class.
- **Operator-level collusion / Sybil.** Out of scope, inherited unchanged from ADR-012 §2's
  already-accepted gap — stated for completeness, as every ADR in this roadmap states for itself
  rather than claiming to solve.

## Tests required (mapping directly to issue #27's named criteria)

1. **Conformance** (#27: "conformance... E2E tests"). A Kubernetes conformance harness
   (Sonobuoy-class) runs **as an in-cluster pod** against a created cluster and passes the
   supported subset — this is the test that proves ADR-031 §7's bar (*"a real conformant
   Kubernetes cluster"*) was met and the container-as-node option's weakness is not inherited.
2. **Multi-provider failure E2E** (#27: "multi-provider failure E2E tests"), against the
   best-effort-distribution reality (§10): (a) a provider hosting a **worker** node is lost/
   partitioned → the cluster reaches `DEGRADED` within a bounded window, no orphaned lease/overlay
   peer/VM remains, and delete-then-recreate succeeds; (b) a provider hosting the **control-plane**
   node is lost → the cluster is unavailable (1-master semantics, §4), deletion remains bounded and
   clean; (c) a provider **loses `virtualization_capable`** mid-cluster-lifetime → no new node is
   ever placed there (fail-closed, existing `ReasonVmIncapable`), existing nodes are unaffected.
3. **Tenant isolation.** Cross-project cluster show/list/delete/kubeconfig requests are denied
   with the correct Keystone-scoped-token behavior — mirroring `nova_test.go`'s existing
   cross-project denial tests exactly (the ADR-031 §3 pattern: the same bug class, a second code
   path, the same test discipline); `max_k8s_clusters` quota exceeded → create rejected.
4. **Fail-closed capability and opt-in.** A cluster create in a pool with zero
   `virtualization_capable` providers fails with an explicit error and provisions **nothing**;
   with `k8s_service_enabled` off, the magnum routes return the OpenStack not-implemented shape
   (ADR-031 §1), never a silent success.
5. **Bounded lifecycle reconciliation.** The Control Plane crashes mid-create → restart converges
   to a consistent state: no half-created cluster, no double-provisioned node, no orphaned lease;
   deletion is idempotent (deleting a deleting/deleted cluster succeeds); every failure path
   leaves no orphaned resource (the ADR-034 discipline, cluster-scoped).
6. **Credentials and rotation.** Kubeconfig rotation invalidates the old credential within the
   bounded stated window; cluster deletion destroys CA key/kubeconfig/join credentials (verified,
   not assumed — ADR-012 §4's erasure); join credentials are single-use and expire (a reused join
   credential is refused); no cluster secret ever appears in any log (the codebase's existing
   never-log convention, tested).
7. **Lease discipline.** Every node workload holds a finalized on-chain lease and the Agent's
   authoritative RUNNING confirmation before the cluster reports `ACTIVE`; no `ACTIVE`/`RUNNING`
   is ever asserted before confirmation (AGENTS.md's rule, cluster-level).
8. **No chain authority.** A contract/import test asserts the magnum package and the cluster
   reconciler import no blockchain write path other than the existing node-lease route — #27's
   criterion held as a test, not a comment (§9).
9. **Wire compatibility.** Magnum-shaped request/response JSON and error bodies, microversion
   negotiation reusing the nova package's existing middleware, and correct not-implemented shapes
   for every unsupported operation (§4's table) — ADR-031 §1's convention, applied to the new
   service.
10. **Node-to-node overlay reachability** (§7's named implementation-time verification): pod
    traffic across nodes on **different** providers flows over the per-node overlay peers once the
    VM-Backend prerequisite ships — tested, not assumed.
11. **No Control Plane on the tenant API packet path (owner ruling, §7) — forward-looking,
    required of whichever decentralized access-path slice ships it.** With the path live
    (bastion-over-overlay or Stage-2 gateway), a packet capture/traceroute from the tenant's
    client to the cluster's kube-apiserver shows no Control-Plane hop in the forwarding path, and
    an architecture-level check asserts no Control-Plane process terminates or forwards tenant
    Kubernetes-API traffic. Control-Plane-mediated *issuance* of overlay configuration remains
    acceptable and is explicitly not what this test forbids — it asserts the data path. A future
    slice that fails this test fails the owner ruling and must not ship.

## Out of scope

- **Kubernetes as a workload runtime — in any form.** Pod-as-workload, CRI/containerd as a third
  host execution path, Kubernetes-scheduler integration with `internal/scheduler`, pod-level
  quota/mapping onto `DeployRequest`. Remains prohibited under ADR-006's untouched
  *"alternative runtimes are deferred"* clause (§1, §3). This ADR's lift is the hosted-service
  scope and nothing else.
- **Tenant interactive access to the kube-apiserver** — floating IPs, ingress, gateway nodes,
  bastion patterns: the service's defining first-slice limitation (§7). ADR-031 §5 defers
  floating IPs; ADR-012 Stage 2 gateway nodes are v4.0. No candidate is designed here; the
  direction is fixed by owner ruling (§7), only the which/when remains open.
- **A Control-Plane-fronted reverse proxy to the kube-apiserver — excluded by owner ruling
  (2026-12-08), not merely deferred** (§7's Owner-ruling note): it may never be built under any
  slice of this service, at any stage. This forecloses ADR-031 §5's Stage-0 floating-IP sketch
  *for the Kubernetes surface* without amending ADR-031's text; future access paths must be
  peer-direct or Stage-2 gateway.
- **LoadBalancer service type and in-cluster L2 load balancing** (§7 — no floating IPs; the
  per-peer `/32` overlay model gives ARP-based LBs nothing to work with). NodePort only, and only
  reachable from within the overlay.
- **CSI / Cinder volumes for pods** (§8 — ADR-034's VM-volume exclusion; node-local storage only).
- **HA control plane (3-node etcd quorum) and zero-downtime upgrades** (Open question 2; the
  single-master upgrade outage window is named in §9, not engineered away).
- **Cluster-node auto-healing / automatic migration** — #62's gated scope (ADR-012 §6's ADR-019
  row), explicitly not smuggled in (§10).
- **Anti-affinity / topology-spread scheduling** — best-effort distribution only (§10); a real
  follow-up if ever wanted.
- **Platform-level security groups for VM workloads** — ADR-035 is container-veth-scoped; the gap
  is named (§7, Threat model), not closed here.
- **In-guest readiness signaling** beyond VM-level confirmation (§4's `ACTIVE` semantics) — no new
  Agent→guest probe protocol is introduced.
- **GPU/device passthrough for node VMs** — ADR-033 §6's default-deny, unchanged.
- **Magnum's full object model** (bay/baymodel separation, cluster templates, node groups,
  patching) — collapsed per §4's named simplification; the fidelity question is Open question 3.
- **Multi-domain Keystone, regions in OpenStack's sense** — ADR-031's deferrals, unchanged.
- **Any implementation** — docs only, as directed. The VM-overlay WireGuard Backend prerequisite
  (§7) is named as sequencing, not built here.

## Consequences

- **ADR-006's Decision clause 2 is amended additively, clause by clause (§3):** its *"Kubernetes"*
  item is lifted for the hosted-service scope of this document only; its *"VM orchestration"* item
  was already lifted by ADR-033; its *"alternative runtimes"* item remains deferred and untouched.
  Decision clause 1 (Docker via bollard) and the Consequences baseline are unchanged and inherited
  by every node VM through ADR-033 §6. ADR-006's own text is not edited by this ADR (ADR-033's
  precedent).
- **`AGENTS.md:43`'s Kubernetes clause must be updated at acceptance** (*"Kubernetes remains
  prohibited under ADR-006..."* → pointing at this ADR's accepted scope) — a **separate change
  made at acceptance**, explicitly not part of this document or this PR (§3).
- **New Postgres schema**, under the existing single Postgres instance (no new database, ADR-031
  §2's reasoning): `k8s_clusters`, `k8s_cluster_nodes`, and cluster-secret rows (encryption at
  rest deferred and named, §6), all `project_id`-scoped by the established pattern.
- **Two new Control Plane packages**: `internal/openstackapi/magnum` (the HTTP translation layer,
  registered exactly like the existing five service packages) and the cluster reconciler package
  (§4) — no new deployable, no new component boundary, no new central authority (ADR-012 §5's
  proviso holds).
- **A new Keystone catalog entry** (type `container-infra`, name `magnum`) added to
  `keystone/response.go`'s `serviceCatalog` — the one-line-per-service convention that package's
  own comments already document.
- **A new proto surface is named but not specified**: node bootstrap-config delivery (§9). Exact
  shape is implementation-time work with full consumer analysis per AGENTS.md. Everything else
  rides existing `DeployRequest`/`Runtime`/`VmSpec`/lease fields — **no change to any existing
  proto message is proposed by this ADR**.
- **New operator configuration**: `k8s_service_enabled` (default off), `max_k8s_clusters`
  (project quota), `max_nodes_per_cluster` (hard bound), the supported-K8s-version → node-image
  digest allowlist, and the K8s node flavor list (§5).
- **Agent side: no new execution path.** Node VMs are `RUNTIME_VM` workloads handled by the
  existing `VmExecutor`/`CloudHypervisorEngine` unchanged; the only possible Agent-side addition
  is the bootstrap-config field named above. Provider hosts keep exactly two execution paths.
- **No new on-chain state, pallet, or extrinsic; no chain authority for any Kubernetes component**
  (§9) — the chain's only knowledge of a cluster is the node workloads' leases, exactly like any
  other workload's.
- **A hard sequencing prerequisite is named, not built**: the VM-specific Control-Plane-side
  WireGuard `Backend` (the unfinished half `vm/tap.rs`'s own doc comment names) must ship before
  cluster node networking functions (§7, Open question 7).
- **The tenant access path is architecturally constrained, not open (§7's owner ruling,
  2026-12-08):** no Control-Plane-fronted proxy, ever, for this service; whichever decentralized
  candidate ships (bastion-over-overlay or Stage-2 gateway) inherits the no-CP-on-packet-path
  constraint and the forward-looking test (Tests required, item 11).
- **Milestone v2.0 is architecturally complete on acceptance**: #22-#27 all have settled, accepted
  decisions. No `ROADMAP.md` text change is proposed by this ADR (same posture ADR-031 took).

## Open questions for the accepting reviewer

- **1. RESOLVED (owner ruling, 2026-12-08) — the tenant kube-apiserver access path.** Originally
  framed as *"is a lifecycle-only first slice acceptable, or should a Stage-0 access mechanism be
  pulled forward?"*, with the candidates weighed as: a Control-Plane-fronted reverse proxy (ADR-031
  §5's Stage-0 floating-IP sketch) putting the CP on the tenant's Kubernetes-API packet path; a
  tenant bastion workload plus a new pairwise-overlay configuration mechanism; or waiting for
  Stage 2's gateway nodes. The owner ruled *« je veux que ce soit décentralisé »*: the service
  must not introduce a centralized tenant access path. The Control-Plane-fronted reverse-proxy
  candidate is **formally excluded** — a CP on the tenant's data path is a central authority there,
  contrary to the repo's vision and ADR-012 §5's Stage-2 direction (§7's Owner-ruling note). Both
  remaining candidates are decentralized and stay on the table: a tenant bastion workload over
  peer-to-peer overlay configuration (available now), or Stage 2's decentralized gateway nodes
  (v4.0, ADR-020). What remains for the reviewer and implementation is the bounded question —
  *which* candidate, and when — not the architectural direction.
- **2. Single control-plane node vs 3-node HA etcd quorum in the first slice?** This ADR chose
  1 (smallest coherent change; HA is a real cost multiplier — 3 control-plane VMs per cluster).
  The consequences are named, not hidden: master loss = cluster unavailable until recreated; the
  upgrade path has a brief apiserver-outage window. A reviewer who weights upgrade/loss
  resilience above cost may prefer 3 from day one.
- **3. Is the collapsed cluster resource Magnum-compatible enough to mean anything to real
  tooling?** `python-magnumclient` and Terraform's magnum provider expect bay/baymodel objects;
  this ADR collapses them into one cluster resource with create parameters (§4's named
  simplification). If tooling fidelity is a real goal for #27 (as ADR-031 §1's reasoning was for
  Nova), bay/baymodel objects may be owed — a bounded addition, but a real one, and the reviewer's
  call on whether the first slice needs it.
- **4. Should cluster nodes get their own on-chain reputation/availability accounting, or share
  the existing workload pallets?** The same question ADR-033 raised for VM workloads and left
  open; this ADR inherits the open state rather than silently assuming either way (nodes are,
  today, ordinary workloads to the reputation/availability machinery).
- **5. Should the bootstrap-config delivery shape (§9) be pre-decided rather than left to
  implementation time?** It touches the wire protocol (a real proto change with consumer
  analysis), so a reviewer may want the proto shape fixed at acceptance rather than at
  implementation — this ADR followed ADR-033 §8's precedent of naming constraints and deferring
  shape, but the deferral is deliberate and visible.
- **6. Is the operator opt-in per-Control-Plane-deployment or per-provider?** This ADR left it at
  the deployment level (one `k8s_service_enabled` switch, §5); a per-provider opt-in would let
  individual providers refuse cluster workloads even when VM-capable — a smaller surface, at the
  cost of a second configuration axis.
- **7. Should the VM-overlay WireGuard Backend prerequisite (§7) be sequenced as its own issue/PR
  before #27's implementation starts?** This ADR names it as a hard dependency; whether it is
  folded into #27's implementation work or filed separately is a planning call, not an
  architectural one — flagged so it cannot be missed.

## Verification

Checked against source before writing, every file named below read in full unless noted: `AGENTS.md`
(full file — frozen architecture, the exact Kubernetes prohibition clause at line 43, the Docker
security baseline, ADR-012 §6's gate framing); `docs/adr/006-docker-runtime.md` (full file — both
Decision clauses and the Consequences clause quoted exactly in §3); `docs/adr/031-openstack-
compatibility-architecture.md` (full file — §1's wire-compatibility strategy and not-implemented
convention, §2's component-boundary reasoning, §3's projects/quotas/ownership-via-query patterns,
§4's Nova/flavors mapping, §5's floating-IP deferral, §7's Kubernetes deferral with its four named
must-settle items and the containers-vs-VMs node sketch, §8's sequencing table's #27 row);
`docs/adr/033-vm-execution-backend.md` (full file — §1's additive-lift precedent, §4's image
model, §6's VM security baseline, §7's fail-closed capability/opt-in/allowlist rollout, §8's
deferrals including the Kubernetes-on-VM-nodes gate this document fulfills); `docs/adr/
034-cinder-block-storage.md` (full file — the VM-volume exclusion and the encryption-at-rest
deferral posture §6/§8 inherit); `docs/adr/035-neutron-networks-subnets-security-groups.md`
(§3's nftables/veth enforcement scope, the single-`/32` `AllowedIPs` ceiling reasoning the Threat
model reuses, and the `remote_group_id` deferral); `docs/adr/038-on-chain-workload-orchestration.md`
and `docs/adr/039-replicated-off-chain-data-plane.md` (full files — the structural/status/numbering-
note/Threat-model/Tests-required/Out-of-scope/Consequences/Open-questions/Verification template
this document follows, ADR-039 §1's fencing pattern, §7's envelope-encryption mechanism and tenant-
key-custody gap); `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md` (§2's accepted
collusion gap, §3's on-chain one-way rule, §4's erasure rule, §5's "no new central authority"
proviso, §6's gate table — confirmed no Kubernetes entry — and its numbering policy, §6's ADR-019
row keeping #62's migration scope gated, §7's rollback discipline); `docs/adr/027-mtls-pki-
enrollment-rotation-revocation.md` (the bounded-blast-radius rotation reasoning ADR-031's
threat-model note points cluster credentials at); `ROADMAP.md` (full file — v2.0's exact Kubernetes
gate sentence); `gh issue view 27` and `gh issue view 22/23/24/25/26` (full texts — every
acceptance criterion of #27 addressed by a numbered section above; #22-#26 read for the delivered
surface context); `protocol/proto/openinfra/agent/v1/agent.proto` (full file — `DeployRequest`'s
exact fields, the `Runtime` enum, `VmSpec`, and the `volumes`/`security_context` container-only
comments §6/§7/§8 rely on); `protocol/proto/openinfra/shared/v1/shared.proto` (`WorkloadDefinition`/
`WorkloadConstraints`/`ResourceRequirements` — confirmed no secrets/env/bootstrap field exists,
and `requires_vm`'s exact semantics); `control-plane/internal/orchestrator/worker.go` (full file —
the DEPLOYING dispatch's `Runtime_RUNTIME_VM`/`VmSpec` construction, the per-workload overlay
Attach, the bounded `retry`/`MaxAttempts`/`MarkFailed` discipline, and lease completion on STOPPING);
`control-plane/internal/scheduler/rank.go` (`ReasonVmIncapable`'s exact exclusion — confirmed the
VM-capability gate is already fail-closed for `requires_vm`); `control-plane/internal/wireguard/
wireguard.go` (the `Backend` interface, `CommandBackend`'s container-specific `AttachNamespace`,
the never-log convention); `provider-agent/crates/agent-executor/src/lib.rs` (structure —
`ContainerEngine`/`BollardEngine`/`DockerExecutor`/`RoutingExecutor`, `max_workloads` reservation,
`WorkloadRuntime` persistence) and `src/vm/` (`cloud_hypervisor.rs`'s seccomp/jailer baseline,
`image.rs`, `tap.rs` — including its doc comment naming the unfinished VM-Backend wiring this ADR
cites as a hard prerequisite); `provider-agent/crates/agent-cli/src/main.rs` (`RoutingExecutor`
wiring); `control-plane/internal/openstackapi/` (package layout, `openstackapi.go`'s registration
harness, `keystone/response.go`'s `serviceCatalog`, `nova/nova.go`'s package doc and
`nova_test.go`'s cross-project/quota test patterns the Tests required mirror);
`control-plane/internal/workloadapi/service.go` (the `requires_vm` validation branch);
`deployments/docker-compose.yml` (three provider agents — the multi-provider test reality);
greps confirming no `magnum`/`kubernetes`/`kubelet`/`containerd`/`CRI` reference exists anywhere in
`control-plane/` or `provider-agent/`; `git ls-tree origin/main docs/adr/` (confirmed `039` is the
highest merged number) plus `gh pr list` and `git ls-remote --heads origin` (confirmed no open PR
or remote branch claims `040`/`041`/`042` at time of writing — `040`/`041` are being drafted
concurrently by other agents per this task's briefing; `042` is this document's working number per
ADR-012 §6's next-integer policy, final number assigned at acceptance).

**Post-draft amendment (2026-12-08, owner ruling).** After the draft above was verified and
committed, the repository owner ruled on the service's direction (*« je veux que ce soit
décentralisé »*), resolving this document's original Open question 1 into a binding architectural
constraint. The amendment touches §4 (cluster-side API surface), §7 (new Owner-ruling note),
Threat model (new bullet + one clause), Tests required (new item 11), Out of scope (new exclusion
bullet), Consequences (new bullet), Open questions (Q1 marked RESOLVED), and the Status section's
document history — no other content was changed, and no other file was touched.

Refs #27 (milestone v2.0 — OpenStack Compatibility, last ticket). Related: ADR-006 (Docker as the
MVP runtime — the prohibition this ADR lifts additively for the hosted-service scope only, §3);
ADR-031 (OpenStack compatibility architecture — §7's named follow-up this document is; its §1/§2/§3
patterns are reused, not revisited); ADR-033 (VM execution backend — the implemented execution
path cluster nodes ride, §2; §6's baseline inherited verbatim, §6; §7's gating pattern mirrored,
§5; §8's Kubernetes-on-VM-nodes gate is what this document fulfills); ADR-034 (Cinder — the VM-
volume exclusion bounding cluster storage, §8, and the encryption-at-rest deferral posture §6
inherits); ADR-035 (Neutron security groups — the container-scoped enforcement whose VM gap §7
names, and whose `AllowedIPs`-ceiling reasoning the Threat model reuses); ADR-010 (WireGuard
overlay — the per-workload lease-gated peer model every node VM gets, §7); ADR-012 (decentralization
roadmap — §5's "no new central authority" proviso this design is checked against, §3/§4's data
rules the secrets handling follows, §6's numbering policy this document's numbering note follows);
ADR-027 (mTLS PKI — the bounded-blast-radius rotation reasoning §9's credential rotation applies);
ADR-038 (on-chain scheduling — the still-open #62 migration gate §10 refuses to smuggle through);
ADR-039 (replicated off-chain data plane — §7's envelope-encryption mechanism named as the future
path for cluster secrets, §6).
