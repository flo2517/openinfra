# Roadmap

This file and the GitHub milestones are the authoritative roadmap. `architecture.md` and
`architecture_review.md` §7 contain an older, conflicting version numbering and are aspirational
documents, not a record of what is planned or implemented.

Milestones v3.0 and later are staged and gated by
[ADR-012](docs/adr/012-decentralization-roadmap-and-trust-boundaries.md), which defines the trust
boundaries, the data classification, and the follow-up ADR each stage requires. No implementation
in those milestones starts before its gate ADR is accepted.

**End state.** [ADR-043](docs/adr/043-control-plane-optional-end-state.md) fixes the destination:
no Control Plane is required. What remains of it is an optional, untrusted **Portal** that anyone
may run. Progress is measured by its Control-Plane-kill test (rows K1–K9): Stage 1 (v3.0) must pass
K1–K7 and K9, and Stage 2 (v4.0) must pass K8, completing the test.

## Path to mainnet

Status as of 2026-12-21. Two tracks run side by side:

- **Decentralization stages (v0.x to v6.0)**: remove the Control Plane, the central database and the central trust assumptions. Gated by ADR-012 and ADR-043.
- **AWS service track (AWS 1 to AWS 5)**: the cloud services a tenant expects (GPU, secrets, CLI, images, observability, storage, managed databases, queues, load balancing, functions, console, economy). Each service has an ADR and a GitHub milestone. The milestones are the source for the issue list, and this section gives their order.

The order that follows from the dependencies:

1. **Land the work in flight.** The signed deploy path (#433, #438, #444), the governance work (#441, ADR-049 and #337), the mesh pallet (#447), and the storage client (#488). Most later steps wait on one of these.
2. **AWS 1 and AWS 2 in parallel.** AWS 1 (GPU, secrets, CLI) needs only step 1. AWS 2 (images, observability, snapshots) also needs object storage (#58, ADR-068).
3. **AWS 3** (managed databases, queues, load balancing) needs the epoch record (ADR-076), snapshots and backups from AWS 2, and metrics (#343). Autoscaling also waits for ADR-072.
4. **AWS 4** (functions, console). Public function endpoints need the gateway nodes (#54, ADR-069), which belong to v4.0.
5. **AWS 5** (economy and mainnet). Real tokens need the security audit fixes (#341), the economy implementation (ADR-059), a public multi-operator testnet (#340), and a legal review before any public token.

Mainnet readiness also means that the Control-Plane-kill test (rows K1 to K9, ADR-043) passes in CI, and that the SLOs in #341 are measured.

Milestones on GitHub: <https://github.com/flo2517/openinfra/milestones>. Status words used below: **merged** (on `main`), **open PR** (a pull request, not merged), **local** (a branch or patch that is not a pull request yet), **gated** (waits for an ADR or for another merge).

## v0.1 — Provider Join and First Workload

Deliver the MVP in this dependency order:

1. make Provider Join transactional on-chain and expose `ACTIVE` only after confirmation;
2. secure and persist the Provider Agent Docker executor;
3. run one Control Plane-to-Agent workload lifecycle;
4. require an authorized on-chain lease before deployment;
5. add WireGuard for private workload networking;
6. collect bounded proofs and metrics for availability and reputation.

The detailed entry conditions, exit criteria, and failure rules are documented in
[`docs/milestones/mvp-integration-sequence.md`](docs/milestones/mvp-integration-sequence.md).

## v0.2 — Availability and Reputation

Add bounded Proof of Availability, heartbeat expiry, vector reputation updates, metrics summaries, failure handling, and integration tests across Agent, Control Plane, and chain.

## v0.3 — Leases and Rewards E2E

Complete authorized lease transitions, controlled reward arithmetic, event correlation, idempotent orchestration, recovery from partial failures, and multi-component observability.

## v1.0 — Stable Multi-Provider Network

Harden multi-provider operation, upgrades, migrations, security, performance, reliability, compatibility, and operational documentation. Production readiness requires independent security review and measurable SLOs.

## v1.1 — Metering and Settlement

Add auditable usage metering, billing, escrow, settlement, and provider payouts after the stable MVP. Issues: #19 (metering and settlement architecture), #20 (usage metering and invoice ledger), #21 (on-chain escrow and provider settlement). #19 also gates streaming payments (#51) in v3.0.

## v2.0 — OpenStack Compatibility

Expose an OpenStack-compatible cloud surface backed by OpenInfra providers, including VM, identity, networking, storage, images, and Kubernetes integration. Issues: #22 (service mapping), #23 (Keystone identity), #24 (Nova/Placement), #25 (Neutron networking), #26 (Glance/Cinder), #27 (Kubernetes).

This is an API-surface track, orthogonal to the decentralization stages below: it is neither blocked by them nor a prerequisite for them, provided it introduces no new central authority. Kubernetes (#27) needs its own ADR — ADR-006 currently fixes Docker as the runtime.

## v3.0 — Decentralized Control Plane and Data

Progressively remove centralized frontend, database, scheduler, and operational trust assumptions while preserving privacy, consistency, and recoverability. This is Stage 1 of ADR-012 §5: decentralize *authority*, while the data plane stays as it is.

| Issue | Gate |
|---|---|
| #32 — decentralization roadmap and trust boundaries | ADR-012 (accepted) |
| #33 — replicated off-chain data plane | ADR-024 |
| #34 — multiple Control Planes and scheduling relays | ADR-017 |
| #35 — content-addressed frontend distribution | ADR-021 |
| #36 — decentralized identity, governance, validator operations | ADR-023 |
| #50 — orchestration in smart contracts | ADR-019 |
| #51 — streaming payments | #19 (v1.1), no new ADR |
| #52 — slashing for availability guarantees | ADR-018 |
| #228 — Agent chain access and pull dispatch | ADR-043 §5 gate, split out of ADR-020 — accepted as ADR-044 |
| #229 — tenant on-chain identity and workload-spec delivery | ADR-043 §5 gate — accepted as ADR-045 |
| #230 — transaction fees and anti-spam for a multi-signer chain | ADR-043 §5 gate — accepted as ADR-046 |
| #231 — validator-driven challenges and derived rewards | ADR-043 §5 gate — accepted as ADR-047 (a separate document, since #36's ADR-041 is still Proposed) |

## v4.0 — P2P Mesh & Global Fabric

Full P2P WireGuard mesh, DHT discovery, Virtual VPC and decentralized ingress/DNS. Stage 2 of ADR-012 §5: remove the Control Plane from the packet path. Depends on #36, because peer authentication cannot rest on a Control-Plane-issued allowlist once the Control Plane is no longer in the path.

Issues #53 (P2P mesh), #54 (gateway nodes), #55 (decentralized DNS) — all gated by ADR-020.

## v5.0 — Geo-Distributed Economy & Storage

Geo-discovery, Proof of Resource (PoR), and decentralized S3/block storage. Stage 3 of ADR-012 §5: remove the Control Plane from discovery and make storage a first-class verified resource.

| Issue | Gate |
|---|---|
| #56 — DHT geo-discovery | ADR-020 |
| #57 — Proof of Resource | none; extends ADR-007 and ADR-011 §3 |
| #58 — S3-compatible object storage | ADR-021 |
| #59 — replicated block volumes | ADR-021 |

## v6.0 — Confidential Cloud & Auto-Healing

TEE support, distributed attestation, auto-migration and P2P IaC. Stage 4 of ADR-012 §5: close the operator-collusion gap and remove human intervention from failure recovery.

| Issue | Gate |
|---|---|
| #60 — TEE support (Intel SGX / AMD SEV) | ADR-022 |
| #61 — distributed enclave attestation | ADR-022 |
| #62 — auto-healing and workload migration | ADR-019 |
| #63 — infrastructure topology DSL | none while evaluated off-chain; ADR-019 if evaluated on-chain |

## AWS service track

These milestones are the cloud services on top of the decentralized network. Each one lists what it delivers, what it depends on, how we build it, how we know it is done, and where it stands today. Issue numbers are GitHub issues; ADR numbers are in `docs/adr/`.

### AWS 1 — GPU compute, tenant secrets and CLI

Issues: #342 (GPU, ADR-054), #344 (secrets, ADR-051), #346 (CLI, SDK and Terraform, ADR-062).

- **Delivers.** GPU offers and GPU workloads, with attribution and measurement. Tenant secrets delivered sealed to the Agent, with rotation. One signed CLI, SDK and Terraform provider.
- **Depends on.** The signed lease lifecycle and deploy path (#433, #438, #444).
- **How we build it.** Each slice is a small pull request, with tests at the level the ADR requires. GPU work is first reviewed on the class list, then on the on-chain offer fields, then on placement. Runtime changes bump `spec_version` in the same pull request.
- **Done when.** A GPU lease runs on a real GPU provider and its usage is measured. A tenant deploys a workload with a secret and rotates it, using the CLI only. The stop and status commands work with the Control Plane stopped.
- **Status today (2026-12-21).**
  - GPU: inventory and device assignment merged (#461), named GPU class list merged (#494). Docker passthrough open as #542 (off by default). Slice 2, the on-chain GPU offer fields, is local and needs a runtime version bump. Placement and GPU proofs come later (proofs wait for #57). Never run on GPU hardware yet.
  - Secrets: stage 1 merged (#392, #396). The signed `SecretUpdate` message and checks merged (#454, #474). Rotation into the running workload is local.
  - CLI: stage A merged (#446: loopback-gated chain RPC, `status`, `stop`). TypeScript SDK submit (#540), Python SDK submit (#543) and the confirm-before-sign call (#534) are open. The Terraform provider is local. ADR-062 Q3 is settled: the tenant CLI keeps its own chain node.

### AWS 2 — Storage, images and observability

Issues: #345 (image registry, ADR-052 and ADR-077), #343 (observability, ADR-053 and ADR-078), #349 (snapshots, ADR-057).

- **Delivers.** Images pinned by digest and signed by the tenant. Tenant logs, metrics and alarms that are readable without the Control Plane. Portable snapshots of volumes that restore on another provider.
- **Depends on.** Object storage (#58, ADR-068), in v5.0. Slice 2 is open as #488.
- **How we build it.** Image enforcement goes in stages: report-only first, then enforcement, which stays off by default until the report data exists. Logs and metrics are sealed and signed before they are stored. Snapshot restores are checked byte for byte against the format in ADR-057.
- **Done when.** An image is pulled with its signature checked, under enforcement. A tenant reads its logs and metrics from storage with the Control Plane stopped. A snapshot restores on another provider with identical bytes.
- **Status today (2026-12-21).**
  - Storage: ADR-068 merged (#453), storage node merged (#471). Client and `tenantctl object` open as #488. Slice 3 (S3 gateway) is local. The pointer and index pallet (ADR-074) is accepted; its runtime step is next.
  - Images: digest pinning open as #464. Signature carrier open as #470. `tenantctl` signing open as #477, stacked on #470. Report-only and enforcement stages are local patches. ADR-077 (image layers through storage) merged as a proposal (#511); its code waits for storage slice 2.
  - Observability: observation buffer merged (#451), container log capture merged (#468). Sealing and signing open as #469. The sink is decentralized storage (ADR-053 Amendment 3, local). Metrics and alarm patches are local. The log reader needs a sealed-batch wire format and waits for storage. Metering rules (ADR-078) merged as a proposal (#514). Their code is local and stays off until the owner sets the metering epoch.
  - Snapshots: portable format merged (#497), manifest signing merged (#498). Restore to staging and manifest encoding are local. ADR-057 Amendment 2 (on chunk encryption) is still a proposal.

### AWS 3 — Managed databases, queues and load balancing

Issues: #350 (managed databases, ADR-058 and ADR-075), #351 (queues, ADR-060 and ADR-073), #348 (load balancing and autoscaling, ADR-056 and ADR-072).

- **Delivers.** A replicated database with fenced writes, backups, and failover to another replica. Decentralized queues with signed, replay-protected messages. Load balancing across the replicas of a group, and later an autoscaler that the tenant controls.
- **Depends on.** The epoch record (ADR-076, on chain), backups from AWS 2, metrics from AWS 2 (#343), and the gateway (#54) for public routing.
- **How we build it.** Database writes are fenced by the on-chain epoch before any write, so a stale primary cannot write. Queues start as a single node, then gain quorum append (ADR-070). Load balancing starts as a library with a fake clock, then gets routed traffic only behind the gateway. The autoscaler is not built until ADR-072 is accepted and the metrics exist.
- **Done when.** A database survives the loss of one replica without losing acknowledged writes. A queue delivers a signed message, and a replayed message is refused. Traffic reaches the replicas of a group through the gateway. The autoscaler is built only after ADR-072.
- **Status today (2026-12-21).**
  - Databases: ADR-058 and ADR-075 accepted. ADR-076 (epoch record) accepted. The epoch pallet is local (runtime index 25). The single-instance database slice and the epoch fence prototype are local.
  - Queues: ADR-070, ADR-071 and ADR-073 accepted. Queue node with replay cache merged (#509). ADR-073 proposal merged (#492). Queue send and verified receive open as #529. The queue registry pallet is local (index 24). The Agent forwarder is local and waits for a fix before any queue path is public. No queue path is served yet.
  - Load balancing: ADR-056 accepted. Replica-group pallet call and v2 groups are local. Replica-group pull request open as #441 (draft, with the governance work). The health-window and routing library is local. Public routing waits for the gateway (#54, ADR-069, still a proposal). ADR-072 (autoscaler) is a proposal and on hold until metrics exist.

### AWS 4 — Serverless functions, console and public access

Issues: #352 (serverless functions, ADR-061 and ADR-066), #347 (web console, ADR-063).

- **Delivers.** Functions invoked on demand, with a caller gate and metering caps. A web console for tenants and providers that never holds a signing key. Public endpoints for functions and databases, through the gateway.
- **Depends on.** The CLI (AWS 1), logs and metrics (AWS 2), the gateway nodes (#54, ADR-069), and the economy gates (ADR-059) for billing views.
- **How we build it.** Functions run in a sandbox on the Agent, and the caller is authenticated per invocation (ADR-067). The console is read-only first (catalogue and provider views). Signing stays in the CLI. Billing views wait for the economy gates.
- **Done when.** A function is invoked through the gateway, with caller authentication and the metering caps enforced. The console shows real chain and provider data in read-only views, and never holds a key.
- **Status today (2026-12-21).**
  - Functions: ADR-061 and ADR-066 accepted. ADR-045 amendments 4 and 5 accepted. A 17-patch series is local (caller gate, Agent function service, sandbox, tenant listener). Nothing is merged yet.
  - Console: ADR-063 accepted. Asset guard merged (#449). Live check against the dev stack open as #508. The read-only build is not started. Billing views wait for ADR-059 and ADR-078.
  - Gateway (#54, v4.0): ADR-069 is a proposal. A loopback proxy slice is local. It gates public access for AWS 3 and AWS 4.

### AWS 5 — Economy and mainnet

Issue: #353 (economic model and mainnet plan, ADR-059).

- **Delivers.** The economic model for the public network: fee and reward rules, a stable price reference, a governed genesis reserve that feeds a rate-limited testnet faucet, and the mainnet launch plan.
- **Depends on.** Governance merged (ADR-049, #337, #441). Security audit fixes merged (#341). Metering and billing rules (ADR-078). A public multi-operator testnet (#340).
- **How we build it.** The economy is implemented in runtime pallets with benchmarks. It is first run on the public testnet, then reviewed. No public token is issued before a legal review (PSAN and MiCA).
- **Done when.** The economic model runs on the public testnet for a full cycle of billing and payouts. The audit findings are closed and re-reviewed. The legal review is complete. Only then does the mainnet launch plan start.
- **Status today (2026-12-21).**
  - ADR-059 accepted with two adjustments (a stable reference in OINF, and a governed genesis reserve for a rate-limited faucet). ADR-078 (billing rules) merged as a proposal. The economy code is not started.
  - Audit (#341): fixes are in several open pull requests and local patches. Findings are tracked privately and fixed in neutral terms in the public history.
  - Governance: the first stages are merged (ADR-049 stages A to D, part 1). Verification by governance and removal of the Control Plane key (#337) wait for #441.
  - The public testnet (#340) is open. Nothing that moves real money is planned before the gates above are met.
