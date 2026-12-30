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

Status as of `main` 8b5e4b47 (2026-12-23). Two tracks run side by side:

- **Decentralization stages (v0.x to v6.0)**: remove the Control Plane, the central database and the central trust assumptions. Gated by ADR-012 and ADR-043.
- **AWS service track (AWS 1 to AWS 5)**: the cloud services a tenant expects (GPU, secrets, CLI, images, observability, storage, managed databases, queues, load balancing, functions, console, economy). Each service has an ADR and a GitHub milestone. The milestones are the source for the issue list, and this section gives their order.

The order that follows from the dependencies:

1. **Land the work in flight.** The signed deploy path (#433, #438, #444), governance verification (#441, with #337), the mesh pallet (#447), and the storage client (#488). Most later steps wait on one of these. Today: ADR-049 stages A to D (part 1) are merged (#393, #399, #400, #402). #433, #438, #444, #441 and #488 are merged. #447 (mesh pallet) was closed without merging, and its pallet is on main as `pallet-mesh`. #337 is closed.
2. **AWS 1 and AWS 2 in parallel.** AWS 1 (GPU, secrets, CLI) needs only step 1. AWS 2 (images, observability, snapshots) also needs object storage (#58, ADR-068).
3. **AWS 3** (managed databases, queues, load balancing) needs the epoch record (ADR-076), snapshots and backups from AWS 2, and metrics (#343). Autoscaling also waits for ADR-072.
4. **AWS 4** (functions, console). Public function endpoints need the gateway nodes (#54, ADR-069), which belong to v4.0.
5. **AWS 5** (economy and mainnet). Real tokens wait for the audit fixes (#341, in progress), the economy implementation (ADR-059), a public multi-operator testnet (#340), and a legal review before any public token.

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

**Status: done (2026-12-23), with the limits below.** Proof: E2E run 51367321685 concluded success on 5cfdc0ac. The earlier proof note maps the K-test rows to suites: K1 via suite 85, K2 to K7 via suites 90 and 91, K6 via suite 89, the K9 attested check in suite 70. The per-suite results were not re-read in this pass. Suite 71 run 51381926293 concluded success on 6ec1ab83. The finality recovery script is tests/e2e/finality-recovery.sh (#777). Limits: #33's mixed-version witness, bounded catch-up and SLOs are not built; #230's duty refunds are partial; zero-payment leases still earn reward points (#803); light clients need a new release after an emergency finality recovery (#798); an Agent's detailed history cannot be read elsewhere while its Control Plane is down (#799); K9 does not yet verify the GOVERNANCE, PROVIDER_STATEMENT, PROVIDER_FAULT and ABANDONED stop reasons (#800); custodial leases pass only as "custodial, no tenant signature" (#801). Key rotation for the Agent's encryption key and the emergency pause authority need a security review before use.

## v4.0 — P2P Mesh & Global Fabric

Full P2P WireGuard mesh with peer discovery through mailbox records (ADR-065), a private network per tenant (K8: the workloads one tenant puts in one network reach each other over WireGuard; unlike a cloud VPC it has no subnets, route tables or security groups, only membership, at most 16 leases per network, and no tunnel for a lease in no network), and ingress through gateway nodes. In v4.0 a public name is in the tenant's own domain; names the network provides (#55, ADR-082) come in a later version. DHT geo-discovery is #56, in v5.0. Stage 2 of ADR-012 §5: remove the Control Plane from the packet path. Depends on #36, because peer authentication cannot rest on a Control-Plane-issued allowlist once the Control Plane is no longer in the path.

Issues #53 (P2P mesh), #54 (gateway nodes), #55 (names the network provides, later version than v4.0) — all gated by ADR-020.

**Status: done (2026-12-26), with the limits below.** The criteria of v4.0 are met on one tested tree: the mesh between providers, the private network per tenant (K8), the entry through gateways, and a customer's own domain, plus the basic path. Proof: run [51988971450](https://github.com/flo2517/openinfra/actions/runs/51988971450) on head `2ec65c5c` (suites 00, 70, 82, 97 and 109: all green; suite 70's K9 row is SKIPPED by design, as K9 is v3.0's proof). Run [51997337866](https://github.com/flo2517/openinfra/actions/runs/51997337866) on head `229a1588` (suites 99 and 102: green). Suite 99 passed all 12 rows with the kernel WireGuard module loaded. Suite 109 passed all 8 rows; its row 5 does not run the silent-lease check, which is still to come. Suite 82 passed its checks 1 to 6, 8 and 9; check 7 is not written. Suite 102 passed its steps 1 to 9. Both heads include #1666 and #1674, which are now on main. Main's tree equals the tested tree apart from docs and the suite 107 files.

K8 passed (2026-12-23) with the first proof of the mesh. Its detail: Proof: CI run [51451725613](https://github.com/flo2517/openinfra/actions/runs/51451725613), suite `tests/e2e/suites/99-mesh.sh` alone, head `06c3abbb` (first proof). Re-proven on main: CI run [51621686390](https://github.com/flo2517/openinfra/actions/runs/51621686390), group 99 (suite `99-mesh`), head `4f3f20c6`, 12 of 12 rows PASS, with kernel WireGuard. That head was on a branch; `main` holds the same content except one `sed` line of the script. All 12 rows passed:

1. A workload in no network has no mesh interface.
2. K8: two workloads of one tenant network, on two providers, reach each other by content in both directions, never in clear, with no Control Plane.
3. A workload in no network and another tenant's workload get no answer.
4. A restarted Agent reconciles to the same tunnel.
5. A cut path is reported unreachable, never connected.
6. A removed machine is cut off, and a stopped Agent's interface is removed.
7. A member that leaves is cut off within the bound.
8. A lease that ends while connected is cut off.
9. With the mesh off there is no interface and no traffic.
10. A record whose key the chain does not show, an expired one and a replayed one are refused.
11. A private address is refused and a public one is taken.
12. With the chain stopped, every peer is dropped.

The suite took 2522 s (42 min) of the 3600 s the CI workflow gives it; `run.sh`'s default of 1800 s is not enough (`E2E_SUITE_TIMEOUT_SECONDS`).

Limits of this proof and of what is built:

- The two providers are two `docker:dind` containers on one runner host, joined only by an isolated link. No run on two physical hosts over the Internet, and none through NAT.
- At least one provider of each pair must be reachable on its UDP port: there is no relay or NAT traversal (ADR-065 §7).
- A network has at most 16 leases, and membership is its only rule.
- The mailbox of the run is plain http on loopback.
- ADR-065 Amendment 1's 15 s between reconciliations is not guaranteed while the chain source is slow.
- A peer learns the other provider's address.
- Two providers on one host, joined by an isolated link. No run on two physical hosts over the Internet, and no NAT traversal.
- The gateway is not open to the public: the tests use a loopback listener. The checks of #1681 (budgets, address, challenge, mailbox outage, chain-read 503) are needed before it listens publicly.
- The Control Plane's `internal/wireguard` overlay stays for one release.

### Volume snapshots: what a customer can restore today (2026-12-25)

- **Can.** Snapshot a directory they hold on their own machine to storage nodes with `tenantctl snapshot`, and restore it byte for byte into an empty directory on their own machine, with one of the three holders stopped. Proof: suite `tests/e2e/suites/97-snapshot-restore.sh`, CI run [51621686390](https://github.com/flo2517/openinfra/actions/runs/51621686390), group 97.
- **Cannot.** Snapshot the volume of a workload running on a provider: the Agent's snapshot loop cannot be turned on yet, and the Agent uploads nothing (ADR-068 Amendment 4 is proposed). Restore a snapshot into a volume on any provider, the same or another one: nothing carries it there (ADR-057 Amendment 3).
- To keep the data of a volume today, the workload itself has to copy it out before the lease ends.

Restoring a volume's snapshot on another provider is not part of v4.0. It moved to v4.1.

## v4.1 — Restore a volume on another provider

The repository owner moved this from v4.0 on 2026-12-25. It comes first after v4.0, before any real customer. Refs #349.

- **Done when.** A snapshot of a volume on one provider restores as a volume on another provider with identical bytes.
- **Left to build.** The Agent takes and uploads the snapshot of its volume (ADR-068 Amendment 4, to be accepted first). The snapshot restores into a volume on the other provider (needs a new ADR, ADR-057 Amendment 3).

## v5.0 — Geo-Distributed Economy & Storage

Geo-discovery, Proof of Resource (PoR), and decentralized S3/block storage. Stage 3 of ADR-012 §5: remove the Control Plane from discovery and make storage a first-class verified resource.

| Issue | Gate |
|---|---|
| #56 — DHT geo-discovery | ADR-020 |
| #57 — Proof of Resource | none; extends ADR-007 and ADR-011 §3 |
| #58 — S3-compatible object storage | ADR-021 |
| #59 — replicated block volumes | ADR-021 |

Also in this version: each provider's detailed event log (container start and stop, restarts) is copied, encrypted, to several providers over the decentralized storage, so it stays readable when one server fails. Only a fingerprint of each log's head goes on chain, so that tampering can be shown. This extends ADR-039 §10 (export) and §7 (encryption). Committing the fingerprint on chain is the checkpoint question ADR-039 leaves open, so it needs its own ADR before it is built.

## v6.0 — Confidential Cloud & Auto-Healing

TEE support, distributed attestation, auto-migration and P2P IaC. Stage 4 of ADR-012 §5: close the operator-collusion gap and remove human intervention from failure recovery.

| Issue | Gate |
|---|---|
| #60 — TEE support (Intel SGX / AMD SEV) | ADR-022 |
| #61 — distributed enclave attestation | ADR-022 |
| #62 — auto-healing and workload migration | ADR-019 |
| #63 — infrastructure topology DSL | none while evaluated off-chain; ADR-019 if evaluated on-chain |

## AWS service track

These milestones are the cloud services on top of the decentralized network. Each one lists what it delivers, what it depends on, how we build it, how we know it is done, and where it stands today. Issue numbers are GitHub issues; ADR numbers are in `docs/adr/`. The "Today" line of each step is the state on `main` 8b5e4b47 (2026-12-23), from the PR states on GitHub. A line says "not verified in this pass" where the code was not read.

### AWS 1 — GPU compute, tenant secrets and CLI

Issues: #342 (GPU, ADR-054), #344 (secrets, ADR-051), #346 (CLI, SDK and Terraform, ADR-062).

- **Delivers.** GPU offers and GPU workloads, with attribution and measurement. Tenant secrets delivered sealed to the Agent, with rotation. One signed CLI, SDK and Terraform provider.
- **Depends on.** The signed lease lifecycle and deploy path (#433, #438, #444).
- **How we build it.** Each slice is a small pull request, with tests at the level the ADR requires. GPU work goes in the order class list, offer fields, placement. Runtime changes bump `spec_version` in the same pull request.
- **Done when.** A GPU lease runs on a real GPU provider and its usage is measured. A tenant deploys a workload with a secret and rotates it, using the CLI only. The stop and status commands work with the Control Plane stopped.
- **Today (2026-12-23, `main` 8b5e4b47).** GPU: inventory and the class list (#461, #494) and Docker passthrough (#542, off by default) are merged. Not run on GPU hardware. Placement and the on-chain offer fields: not verified in this pass. GPU proofs wait for #57. Secrets: stage 1 (#392, #396), the signed `SecretUpdate` (#454, #474), its mailbox serving (#512) and stage 2 rotation (#628) are merged. CLI: stage A (#446) is merged, the TypeScript SDK submit (#540), the Python SDK submit (#543) and the confirm-before-sign call (#534) are merged. The Terraform provider: not verified in this pass. ADR-062 Q3 is settled: the tenant CLI keeps its own chain node.

### AWS 2 — Storage, images and observability

Issues: #345 (image registry, ADR-052 and ADR-077), #343 (observability, ADR-053 and ADR-078), #349 (snapshots, ADR-057).

- **Delivers.** Images pinned by digest and signed by the tenant. Tenant logs, metrics and alarms that are readable without the Control Plane. Portable snapshots of volumes. Restoring them on another provider is v4.1.
- **Depends on.** Object storage (#58, ADR-068), in v5.0. Its client is open as #488.
- **How we build it.** Image enforcement goes in stages: report-only first, then enforcement, which stays off by default until the report data exists. Logs and metrics are sealed and signed before they are stored. Snapshot restores are checked byte for byte against the format in ADR-057.
- **Done when.** An image is pulled with its signature checked, under enforcement. A tenant reads its logs and metrics from storage with the Control Plane stopped. (A snapshot restoring on another provider with identical bytes moved to v4.1.)
- **Today (2026-12-23, `main` 8b5e4b47).** Storage: ADR-068 and the storage node are merged (#453, #471), and so is the storage client (#488). `pallet-storage` is on main (index 23). The S3 gateway slice and the bucket pointer's use: not verified in this pass. Images: digest pinning (#464), the signature carrier (#470) and `tenantctl` signing (#477) are merged. ADR-077 is merged as a proposal (#511). Image layers are on by default where a layer source, the Docker disk probe and a disk limit are set (#1534), and they are off otherwise. Proven on `main` by CI run 51769050994 (suites 00, 70, 96, 98 and 101, all green); suite 114 (refusal, stop and refund) passes on PR #1592 (CI run 51807852814). Still open for images: signature enforcement stays off until report data exists, and it needs a security review before use. The "Done when" signed pull under enforcement is not proven. Observability: the observation buffer (#451), log capture (#468) and sealing and signing (#469) are merged. Metrics and alarms: not verified in this pass. ADR-078 is merged as a proposal (#514), and its metering epoch is owner-set. Snapshots: the format (#497) and manifest signing (#498) are merged. Restore (2026-12-25): proven only for a directory the tenant holds, see "what a customer can restore today" under v4.0.

### AWS 3 — Managed databases, queues and load balancing

Issues: #350 (managed databases, ADR-058 and ADR-075), #351 (queues, ADR-060 and ADR-073), #348 (load balancing and autoscaling, ADR-056 and ADR-072).

- **Delivers.** A replicated database with fenced writes, backups, and failover to another replica. Decentralized queues with signed, replay-protected messages. Load balancing across the replicas of a group, and later an autoscaler that the tenant controls.
- **Depends on.** The epoch record (ADR-076, on chain), backups from AWS 2, metrics from AWS 2 (#343), and the gateway (#54) for public routing.
- **How we build it.** Database writes are fenced by the on-chain epoch before any write, so a stale primary cannot write. Queues start as a single node, then gain quorum append (ADR-070). Load balancing starts as a library with a fake clock, then gets routed traffic only behind the gateway. The autoscaler is not built until ADR-072 is accepted and the metrics exist.
- **Done when.** A database survives the loss of one replica without losing acknowledged writes. A queue delivers a signed message, and a replayed message is refused. Traffic reaches the replicas of a group through the gateway. The autoscaler is built only after ADR-072.
- **Today (2026-12-23, `main` 8b5e4b47).** Databases: `pallet-epoch` is on main (index 25). The rest of the database work: not verified in this pass. Queues: the queue node replay cache (#509), queue send and verified receive (#529) and the ADR-073 proposal (#492) are merged. `pallet-queue-registry` is on main (index 24). Serving a queue path end to end: not verified in this pass. Load balancing: the replica-group pull request (#441) and the health window and routing function (#541) are merged. Public routing waits for the gateway (#54, open). `pallet-gateway` is on main (index 26). ADR-072 (autoscaler) is on hold until metrics exist.

### AWS 4 — Serverless functions, console and public access

Issues: #352 (serverless functions, ADR-061 and ADR-066), #347 (web console, ADR-063).

- **Delivers.** Functions invoked on demand, with a caller gate and metering caps. A web console for tenants and providers that never holds a signing key. Public endpoints for functions and databases, through the gateway.
- **Depends on.** The CLI (AWS 1), logs and metrics (AWS 2), the gateway nodes (#54, ADR-069), and the economy gates (ADR-059) for billing views.
- **How we build it.** Functions run in a sandbox on the Agent, and the caller is authenticated per invocation (ADR-067). The console is read-only first (catalogue and provider views). Signing stays in the CLI. Billing views wait for the economy gates.
- **Done when.** A function is invoked through the gateway, with caller authentication and the metering caps enforced. The console shows real chain and provider data in read-only views, and never holds a key.
- **Today (2026-12-23, `main` 8b5e4b47).** Functions: not verified in this pass. Console: the asset guard (#449) and the live check against the dev stack (#508) are merged. The read-only console build beyond those: not verified in this pass. Billing views wait for ADR-059 and ADR-078. Gateway (#54, v4.0): open. `pallet-gateway` is on main.

### AWS 5 — Economy and mainnet

Issue: #353 (economic model and mainnet plan, ADR-059).

- **Delivers.** The economic model for the public network: fee and reward rules, a stable price reference, a governed genesis reserve that feeds a rate-limited testnet faucet, and the mainnet launch plan.
- **Depends on.** Governance: ADR-049 stages merged; #441 (with #337) open. Audit fixes (#341). Metering and billing rules (ADR-078). A public multi-operator testnet (#340).
- **How we build it.** The economy is implemented in runtime pallets with benchmarks. It is first run on the public testnet, then reviewed. No public token is issued before a legal review (PSAN and MiCA).
- **Done when.** The economic model runs on the public testnet for a full cycle of billing and payouts. The audit findings are closed and re-reviewed. The legal review is complete. Only then does the mainnet launch plan start.
- **Today (2026-12-23, `main` 8b5e4b47).** ADR-059 is accepted with two adjustments: a stable reference in OINF, and a governed genesis reserve for a rate-limited faucet. ADR-078 (billing rules) is merged as a proposal (#514). The economy code is not verified as started in this pass. Audit (#341): open. Governance: the ADR-049 stages A to D (part 1) are merged (#393, #399, #400, #402). Verification by governance (#441) is merged, and #337 is closed. The public testnet (#340) is open. Nothing that moves real money is planned before the gates above are met.
