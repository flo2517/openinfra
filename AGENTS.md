# OpenInfra Network — Repository Instructions

## Vision and MVP

OpenInfra Network is a decentralized provider-cloud prototype. The MVP must join a Provider Agent to the Control Plane, validate its identity, persist the provider in PostgreSQL, cache heartbeats in Redis, and expose it as `ACTIVE` before accepting a first workload.

## Frozen Architecture

- `provider-agent/`: Rust, Tokio, tonic/prost, bollard, sysinfo, tracing, Ed25519, embedded local state.
- `control-plane/`: Go API, Agent Manager, Scheduler, Blockchain Bridge, orchestrator, PostgreSQL, and reconstructible Redis caches.
- `blockchain/`: deterministic Rust/Substrate runtime for registry, offers, leases, reputation, rewards, and availability.
- `protocol/proto/`: versioned Protobuf source of truth for all network contracts.
- `deployments/`: reproducible local environment; `tests/`: cross-component integration and E2E tests.

Do not change a language, framework, database, or component boundary without an accepted ADR. Components must not take over another component’s responsibilities. The Provider Agent never talks directly to the blockchain in the MVP; [ADR-044](docs/adr/044-agent-chain-access-and-pull-dispatch.md) (accepted, the Stage 1 gate named by [ADR-043](docs/adr/043-control-plane-optional-end-state.md) §5) lifts this only for its §2 scope: finalized reads of the listed storage through an embedded light client or the operator's own node (never a third-party RPC), and the listed provider-signed extrinsics. [ADR-065](docs/adr/065-p2p-wireguard-mesh.md) (accepted) extends that scope with its §8 list, for the P2P mesh only. Any other chain read or write by the Agent needs a further ADR.

## Staged Architecture

The architecture above is frozen for the current stage, not forever. [ADR-012](docs/adr/012-decentralization-roadmap-and-trust-boundaries.md) defines the decentralization roadmap, the trust and threat model for every role, the per-class data classification, and the staged migration from today's single Control Plane to a decentralized network. Its §6 names the specific follow-up ADR that each later stage requires. A prohibition below is lifted only by accepting the ADR named there — never by an implementation deciding the change is small. [ADR-043](docs/adr/043-control-plane-optional-end-state.md) fixes the end state: the Control Plane becomes an optional, untrusted Portal with no authority, no state of record, and no place on any required path. Judge every gate ADR against its Control-Plane-kill test (§2), and do not add new Control Plane authority, even transitionally.

## Integration and Contract Rules

Generated Go and Rust types must derive from Protobuf; do not add manual copies. Before changing a `.proto`, identify every consumer, preserve wire compatibility, run breaking-change checks, regenerate both languages, and update tests and docs. PostgreSQL is authoritative off-chain; Redis contains only reconstructible state. Never report `RUNNING`, a successful deployment, or an on-chain transition before receiving authoritative confirmation.

## Security

Never commit or log secrets, private keys, session tokens, or credentials. Validate external input, use mTLS between Control Plane and Agent, bound retries and timeouts, and make operations idempotent. Docker workloads require CPU/memory/PID quotas, `no-new-privileges`, a maximum workload count, and persistent workload-to-container mapping. Substrate code must avoid floats, network/system access, unbounded data, unchecked arithmetic, and unauthorized state changes. Never use NIST curves (P-256, P-384, P-521) for any key, signature, key agreement, or certificate, and never leave a TLS or transport default that accepts them: use Ed25519/sr25519 signatures and X25519 (or hybrid X25519MLKEM768) key exchange; RSA only for browser-facing HTTPS certificates ([ADR-048](docs/adr/048-no-nist-p256.md)). An exception needs a new accepted ADR. Long-lived identities (Agent, provider, tenant, validator, governance, CA) move to the composite Ed25519 + ML-DSA signature, and stored encryption to a hybrid X25519 + ML-KEM KEM, per [ADR-050](docs/adr/050-post-quantum-hybrid-signatures.md); never ship new stored encryption as X25519-only.

## Working Method

Inspect applicable documentation and local `AGENTS.md`, propose the smallest coherent change, and add success and failure tests. Do not hide errors, ship silent mocks, or use placeholder success paths. Sub-agents may analyze independently but must not edit the same files concurrently; the primary thread owns integration and final verification.

**Merge authority.** The agent that writes a change never merges it. Its own review, a sub-agent's approval, or green CI is not enough. A pull request is merged only by the review agent or by the repository owner, and only as a squash, once the required checks are green and every blocking review point is resolved. A blocking point is resolved by a commit that addresses it or by a reply the reviewer accepts. Re-asserting a rule or a design note does not resolve it. Never run `gh pr merge`, enable auto-merge, or push to `main` for your own change. Both agents use the same GitHub account, so branch protection cannot enforce this: this rule is the enforcement.

## Global Commands

Use `make fmt`, `make lint`, `make test`, or component targets documented by `make help`. A command is successful only when it was actually executed. Missing manifests and tools are blockers to document, never reasons to substitute the stack.

## Prohibited Changes

Every production feature requires tests and every architecture change requires an ADR.

**Permanent — no ADR lifts these.** Never hard-code secrets. Never change a contract without consumer analysis. Never put detailed metrics on-chain. Never put tenant payloads, logs, secrets, or any personal data on-chain: consensus state cannot be erased, so only hashes and commitments may cross that line (ADR-012 §3).

**Prohibited until the ADR gate named in ADR-012 §6 is accepted.** Do not introduce another database (ADR-024 — accepted as ADR-039 for issue #33's replicated off-chain data plane; ADR-021, see below), direct Agent-to-chain access beyond ADR-044 §2's scope (the Stage 1 "Agent chain access and pull dispatch" gate, split out of ADR-020 by ADR-043 §5 — accepted as ADR-044 for that scope), runtime orchestration (ADR-019 — accepted as ADR-038 for issue #50 and #62's provider-reselection slice only; #62's failure-detection/fencing/migration-retry scope still needs its own follow-up ADR), decentralized storage (ADR-021 — accepted as ADR-037 for issue #35's static-frontend-assets slice only, and as [ADR-055](docs/adr/055-object-and-block-storage.md) for #58/#59, which lifts the prohibition for those two but authorizes no code until its gates G1–G8 are met; [ADR-068](docs/adr/068-storage-nodes-and-encrypted-objects.md) opens only the first slices of #58: the storage node, the client and the loopback S3 gateway), a TEE trust root (ADR-022), or a replacement for `EnsureRoot` governance (ADR-023). Kubernetes remains prohibited under ADR-006, which fixes Docker as the runtime; adopting it needs its own accepted ADR.
