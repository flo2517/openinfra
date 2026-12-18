# ADR-062: Unified CLI, SDKs and Terraform provider signed by the tenant wallet (AWS CLI, SDK and Terraform equivalent)

## Status

Proposed. Not accepted. This document authorizes no implementation and changes no code. It is written
for the repository owner to review and, if accepted, to settle the open questions below. Refs #346.

It is not one of the gates named in ADR-012 §6 or ADR-043 §5. It answers issue #346, which asks for the
tenant-side tooling of the AWS equivalent (tracking issue #255, section P4): one command-line tool, SDKs
in Go, TypeScript and Python, and a native Terraform provider, all signing with the tenant's own wallet
and none of them requiring a Control Plane.

**Numbering note.** `062` is the number this change was assigned. ADR-052 to ADR-061 exist only on open
branches, not on `main`, so the number is not checked against ADR-012 §6's numbering rule. The ADR-051 and
ADR-053 documents that this one cites were read as described in *Verification*.

## Context

### What issue #346 asks

The issue asks for four things, quoted in substance:

1. a single CLI, `openinfra`, for the tenant: deploy, stop, logs, escrow and secrets, signing with the
   wallet and talking directly to a lightweight node;
2. SDKs for Go, TypeScript and Python, generated from `protocol/` and the runtime metadata, published
   and tested in CI;
3. a native Terraform provider, linked to the infrastructure DSL of #63;
4. a "five minutes to start" document for tenants.

Its acceptance criteria are: `terraform apply` deploys a service with several replicas and its volume
without a Control Plane, and the SDKs are published and tested in CI.

### What exists today, read from source

**Tenant signing and submission already exist, as a Go client.** `control-plane/cmd/tenantctl/main.go`
is the tenant-side client of ADR-045 §3–§4. Its header (`:1-39`) states the flow: build the spec, sign
`schedule_workload` with the tenant's Ed25519 key, read the provider's encryption key, seal, sign for
`PutEnvelope`, and PUT to each mailbox locator. The subcommands are `submit`, `account` and
`put-envelope` (`:68-83`). The signing and chain code is in `control-plane/internal/tenantclient`
(`client.go`, `flow.go`, `spec.go`).

**The Control Plane's `SubmitWorkload` is the custodial path, not the tenant-signed path.**

- The gRPC method is `ControlPlaneService.SubmitWorkload`
  (`protocol/proto/openinfra/controlplane/v1/control_plane.proto:35-37`).
- The server implementation is `control-plane/internal/workloadapi/service.go:180-181`. It takes the
  owner from the request context (`requireOwner`, `:341-347`) and stores a `Workload` row
  (`:203-216`). The caller is authenticated by a bearer API key layered on mTLS
  (`control-plane/internal/userauth/userauth.go:1-3`).
- `workloadctl` calls it. It reads `OPENINFRA_API_KEY` (`control-plane/cmd/workloadctl/main.go:79-81`)
  and dials `CONTROL_PLANE_GRPC_ADDR`, defaulting to `127.0.0.1:50051` (`:132-134`).

So today the only "submit" a tenant can run from a CLI goes through a Control Plane that holds the
workload, and the lease's consumer is the bridge account (ADR-045 Context, point 1). The CLI this ADR
describes must not call `SubmitWorkload`. It must call the chain extrinsic `schedule_workload`
(`blockchain/pallets/scheduling/src/lib.rs:959`) through `tenantclient.EncodeScheduleWorkloadCall`
(`control-plane/internal/tenantclient/client.go:312`) and `SignAndSubmit` (`:404-416`).

**Other tenant-side extrinsics exist on `main`.** `request_completion` (consumer-signed stop) is at
`blockchain/pallets/lease/src/lib.rs:454`. `set_encryption_key` (provider key publication) is at
`blockchain/pallets/provider-registry/src/lib.rs:711`. `PutEnvelope` is an HTTP call, not a proto RPC:
`control-plane/internal/tenantclient/flow.go:227-229` PUTs to `/envelopes/{lease_id}`, and the mailbox
route is `control-plane/internal/mailbox/mailbox.go:399`.

**Key handling today.**

- The tenant seed is a raw 32-byte file. `tenantctl` reads it with `os.ReadFile` (`main.go:154-157`).
  It does not check the file mode, does not decrypt anything and does not take a passphrase. The
  `--wallet` flag is at `:86`.
- The file is created outside the CLI. `deployments/scripts/fund-dev-providers.sh:44-47` says the dev
  seed is generated at `deployments/local/tenant/tenant.key` from `/dev/urandom` with mode 0600. I read
  that comment; I did not run the script.
- The Agent's identity key uses the same idiom: `write_private_key` creates the file with mode `0o600`
  and `create_new` (`provider-agent/crates/agent-core/src/identity.rs:52-63`), again with no encryption.
- `tenantclient` uses Ed25519 only. Its header says Sr25519 is future work (`client.go:49-52`).

**Chain reads are trusted to the RPC endpoint.** `FinalizedHead` and `GenesisHash` are plain JSON-RPC
calls (`client.go:209-217`). The tenant's `--chain` flag (`main.go:87`) is the only source for finalized
state, the lease, the consumer and the provider's encryption key. ADR-044 §1 forbids trusting an RPC
endpoint's word for finality.

**Spec encoding differs from ADR-045 §2.** ADR-045 §2 describes a `WorkloadSpec` protobuf message in
`shared.proto`. No such message exists: `grep` finds neither `WorkloadSpec` nor `SpecEnvelope` under
`protocol/proto`. The code commits to `spec_bytes = salt(32) ‖ proto3-encoded DeployRequest`
(`control-plane/internal/tenantclient/spec.go:92-112`, and the header of `tenantctl/main.go:6`).

**Generated code and SDKs.** `protocol/buf.gen.yaml` has two plugins, both Go
(`buf.build/protocolbuffers/go` and `buf.build/grpc/go`, output `generated/go`). Rust bindings come from
the build. No TypeScript or Python generator is configured, and no SDK directory exists. CLAUDE.md says
the protocol CI job runs `git diff --exit-code -- protocol/generated`.

**Terraform.** The repository has no Terraform code. The word appears only in ADR-031 and ADR-035, as
the existing OpenStack-provider route.

**Related ADRs.**

- *ADR-051 (tenant secrets and key management, Proposed, merged on `main` as #359).* I read the copy on
  `main` (`docs/adr/051-tenant-secrets-and-key-management.md`). The remote branch
  `claude/adr-051-tenant-secrets` no longer exists on `origin`; a `git ls-remote` returned no such head.
  ADR-051 defines the tenant secrets root, a per-version data key and the secret delivery over
  mailboxes. It puts secret values only at the tenant and in the running Agent. It also lists "a seed
  file, a recovery phrase, or both?" as an open question for tenant root backup (its §open questions).
- *ADR-053 (tenant observability, Proposed).* I read `origin/claude/adr-053-tenant-observability`
  (`docs/adr/053-tenant-observability.md`). It covers logs, metrics and alarms, and says no tenant log
  path exists today. Logs and alarms in the CLI depend on it.

## Decision

### 1. Three deliverables, one rule

The tenant tooling has three parts. All three are client-side programs that run on the tenant's machine.

| Deliverable | Scope in v1 | Depends on |
|---|---|---|
| **`openinfra` CLI** | `account`, `submit`, `status`, `stop`, `put-envelope` | ADR-045 (accepted), ADR-044 (accepted) |
| **SDKs** (Go, then TypeScript, then Python) | The same operations as the CLI, as libraries | the CLI's stable surface; generation rules in §6 |
| **Terraform provider** | `openinfra_workload` (schedule, seal, deliver, stop) | the Go SDK; `openinfra_secret` waits for ADR-051; any volume waits for a storage ADR (§7) |

**The rule.** Each tool signs with the tenant's own key and sends its signed requests directly to the
chain and to mailboxes named by the tenant. A Portal (ADR-043 §1) may be used for convenience reads
only, and its answers are checked against chain state. No tool signs for a Portal, and no tool holds
an origin, a credential or a state of record on any OpenInfra server. This is the Control-Plane-kill
test (ADR-043 §2): the tools must complete rows K2, K4, K5 and K9 for a tenant with the Control Plane
stopped.

**Custodial mode is explicit and not the default.** A `--portal <url>` mode that calls `SubmitWorkload`
may be added later. It must be labelled custodial in the output and the help text, as ADR-045 §1
requires for the existing custodial path. It is never selected automatically and never used for a
secret. No stage of this ADR adds it.

### 2. Verb mapping

| CLI verb | What it does | Existing code | Kill-test row |
|---|---|---|---|
| `openinfra account --wallet F` | prints the tenant's account (the seed's public key) | `tenantctl account`, `client.go:187-194` | K2 |
| `openinfra submit …` | signs `schedule_workload`, waits for the finalized decision, seals, PUTs | `tenantctl submit`, `flow.go:96` | K2, K4 |
| `openinfra status <lease>` | reads `ScheduledLeases` and `Leases` at finalized state | `client.go:468`, `:527` | K9 |
| `openinfra stop <lease>` | signs `request_completion` | the extrinsic exists (`lease/src/lib.rs:454`); no client code yet | K5 |
| `openinfra put-envelope …` | signs and PUTs an already-sealed envelope (used for test rows) | `tenantctl put-envelope` | K4 test |
| `openinfra logs`, `openinfra alarm` | deferred | ADR-053 | K9 |
| `openinfra secret …` | deferred | ADR-051 | K2 |
| `openinfra escrow …` | deferred | ADR-029 has no tenant command yet | K7 |

The issue's "escrow" and "secrets" verbs are listed so that nothing is silently dropped. Neither is in
v1.

### 3. Keys: where they live, how they are stored, what may be printed

**3.1 Stage A (testnet and dev).** The tenant seed stays a raw 32-byte Ed25519 file, as in
`tenantctl`. This is acceptable only on a local or testnet chain, for the reasons ADR-051's Context
records: nothing in the chain or in a shared replica depends on the file being hard to read, and the
dev seed is generated with mode 0600. Two changes are required even at this stage:

- The CLI **refuses** a seed file whose mode has any group or other bit set. Today `main.go:154-157`
  does not check. The error names the path and the mode, not the content.
- The CLI reads the seed into a buffer it zeroes when the process ends. Go cannot guarantee this for
  copies made by the runtime, so the claim is limited to the CLI's own buffers.

**3.2 Before any public network.** The seed must be stored encrypted. The recommendation (Open question
2) is a passphrase-protected keystore: a key derived with a memory-hard KDF, and AES-256-GCM over the
seed, with the KDF parameters stored beside the ciphertext. Hardware wallets and OS keychains are
follow-ups. Tenant root backup (ADR-051's open question) is decided with that keystore. Loss of the key
without a prior rotation is unrecoverable (ADR-012 §4); the CLI prints that sentence once, on first
creation.

**3.3 Signatures after stage 1.** ADR-050 §1 requires every long-lived identity, and the tenant is named
in its list, to use a composite Ed25519 + ML-DSA signature, with the parameter set ML-DSA-65 by default.
ADR-050 §3 moves off-chain signatures first. For this tool that means:

- the envelope signature for `PutEnvelope` (ADR-045 Amendment 1) moves to the composite. Today
  `control-plane/internal/envelopesig/envelopesig.go:27` accepts only Ed25519 (`0`) and Sr25519 (`1`),
  and `Sign` at `:100` is Ed25519 only. The mailbox verifier (`Verify` at `:115`) must accept the
  composite under ADR-050's dual-accept rule;
- ADR-050 §4 moves on-chain signatures to the composite at stage 2. ADR-049 §4 gives every role an
  on-chain old-to-new key link, authorized by the old key. ADR-049 §4 defers the tenant's identity to
  ADR-045 and does not spell out the tenant rotation mechanics (which leases and escrow follow the link). That is a gap to settle before stage F, not a decision this ADR makes. The CLI gains a `rotate`
  verb once it is settled.

No NIST curve appears in any step (ADR-048). The composite's ML-DSA part is a lattice scheme, allowed
by ADR-050.

**3.4 Printing and logging.** The rules for the CLI's output are:

- The seed, any derived private key and any plaintext spec are never printed, logged or written to a
  file the tool creates. This holds for errors too: an error names a path and a field, never a value.
- The spec salt is printed once, on first use, because a retry needs it (`main.go:179`, and the retry
  note at `:34-39`). It is a blinding value, not a key. The CLI must not write it to a log file.
- The sealed envelope printed under `--no-deliver` (`main.go:245`) is ciphertext and may be printed.
- **Secret values never come from argv.** `--salt-hex` is on argv today (`main.go:100`). Argv is
  visible in the process list and in shell history. The same goes for any future secret. Secrets come
  from a file descriptor, from stdin, or from the keystore. A test checks that no argv-carried flag is
  documented as a secret input.

**3.5 Who may hold what.** Keys stay on the tenant's machine. The tenant's wallet key is never sent to
a Portal, a mailbox, a chain or a Terraform backend. The tenant secrets root, when ADR-051 is accepted,
is also held only by the tenant.

### 4. Chain reads: the RPC endpoint is not a trust root

Today `tenantctl` trusts `--chain` for every read it acts on (§ Context). That is a Control Plane
authority moved to whoever runs the endpoint, and it is the failure ADR-044 §1 rules out. The
consequence is concrete: an RPC that returns a different encryption key for provider P would make the
tenant seal the spec to a key the attacker holds.

The decision is staged:

- **Stage A.** The CLI accepts only a loopback endpoint or an endpoint the tenant names with
  `--trust-rpc <url>`. Any other endpoint is refused by default. With `--trust-rpc`, every run prints a
  line naming the endpoint and "not verified against finalized headers". The flag never becomes a
  default.
- **Stage B.** Finalized reads go through the embedded light client that ADR-044 §1 specifies for the
  Agent, with GRANDPA finality verification. The CLI must reach the same `Leases`, `ScheduledLeases` and
  `EncryptionKeys` values through the light client. The licence question in Open question 3 applies
  first: ADR-044's licence amendment covers smoldot in `provider-agent` only.
- The encryption key a tenant seals to is read from finalized storage only, never from a copy the
  tenant was handed.

### 5. Proto and wire compatibility

**The v1 CLI needs no new proto message.** Its inputs are the chain extrinsics and storage already on
`main`, the mailbox's HTTP surface, and the spec bytes of `spec.go`. Nothing crosses the proto boundary.
The consumer analysis is therefore: no `.proto` file changes in stage A or B.

**The spec message is a decision the implementation must make, not the CLI.** ADR-045 §2 names a
`WorkloadSpec` message, and the code commits to `salt ‖ DeployRequest`. Either ADR-045 §2 is amended to
match the code, or the code moves to a `WorkloadSpec` message. The second option changes the commitment
bytes and therefore needs an amendment with consumer analysis for `DeployRequest` (the Agent's
`specdelivery.rs` and the `tenantclient` golden fixtures). This ADR takes no position beyond requiring
that the SDKs follow whichever is chosen.

**SDK generation rules.**

- Protobuf-derived types for TypeScript and Python come from `make proto`, run from `protocol/`, with new
  plugin entries added to `protocol/buf.gen.yaml`. The output is committed under `protocol/generated/`,
  and the CI check that runs `git diff --exit-code -- protocol/generated` must cover the new languages.
- Chain call encoding is the harder case. `EncodeScheduleWorkloadCall` writes the pallet index and call
  index by hand (`client.go:312-318`). A TypeScript or Python SDK must not copy that by hand. Call codecs
  are generated from the runtime metadata, and a drift test in each language compares its output with
  the Go encoder on fixed vectors, the way `control-plane/internal/tenantclient/drift_test.go` pins the
  spec version today.
- `buf breaking` runs on every change to `protocol/proto`, per AGENTS.md. Any change is additive.

### 6. SDK languages and order

Go ships first. `tenantclient` is already Go, but it lives under `control-plane/internal/`, which Go
does not allow other modules to import. Moving the client to a public package is part of stage D.
TypeScript second and Python third (Open question 6).

### 7. Terraform provider

The provider is a separate deliverable with its own release. It is a Go program built on the same SDK
as the CLI. It does not import Control Plane packages beyond the tenant client.

**Resources and data sources (v1).**

- `openinfra_workload`: one lease per resource instance. Create runs `submit`. Delete runs `stop`
  (`request_completion`). Read runs `status`. The workload id is a UUID (`tenantclient.ValidateWorkloadID`,
  `spec.go:84-90`).
- `openinfra_lease` (data source): reads finalized lease state.
- `openinfra_provider` (data source): reads a provider's published key and status.

**What is not in v1.** `openinfra_volume` needs a storage ADR before it can exist. AGENTS.md prohibits
decentralized storage until the ADR-021 follow-up is accepted, and #58 and #59 still need that ADR. The
acceptance criterion "its volume" therefore cannot be met by this ADR. `openinfra_secret` waits for
ADR-051. A "multi-replica" service is N lease resources, one per replica (Open question 7). The DSL of
#63 is not designed here.

**Where state lives.** The Terraform state file is written where the tenant's configuration says: the
local working directory by default, or a backend the tenant chooses. The provider never stores state on
an OpenInfra server, because that would be a Portal holding tenant data, which ADR-043 §1 forbids.

**What state may contain.** The state may hold the lease id, the workload id, the `spec_hash`, the
provider's account (a public key), mailbox locators and timestamps. It must not hold:

- the seed, any derived private key, or the spec plaintext;
- the spec salt. Terraform state is plaintext. The salt is kept out of state by deriving it as
  `HKDF-SHA256(tenant key, "openinfra-spec-salt-v1" ‖ workload_id)`, so that a retry reproduces the same
  bytes from the key alone. This changes ADR-045 §2's "32-byte random salt" to a key-derived value. The
  change needs the owner's acceptance and an amendment to ADR-045 (Open question 4);
- any value the tenant marks secret. For these, the provider uses Terraform's write-only arguments, which
  are not stored in state. The minimum Terraform version that supports them must be checked before this
  is built. The provider stores only a reference (a secret version id, from ADR-051) in state. Each
  secret attribute is also marked sensitive.

**Preventing a secret from reaching state.** Three guards, each with a test:

1. The schema has no attribute of a secret type that is stored. A schema test fails if any attribute
   named like a secret is not write-only or not sensitive.
2. After every apply in the acceptance suite, the state file is scanned for a canary secret planted in
   the test's input. The test fails if the canary is found.
3. `terraform plan` output is scanned for the same canary, because plan output is also written to disk.

**Provider signing.** The public Terraform registry requires GPG-signed checksums. The signing key must
be Ed25519 (ADR-048 forbids NIST curves for any key). Whether the provider is published to the public
registry is Open question 9.

### 8. Staged rollout and rollback (ADR-012 §7)

| Stage | Scope | Gate | Rollback |
|---|---|---|---|
| **A** (testnet) | `openinfra` with `account`, `submit`, `status`, `stop`, `put-envelope`; loopback RPC or `--trust-rpc`; dev seeds with 0600 check | E2E: a tenant with the Control Plane stopped completes K2, K4, K5 and K9 | Pin the previous `tenantctl` build; no chain or mailbox change is needed |
| **B** | Light-client reads (ADR-044 §1); encrypted keystore (§3.2) | licence decision (Open question 3); keystore design reviewed | `--trust-rpc` returns as the explicit fallback; old unencrypted seeds still readable with a warning |
| **C** | Composite envelope signature (ADR-050 stage 1); mailbox dual-accept | ADR-050 stage 1 toolchain (Go ≥ 1.27 for `crypto/mldsa`, per ADR-050 Context) | Verifiers keep accepting Ed25519; the CLI stops issuing composite |
| **D** | Go SDK public; TypeScript and Python generated and tested in CI | `buf breaking` clean; drift tests pass in each language | Pin the previous SDK version |
| **E** | Terraform provider alpha: `openinfra_workload`, `openinfra_lease`, `openinfra_provider`; no volume | canary scan (§7) passes; no Control Plane call in the apply path | Provider version pin; state written by a newer provider must stay readable by the older one (Terraform schema versioning), and the schema version is bumped on any change |
| **F** | Public network | ADR-046 fees accepted, ADR-049 §4 tenant rotation, ADR-050 stage 2 composite accounts | Public-network launch is the one step with no fast rollback; it waits for its gates |

Every stage leaves the earlier path working. The tools never change chain state beyond what the tenant
signs, so rolling back a tool release cannot strand a lease.

## Threat model

New exposure beyond ADR-043 §2 and ADR-045's threat model:

| Threat | Effect | Mitigation |
|---|---|---|
| Malicious or lying RPC endpoint (Stage A, or a compromised node in Stage B) | Tenant seals the spec to an attacker's provider key; wrong lease or provider shown | Stage A refuses non-loopback endpoints unless `--trust-rpc`; Stage B uses the light client (ADR-044 §1). A test with a forged finalized head is refused |
| Seed file read by another local user | Tenant's account and future leases taken over | Mode check (§3.1); encrypted keystore (§3.2) |
| Seed in argv, shell history or process list | Key or salt exposure | Secrets never from argv (§3.4); `--salt-hex` remains, documented as a retry value, not a secret |
| Phishing through a Portal: the Portal shows one request and asks the wallet to sign another | Tenant signs an unintended workload | The CLI prints the decoded call, the spec hash, the provider and the lease terms before signing; a Portal never signs; the tenant can always use the CLI directly |
| Terraform state or plan output holds a secret | Secret disclosed on disk, in backups or in CI logs | Write-only arguments; sensitive marking; canary scans of state and plan (§7) |
| Terraform state shared with a team by copying the file | Lease ids and provider accounts disclosed; no secret | Public data only, by design (§7); the state file must not be treated as a secret store |
| Malicious mailbox | Withheld or corrupted envelope | As ADR-045's threat model: decryption or hash check fails; withholding is covered by timeout |
| Compromised SDK or CLI release (supply chain) | Keys exfiltrated from every tenant that upgrades | Reproducible builds; release artifacts signed with Ed25519 (or the composite at stage C); SDK packages published from CI only; pinned dependencies |
| Typosquatted SDK package | Wrong code runs with the tenant's key | Published under the project's registry scopes only; documented install paths |
| Replay of a signed extrinsic | Duplicate workload or stop | Substrate nonce and era (`client.go:356`, `:372`); the spec commitment is idempotent (ADR-038 §2) |
| Stolen tenant seed | Attacker submits or stops the tenant's workloads | Non-custodial by design (ADR-012 §4); key rotation per ADR-049 §4 once it lands |
| Provider reads a spec it runs | Spec and any secret disclosed to the provider | Unchanged from ADR-045 and ADR-051; closed only by Stage 4 TEEs (ADR-022, #60) |

## Tests required

A future implementation must pass each of these before it ships.

1. **No Control Plane in the path.** With the Control Plane stopped and its gRPC port unreachable,
   `submit`, `status` and `stop` complete on a testnet. The test runs the CLI inside a network namespace
   that refuses the Control Plane's address. This is K2, K4, K5 and K9.
2. **The tenant-signed path never calls `SubmitWorkload`.** A dependency test runs `go list -deps` on the
   CLI and fails if the ControlPlaneService client package is in the graph.
3. **Seed mode check.** A seed file with mode 0640, 0644 or 0666 is refused. A 0600 file is accepted.
   The error names the path and the mode, not the content.
4. **No secret in output.** Run every verb with a canary seed and a canary salt, capture stdout, stderr
   and any file the tool creates, and fail if either canary appears outside the one permitted print of
   the salt. The same test covers error paths: malformed flags, a refused mailbox, a missing lease.
5. **No secret from argv.** A test fails if any flag whose help text says "secret" is accepted from argv
   rather than a file descriptor or stdin.
6. **RPC trust.** A non-loopback `--chain` without `--trust-rpc` is refused. With `--trust-rpc`, the
   warning line is printed on every run. At Stage B, a fake RPC returning a forged finalized head, or a
   different encryption key for provider P, is refused.
7. **Cross-language vectors.** The Go, TypeScript and Python SDKs produce identical spec bytes, spec
   hashes, call encodings and envelope signatures on fixed vectors, including the ADR-045 Amendment 1
   message.
8. **Generated code in sync.** The CI diff check covers `protocol/generated/go`, the TypeScript output and
   the Python output. A stale generated file fails CI.
9. **Wire compatibility.** `buf breaking` passes against `main` on every change under `protocol/proto`.
10. **Terraform canary.** Create, update and destroy a `openinfra_workload` with a canary in every secret
    input. The state file and the plan output contain no canary. The schema test fails if a secret-named
    attribute is neither write-only nor sensitive.
11. **Terraform state compatibility.** A state written by the previous provider version is read and
    planned without changes by the new one.
12. **Composite signature (stage C).** A composite envelope signature verifies; one with the ML-DSA part
    stripped does not; one with only the ML-DSA part does not (ADR-050 §1's composite tests).
13. **Retry idempotency.** Submitting the same spec twice (same key, same workload id) yields the same
    `spec_hash` and the same decision; a changed byte is refused.
14. **Erasure after rotation.** After the provider rotates its encryption key, an envelope sealed to the
    old key no longer opens with the Agent's key material (ADR-045 §6).

## Out of scope

- **Any new database or storage layer.** A local cache of lease data, a CLI-side index or a Terraform
  backend hosted by OpenInfra needs its own ADR under ADR-012 §6 before it exists. This ADR adds none.
- **Decentralized volumes and object storage.** `openinfra_volume` and any volume or backup feature
  (#58, #59) wait for a storage ADR. AGENTS.md's prohibition on decentralized storage applies until then.
- **Logs, metrics and alarms.** ADR-053 (Proposed) owns them.
- **Secret management.** ADR-051 (Proposed) owns it. This ADR only forbids argv secrets and lists the
  secret verb as deferred.
- **Escrow commands and billing.** ADR-029 and ADR-030 own the mechanism. Pricing is in Open question 8.
- **The DSL of #63.** Terraform integration is designed here; the DSL is not.
- **Hardware wallets, passkeys and OS keychains** as key stores (§3.2 follow-ups).
- **Implementation of ML-DSA.** ADR-050 stage 1 owns the library choice and the toolchain bump.
- **A GUI or web console.**
- **OpenStack API clients.** ADR-031 owns the Portal-side OpenStack path.

## Consequences

- The tenant gains a tool that works with the Control Plane stopped, which is the K2, K4, K5 and K9
  part of the kill test. The tool reads the chain through a trusted RPC only in Stage A, and that is
  labelled.
- `tenantctl` becomes the implementation of `openinfra`'s submit path. Its name and its flags can be
  kept as an alias until Stage D. Whether it becomes a new `cmd/openinfra` binary in the existing
  `control-plane` Go module is Open question 1.
- The SDK work moves `tenantclient` to a public package. That is a boundary change inside one module,
  so it is named here and reviewed as part of stage D. It does not move a responsibility between
  components.
- The spec encoding question (§5) must be settled before stage D. Until then, the SDKs would copy a
  format that ADR-045 describes differently.
- The Terraform provider cannot honour the issue's volume criterion until a storage ADR is accepted.
  This ADR says so instead of approximating it.
- Public-network tenant tooling waits for ADR-046 and ADR-049 §4. That matches ADR-045 §7, which blocks
  tenant-signed submission on a public network until fees are decided.
- Tenant key loss stays unrecoverable. Documentation for the "five minutes" guide must say so on the
  first page, as ADR-012 §4 requires.

## Open questions for the accepting reviewer

1. **Binary and module.** Should the CLI be a new `cmd/openinfra` in the existing `control-plane` Go
   module, or a separate module that imports only the tenant client? **Recommendation:** keep it in the
   existing module for Stage A, with `tenantctl` as an alias. Move it to its own module at Stage D, when
   the SDK's public package exists. A separate module now would duplicate `blockchainbridge` code.
2. **Key store before any public network.** Passphrase keystore, OS keychain, or hardware? **Recommendation:**
   a passphrase keystore (memory-hard KDF, AES-256-GCM, parameters stored beside the ciphertext), with
   hardware and keychains as later additions. It needs no new dependency class and works on every OS.
3. **Light-client licence for the CLI.** ADR-044's licence amendment permits smoldot only in an unmodified
   `provider-agent`. Linking it into a distributed CLI is a new distribution, and the owner must decide it
   before Stage B. **Recommendation:** decide explicitly before Stage B. If refused, the CLI uses the
   tenant's own node over loopback, which is trust in the tenant's own machine and is acceptable.
4. **Salt derivation.** Keep ADR-045's random salt and store it, or derive it from the tenant key and the
   workload id? **Recommendation:** derive it (§7). It keeps the salt out of Terraform state and out of
   every log, and retries work from the key alone. It requires amending ADR-045 §2.
5. **Terraform state location.** Local file by default, tenant-chosen backend, or an OpenInfra-hosted
   backend? **Recommendation:** local or tenant-chosen only. A hosted backend would be a Portal holding
   tenant data, which ADR-043 §1 forbids.
6. **SDK order.** **Recommendation:** Go (exists, and the CLI is Go), then TypeScript (browser-side wallet
   signing and dashboards), then Python (tenant scripting and data work). Confirm the order before Stage D.
7. **Multi-replica service in Terraform.** One lease per replica, or a scheduler-level replica count?
   **Recommendation:** one lease per replica for v1. It needs no scheduler change and no proto change. A
   replica count in `pallet-scheduling` is a later ADR.
8. **Pricing.** Should the CLI or SDK set or display an OpenInfra price? **Recommendation:** no. The CLI
   shows the fee quote from the chain once ADR-046 lands, and the provider market sets the price under
   ADR-029 and ADR-030. The product decides any default price; this ADR does not.
9. **Public Terraform registry.** Publish there, or only through a private mirror? **Recommendation:**
   publish after Stage E, with an Ed25519 GPG key for the checksums. Publishing requires the signing
   key to be ready and reviewed first.
10. **Portal reads.** May the CLI read from a Portal for listings? **Recommendation:** yes, for listings
    only. Every value the tenant acts on is re-read from chain state before signing.
11. **Spec message.** Amend ADR-045 §2 to match the `salt ‖ DeployRequest` encoding, or move the code to
    the `WorkloadSpec` message? **Recommendation:** amend ADR-045 §2 to match the code. The code is
    tested, and changing the commitment bytes now would invalidate existing vectors for no security gain.

## Verification

This is a documentation change. No build, test or `make` target was run, because none applies to a
Markdown file. Nothing in this document claims a test result.

**Documents read in full or in the relevant sections:**

- `AGENTS.md`, `CLAUDE.md`, `docs/adr/012` (§1–§7), `docs/adr/043` (§1–§8), `docs/adr/045` (§1–§7, Amendment
  1), `docs/adr/044` (§1–§8, Amendment 1, licence amendment), `docs/adr/046` (Status and Context),
  `docs/adr/048` (§1–§3), `docs/adr/049` (§4 and the section list), `docs/adr/050` (§1–§7), and
  `docs/adr/051` (on `main`, merged as #359; the branch `claude/adr-051-tenant-secrets` is gone from
  `origin`).
- `docs/adr/053` from `origin/claude/adr-053-tenant-observability` (the branch exists).
- Issue #346, read with `gh api repos/flo2517/openinfra/issues/346`.
- `docs/adr/046` was read for its Status and Context only, as the style reference.

**Source checked, with the file and line where each claim is made:**

- `control-plane/cmd/tenantctl/main.go`: usage and header `:1-39`; subcommands `:68-83`; `--wallet` `:86`;
  `--chain` `:87`; `--salt-hex` `:100`; seed read `:154-157`; salt print `:179`; client construction
  `:187`; `--no-deliver` envelope print `:241-246`; `account` `:255-264`; `put-envelope` `:289-303`.
- `control-plane/internal/tenantclient/client.go`: Ed25519-only note `:49-52`; `NewClient` `:155-167`;
  `AccountFromSeed` `:187-194`; `FinalizedHead` and `GenesisHash` `:209-217`; `EncodeScheduleWorkloadCall`
  `:312-318`; nonce and era `:356`, `:372`; `SignAndSubmit` `:404-416`; `SignEnvelope` `:432`;
  `ScheduledWorkload` `:468`; `Lease` `:527`; `EncryptionKey` `:552`.
- `control-plane/internal/tenantclient/flow.go`: `Submit` `:96`; `PutEnvelope` `:227-229`.
- `control-plane/internal/tenantclient/spec.go`: `ValidateWorkloadID` `:84-90`; `BuildSpecBytes` `:96-112`.
- `control-plane/internal/tenantclient/drift_test.go`: header `:1-10`.
- `control-plane/internal/envelopesig/envelopesig.go`: header `:1-8`; scheme tags `:27`; `Sign` `:100`;
  `Verify` `:115`.
- `control-plane/internal/mailbox/mailbox.go:399`: `/envelopes/` route.
- `control-plane/internal/workloadapi/service.go`: `SubmitWorkload` `:180-181`; `Workload` construction
  `:203-216`; `requireOwner` `:341-347`.
- `control-plane/internal/userauth/userauth.go:1-3`: bearer-key description.
- `control-plane/cmd/workloadctl/main.go`: `OPENINFRA_API_KEY` `:79-81`; `CONTROL_PLANE_GRPC_ADDR` `:132-134`.
- `protocol/proto/openinfra/controlplane/v1/control_plane.proto:35-37`: `SubmitWorkload` RPC.
- `protocol/buf.gen.yaml`: the two Go plugins.
- Searches: `WorkloadSpec` and `SpecEnvelope` absent from `protocol/proto`; `schedule_workload`,
  `request_completion` and `set_encryption_key` present in `blockchain/pallets/*/src/lib.rs`
  (`scheduling:959`, `lease:454`, `provider-registry:711`); no Terraform code in the repository.
- `provider-agent/crates/agent-core/src/identity.rs:52-63`: `write_private_key`, mode `0o600`.
- `deployments/scripts/fund-dev-providers.sh:44-47`: a comment that the dev seed is generated at mode 0600.
  The script's behaviour was not run.

**Facts not verified, stated as such:**

- The minimum Terraform version that supports write-only arguments. The design needs it; I did not
  check the Terraform release notes.
- Whether the Terraform public registry's GPG requirement accepts Ed25519 keys in every verification
  path. The statement in §7 is the design requirement, not a checked fact.
- Whether `smoldot` can be used from a CLI binary without its own licence consequences beyond those ADR-044
  records. That is Open question 3.
- The exact ML-DSA library and the Go version for `crypto/mldsa`. ADR-050 says the first Go release is not
  yet confirmed.
- The contents of `deployments/local/tenant/` at runtime. The seed is described by a script comment only.
- Whether `schedule_workload` accepts several workloads for one tenant under one account without a per-
  account limit beyond ADR-046 §4. ADR-046 proposes `MaxPendingPerConsumer = 16`, and I did not check the
  pallet's constant.

**Diff check.** `git diff --stat` must show only `docs/adr/062-cli-sdk-terraform.md`. See the commit step.
