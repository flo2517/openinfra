# tests/e2e — Suite Guidelines

This directory is a matrix of independent E2E suites (issue #17) driven against
the real Compose stack (`deployments/docker-compose.yml`) -- real Postgres,
real Redis, a real Substrate dev chain, a real Control Plane, real Provider
Agents, real Docker containers. No suite here mocks a dependency; if a
dependency is unavailable the suite fails loudly (`require_stack_up` in
`lib/common.sh`), it never falls back to a stub.

## Layout

- `lib/common.sh` -- sourced, never executed. Shared fixtures/cleanup/wait
  helpers every suite uses: the cleanup stack (`register_cleanup`,
  `run_cleanups`, trapped on `EXIT`), Postgres/Redis helpers (`psql_exec`,
  `redis_exec`), `wait_until`/`wait_service_healthy` polling helpers, lazy
  shared binary builds (`ensure_shared_binaries` -- builds `agent-cli`,
  `workloadctl`, `controlplane-admin`, `controlplane` into `$E2E_BIN_DIR`
  the first time a suite actually calls it, not automatically at source
  time; `30-migrations-rollback.sh` never calls it, which is exactly what
  keeps that suite's CI job Postgres-only with zero Rust/Go build cost --
  see `run.sh`'s own comment on how it decides whether to pre-build once
  for the suites it's about to run), and fixture builders
  (`start_provider_agent`, `start_extra_controlplane_worker` -- the latter
  takes an optional 4th `database_url_override` argument,
  `20-chaos-injection.sh`'s torn-connection scenario's only use of it).
- `suites/NN-name.sh` -- one independent, self-contained suite per file,
  numbered for a stable run order (`run.sh` with no arguments runs them in
  filename order). Each suite:
  - sources `lib/common.sh` first thing, after resolving its own
    `E2E_REPO_ROOT`;
  - calls `require_stack_up` for the Compose services it needs;
  - registers every cleanup step (`register_cleanup`) at the moment a
    resource is known to exist, not batched at the end -- a suite that
    fails halfway through still cleans up what it already created;
  - never touches another suite's fixtures; suite ordering matters only for
    total wall-clock time, not correctness (each suite tears down fully via
    its own `trap ... EXIT` before the next one starts, since `run.sh` runs
    them as separate `bash` processes in sequence, not in parallel);
  - is bounded by `run.sh`'s per-suite `timeout` wrapper (default 1800s,
    override with `E2E_SUITE_TIMEOUT_SECONDS`) on top of its own internal
    polling timeouts. A suite still alive 5 minutes after the limit is killed.
    `99-mesh.sh` also gives each of its steps a limit, and on any exit copies
    what the Agents, the machines and the mailbox logged into `E2E_LOG_DIR`.
- `run.sh` -- the dispatcher. `make e2e` calls this with no arguments (every
  suite, in order, stopping at the first failure). Run a subset for local
  iteration: `tests/e2e/run.sh 00-happy-path` or
  `tests/e2e/run.sh 00-happy-path 30-migrations-rollback`.

## Suites

| Suite | Covers |
|---|---|
| `00-happy-path.sh` | The full target lifecycle: Join -> ACTIVE -> offer -> lease -> deploy -> observe -> stop -> reward, dashboard RBAC/tenant isolation, and a stop-replay idempotence check. |
| `10-multi-provider-concurrency.sh` | Three extra Provider Agents (plus the always-on Compose one) and two extra `controlplane` worker containers sharing one Postgres/Redis/chain, driving six workloads submitted concurrently; asserts no duplicate lease_id/container_id and that real containers back every RUNNING row, and that a stop gives each place back on its Agent, by the Agent's own heartbeat (issue #152). When `COMPOSE_PROFILES=multi-node` (PR #135) is detected running, two of the three extra agents are the real containerized `provider-agent-2`/`provider-agent-3` services instead of another host process, and with the full three-validator committee also up it additionally proves `pallet-network-validator`'s `MinQuorum=3` closing a real round -- both fall back to the original all-host-process behavior, and skip the quorum check, when that profile isn't enabled (issue #139). |
| `20-chaos-injection.sh` | Seven chaos scenarios against the real stack: control-plane restart, a CP<->Agent network partition, Redis loss, PostgreSQL recovery (clean `docker compose stop`/`start`), a Postgres *torn* connection (`reset_peer` TCP RST via the opt-in `chaos`-profile toxiproxy proxy -- issue #139, a genuinely different failure mode than the clean-stop recovery scenario), an Agent timeout (process killed mid-deploy), and a chain delay (blockchain-node paused). Each restores the stack before the next scenario runs. The Agent timeout scenario needs PR #1296: before it, an Agent that came back while a try was scheduled ended the workload. |
| `30-migrations-rollback.sh` | `control-plane/migrations/ROLLBACK.md` is complete (a section per migration file) and correct: forward-apply -> rollback -> forward-apply again reaches the same schema, against a disposable scratch database. Postgres-only (calls neither `ensure_shared_binaries` nor anything Substrate/Provider-Agent-shaped), so it's the one suite wired into CI (`.github/workflows/ci.yml`'s `e2e-migrations` job, issue #139) -- see "What is out of scope here, and why" below for the other suites' CI status. |
| `40-content-addressed-frontend.sh` | ADR-037/issue #35 against the real stack: a fixed release tree actually pinned via the self-hosted `ipfs` (kubo) Compose service and actually served back byte-for-byte by its gateway; `control-plane/cmd/frontendrelease`'s keygen/manifest/sign/verify/publish chain producing a real signed release row; `GET /.well-known/openinfra-frontend` serving that exact release; and the dashboard's CORS/origin-allowlist honoring the just-published release's `allowed_login_origins` while rejecting an unrelated origin -- ADR-037 §11(a)/(b)/(d). §11(c) (a third-party public mirror gateway) and §11(e) (a real browser's CSP `<meta>` enforcement) are out of this suite's reach (external network egress and a real browser engine respectively) and are named, not silently skipped, in the suite's own header comment. |
| `71-rotated-key-payment.sh` | ADR-049 Amendment 6, payment: suite 70 with `E2E_SUITE70_ROTATE_KEY=1`. An Agent rotates its key, then deploys a tenant's workload and is charged for it above zero by a partial statement, and its closing statement ends the escrow, both signed by its new key. Its encryption key changes too (ADR-045 test 9): a spec sealed to the old key before the rotation, and one sealed to the new key after it, both deploy. The 30 minutes before a charge reaches the provider's balance are not waited for. Needs the full stack, about 15 minutes. |
| `75-multi-portal.sh` | ADR-064 §8 slice 4 (issue #34): two Control Plane replicas on one PostgreSQL. Part 1: the singleton gate gives each loop to exactly one replica, and SIGKILL of the holder hands it to the survivor with one handover (ADR-064 tests 1-2). Part 2: a Byzantine DeployRequest for a finalized lease is refused by a verify-mode Agent, and a replay of the valid request starts nothing new (tests 7-8). Partition, Agent endpoint failover, rolling upgrade and a third Portal are not covered. Not in CI; needs the full Compose stack. |
| `95-object-storage.sh` | ADR-068 slices 1-3, Amendment 1 and ADR-074 (issue #58): three joined Agents with their storage node on, driven by `tenantctl object`: three copies and identical bytes back, audit and repair of a lost and of a damaged copy, the loopback S3 gateway, read and 2-of-3 write with one node stopped, an unlisted storage key refused, a read under a tenant's read grant (Amendment 1, on a lease of one node's Agent) and its refusal when expired, from another key or for another object, and no grant past the lease's end, the grant's refusal once the lease is ended early, an object stored on the three nodes under a write grant (Amendment 2, signed by the test), refused for another stream, another lease, an expired grant and another caller, then listed and removed by name (the nodes run `chain_mode=verify`), `rm` leaves no blob; with the Control Plane stopped, a bucket published on chain (ADR-074), recovered into an empty index, a stale index refused, then unpublished. Not in CI; needs the full Compose stack. |
| `88-key-rotation.sh` | ADR-049 Amendment 6 on a live chain: a fresh validator rotates its key, its new key's evidence counts in a closed round, and it asks to exit with it; a provider rotates twice (the second time through `Keys.act_as`). The account stays the same in both. Needs the full stack, about 20 minutes. Run it last: it leaves one more registered provider and an exiting validator on the stack. |
| `89-endpoint-records-kill.sh` | ADR-043 §2 K6 and the ADR-013 endpoint record, with the Control Plane stopped: a fresh Agent joins, publishes its signed address to two standalone mailboxes named by the chain spec's published list (each with its own CA), three validators read the same list, find it there and challenge it, every dimension closes a round with three submissions and a full pass, and the reputation vector carries it. A second provider that publishes nothing is scored 0 by all three, then goes back to a full pass once it publishes. The stack's own Agent, which publishes nothing either, is left at reputation 0: run it last. Rewards need a settled lease (suite 90). Needs `E2E_SUITE_TIMEOUT_SECONDS=5400`. |
| `99-mesh.sh` | ADR-065, kill test K8: two pull-mode Agents, each with a Docker engine and network namespace of its own (docker:dind containers joined only by an isolated link), and two workloads of one tenant in one mesh network (`tenantctl mesh`), with the real mesh helper and kernel WireGuard. They reach each other with the Control Plane stopped, never in clear; a member that leaves, a lease that ends, a stopped Agent and `mesh.enabled` off cut the path. Needs the WireGuard kernel module and a Docker engine on the host; starts privileged containers, so outside GitHub Actions it refuses without `E2E_MESH_PRIVILEGED=1`; on-chain scheduling on. A lying mailbox, a private address without the development switch and a stopped chain are refused or drop every peer. Suite 90 runs rows 1 to 3 (`E2E_MESH_ROWS=k8`) as its K8 row when on-chain scheduling is on, and reports SKIPPED otherwise. Its first passing CI run took 2522 s (42 min) of the workflow's 60 min limit, above `run.sh`'s default of 30 min (`E2E_SUITE_TIMEOUT_SECONDS`). |
| `104-stop-notice.sh` | ADR-039 Amendment 5 (issue #796): the tenant is told of a planned stop before it happens. A pull-mode Agent with its signed log on; `observe` reads the exported log while the container still runs. Row 1: a short lease reaches the end of its term, and its `LEASE_END` notice names the lease's own end block before that block; the signed STOPPED entry (`LEASE_ENDED`, Amendment 7) follows it and `observe` verifies it. Row 2: a small escrow is used up, and `ESCROW_EXHAUSTED` comes before the stop and before the signed STOPPED entry (`PROVIDER_STATEMENT`). About 15 minutes. |
| `105-storage-commitments.sh` | ADR-080 (issue #58): three joined Agents with their storage node on and five validators on the host. A tenant stores an object and commits two nodes to it: both accept, the deposits are held, and each counts passed rounds; the node that then loses its copy gets failed rounds and no bond moves; `uncommit` returns the commitment deposits and dates the history deposit; `object claim` returns it once due. Needs a stack built with `fast-challenges` (`make dev-clean`, then `make dev-up COMPOSE_EXTRA="-f deployments/docker-compose.fast-challenges.yml"`) and `host.docker.internal` resolving on the host; skips cleanly otherwise. About half an hour. In CI through the manual workflow only, alone on its stack (the fast node is built when it is asked for), and not in its default groups: run it before a runtime change to the storage pallet (`blockchain/pallets/storage`). |
| `111-usage-metering.sh` | ADR-078 and ADR-029 on the running stack: a real workload on a pull-mode Agent, its CPU time and working set read from Docker by the suite and compared with what the Control Plane records at three readings, each taken by restarting the Control Plane. Also: nothing recorded with collection off, nothing counted twice or lost across restarts, nothing after a stop or for a workload that never ran, no network billed without reserved bandwidth (reported NOT PROVEN when the Agent measures none), no invoice line with no billing date; then with a date set for the test, nothing begun before it is billed and each later line is its statement at the price. It recreates the Compose Control Plane with collection on and puts the default back. Needs the full stack, about 10 minutes. In CI through the manual workflow only, and not in its default groups. |
| `113-two-portals.sh` | ADR-064 Amendment 2: one Agent serving two independent Portals, the Compose Control Plane and a second one with its own database, certificate authority, name and chain account. A workload of each runs; neither reads, stops or bills the other's, nor deletes its volume; each holds only its own heartbeat entries and signed events. Certificates are renewed with each. While one answers late (a stopped TCP proxy), the other gets heartbeats, events and a renewal. A restart with events waiting, and a key rotation after which both accept the Agent again. It recreates the Compose Control Plane with a short certificate lifetime and puts the default back. Needs the full stack, about 15 minutes. In CI through the manual workflow only, and not in its default groups. |
| `118-agent-joins-again.sh` | ADR-027 and ADR-045 Amendment 9: a provider that has rotated its key comes back by itself, with its workload running all along. Row 1: it was off for longer than its certificate's life, so it joins again and gets a new certificate. Row 2: the Control Plane can't read the chain for more than 5 minutes, so it accepts no heartbeat and no join, and accepts the same certificate again once it can. Row 3: the operator has asked for the bond back, so the automatic join stops and sends nothing to the chain. It recreates the Compose Control Plane behind a proxy to the node and puts the default back. Needs the full stack, about 25 minutes. In CI through the manual workflow only, and not in its default groups. |

Not a suite: `finality-recovery.sh` rehearses `docs/blockchain/finality-recovery.md` on a chain of its own, with no
Compose stack: finality is stopped by destroying two of three voter keys, then recovered with the emergency
runtime, and full nodes that joined before, during and after the stall must follow. `run.sh` does not start it; its
header says how to.

## What is out of scope here, and why

- **A real multi-node consensus partition.** The dev chain is a single-node
  Aura+GRANDPA authority (ADR-009) -- there is no second validator to
  partition away from. `20-chaos-injection.sh`'s network-partition scenario
  covers the Control-Plane<->Agent link instead, which is the partition this
  system actually has today.
- **Torn/mid-write Redis failures.** Issue #139 added a genuinely torn
  (not clean-stop) Postgres scenario via toxiproxy
  (`scenario_postgres_torn_connection` in `20-chaos-injection.sh` --
  Postgres was picked first because it's the authoritative off-chain store
  every orchestrator write actually goes through, per AGENTS.md; Redis is
  only a reconstructible cache, per `scenario_redis_loss` above). A
  Redis-equivalent torn-connection scenario through the same toxiproxy
  mechanism is a real, tracked follow-up, not silently dropped.
- **Provider Agent capacity leaked by `docker rm -f`-only cleanup.** Found
  while determinism-testing `scenario_postgres_torn_connection`: this
  suite's (and `10-multi-provider-concurrency.sh`'s) `register_cleanup
  "docker rm -f $container_id ..."` pattern force-removes the container
  without ever telling the Agent, so `OPENINFRA_AGENT_MAX_WORKLOADS`
  (default 8) never releases that workload's slot -- repeated runs against
  the same long-lived provider silently exhaust it. Fixed only for
  `scenario_postgres_torn_connection`'s own two workloads
  (`stop_and_release_capacity` in `20-chaos-injection.sh`, which issues a
  real `workloadctl stop` first); the pre-existing scenarios and suite 10
  still have the leak. See issue #152.
- **CI, beyond `30-migrations-rollback.sh`.** `.github/workflows/ci.yml`'s
  `e2e-migrations` job (issue #139) runs that one suite for real on every
  push/PR -- it is the only suite in this directory with no Substrate/
  Provider-Agent dependency (Postgres only, brought up the same way this
  suite itself does: `docker compose up` against the real `postgres`
  service, not a bare connection string -- see that job's own comments for
  why it can't reuse the `control-plane` CI job's native `services:`
  postgres container the same way). The other suites still need the
  full Compose stack, including a from-source Substrate node build
  (`blockchain`'s own CI job budgets 60 minutes for that alone), multiple
  concurrent long-lived processes, and real container restarts/network
  manipulation -- none of which fits a shared, time-boxed CI runner without
  a meaningfully larger investment (a dedicated self-hosted runner or
  pre-baked images) that issue #139 judged out of scope for now. `make e2e`
  (this directory) remains the intended entry point for the full matrix;
  wiring more of it into CI is tracked as a further follow-up.
- **True idempotent-replay of `SubmitWorkload` at the E2E layer.**
  `workloadctl submit` always mints a fresh `request_id`/`workload_id`, so
  replaying the *exact same* request through the CLI isn't reachable from
  these suites. That idempotence (a repeated `request_id` returns the
  original workload rather than creating a second one) is unit-tested
  directly against the repository in
  `control-plane/internal/workloadapi/service_test.go`
  (`TestSubmitIsDurableAndIdempotent`). What these suites verify instead is
  idempotence *under real concurrency and real restarts* -- duplicate
  claims, duplicate leases, duplicate containers -- which a unit test
  cannot exercise.

## Gaps found -- and fixed -- while writing these suites

Three Provider Agent bugs, each confirmed live against the real Compose
stack and now fixed + unit-tested in this same change:

- `agent-executor`'s `stop()` stopped a container but never removed it
  (`provider-agent/crates/agent-executor/src/lib.rs`) -- every stopped
  workload leaked its container on the provider host forever.
- `agent-executor`'s `get_status()` returned a hard error for a workload
  record that exists but has no container yet, or whose container `stop()`
  had already removed -- both cases now report a clean `STATE_DEPLOYING`/
  `STATE_COMPLETED` instead. Before this fix, `internal/orchestrator/
  worker.go`'s reconcile-before-retry guard treated that error as "unknown,
  check again" and never re-attempted `Deploy`, so **any** transient
  failure on a workload's first deploy attempt permanently stranded it --
  this was the single biggest source of flakiness found this session.
- `BollardEngine::connect()` used `Docker::connect_with_local_defaults()`
  unconditionally, which silently ignores a `tcp://` `DOCKER_HOST` and
  falls back to a local unix socket path that does not exist in the
  Compose provider-agent container -- the always-on, default single-
  provider `make dev-up` stack could never actually deploy a workload
  through `docker-socket-proxy`. Now routes to `connect_with_http_defaults()`
  for a `tcp://`/`http://` `DOCKER_HOST`.

Two bugs in this suite matrix's own shared library, found while chasing
what first looked like environmental flakiness but wasn't:

- `register_cleanup` calls made inside `start_provider_agent`/
  `start_extra_controlplane_worker` were silently lost. Both are called as
  `"$(function ...)"` (command substitution), which runs the function body
  in a subshell -- an in-memory `_cleanup_stack` array populated inside
  that subshell vanishes when the subshell exits. Confirmed live: every
  suite run was leaking its disposable Provider Agent host processes and
  provider registrations, even on a full pass. `register_cleanup`/
  `run_cleanups` are now backed by a file (`_cleanup_log`), whose writes
  are visible across the subshell boundary the instant they happen.
- The cleanup replay loop was then found to be *truncating itself*:
  `while read ... done < <(tac "$_cleanup_log")` hands its process-
  substitution stdin to every command the loop body runs, and `docker
  compose exec` (used by `psql_exec`/`redis_exec`, most cleanup steps)
  reads from that same inherited stdin -- confirmed live, cleanup was
  processing only the last 2 of 10 registered steps, always stopping right
  after the first `psql_exec` call. Fixed by slurping the log into an
  array with `mapfile` first, then iterating a plain `for` loop.
- The same subshell issue affected `agent_client_tls_env`'s `export`s:
  `start_provider_agent` was the only call site that ever set the
  *absolute* mTLS cert paths, and it did so inside its own command-
  substitution subshell -- so `workloadctl`/`controlplane-admin` calls
  made later at a suite's own top level (every submission in
  `10-multi-provider-concurrency.sh`) kept using `.env`'s *relative*
  paths and failed outright unless the current directory happened to be
  `control-plane/`. Fixed by applying the absolute override once,
  unconditionally, at `lib/common.sh`'s own top level (never inside a
  subshell), so every suite gets it automatically.

An Agent whose workloads must reach `RUNNING` needs a chain mode: only the
provider's own Agent activates its lease (ADR-045 Amendment 2), and
`start_provider_agent` starts it in `chain_mode: off` unless the suite sets
`E2E_AGENT_CHAIN_MODE=verify`. In `off` the workload stays `DEPLOYING` with
`LEASE_NOT_ACTIVE`. An extra Control Plane worker that must deploy runs on the
stack's network (`start_compose_controlplane_worker`), where the Agents' names
resolve.

**Still open** (Go-side, more invasive, deliberately not fixed here -- see
the follow-up issue filed alongside this suite matrix): both
`internal/orchestrator/worker.go`'s workload retry (`RetryLater`) and
`internal/resourcemarket/reconciler.go`'s offer-withdrawal retry have no
maximum attempt count or backoff -- a workload whose Agent has permanently
died, or a provider that has permanently vanished, retries every 5s/30s
forever rather than ever reaching a terminal state. `20-chaos-injection.sh`'s
`scenario_agent_timeout` asserts the safe property this system does
guarantee today (never falsely reports `RUNNING`, recovers cleanly once the
Agent comes back) rather than "reaches FAILED", which is still false.
Confirmed live: enough accumulated retry traffic from repeated E2E runs
that each left an orphaned provider behind produced a `1014: Priority is
too low` transaction pool collision that needed a Control Plane restart to
clear -- see the note below on cleaning that up if you hit it locally.

## A real characteristic of this stack worth knowing before you debug flakiness

Every on-chain write the Control Plane makes -- provider registration,
lease creation/completion, resource-market offer announce/withdraw, and
(once `COMPOSE_PROFILES=multi-node` is enabled) Network Validator
registration -- signs with the **same** bridge account
(`SUBSTRATE_SIGNER_KEY_FILE`), on a strictly sequential nonce. A single
provider join is normally fast, but a *second* join in the same run (as
`start_provider_agent` does in `00-happy-path.sh` and
`10-multi-provider-concurrency.sh`) can end up queued behind other pending
extrinsics long enough to exceed `agent-cli`'s own hardcoded 30s
`CompleteJoin` client deadline (`provider-agent/crates/agent-cli/src/
main.rs`) -- a wrapper `timeout` in these suites cannot extend that,
only retries can. `lib/common.sh`'s `agent_join_with_retry` retries up to
5 times with a short pause between attempts for exactly this reason; if
you add a new call site that joins a provider, route it through that
helper rather than calling `agent-cli join` directly.

If you are iterating on these suites locally and see repeated join
timeouts or `Priority is too low` errors, check for orphaned providers
first (`SELECT provider_id, registered_at FROM providers;` against the
Compose Postgres) -- a provider whose join extrinsic landed on-chain after
its test process already gave up and exited (the client-side timeout does
not mean the registration failed, only that the client stopped waiting for
it) leaks a row that never gets this suite matrix's own cleanup, and each
one is a permanent, unbounded retry loop per the gaps above. Delete stale
rows (cascading through `provider_chain_registrations`,
`provider_join_completions`, `provider_join_challenges`, then `providers`,
in that order) and restart `control-plane` to clear its in-memory offer-
withdrawal tracking before retrying.

## Writing a new suite

- Copy the shape of an existing suite, not a blank file: source
  `lib/common.sh` the same way, use `register_cleanup` for every resource,
  use `wait_until`/`wait_service_healthy` instead of a bare `sleep` loop.
- Call `ensure_shared_binaries` right after sourcing `lib/common.sh` if (and
  only if) the suite actually uses `$E2E_BIN_DIR` (`agent-cli`,
  `workloadctl`, `controlplane-admin`, `controlplane`) -- it is lazy, not
  automatic, specifically so a suite with no Rust/Go build dependency (like
  `30-migrations-rollback.sh`) doesn't have to pay for one. `run.sh`
  figures out on its own whether to pre-build once for the suites it's
  about to run (it greps for the call), so there is nothing else to wire up
  on that side.
- Never pass a shell *function* into `wait_until` (or anything else) through
  `bash -c "..."` -- a `bash -c` subshell does not inherit this shell's
  functions (`agent-cli`, `curl`, `grep`, and other external commands are
  fine; `heartbeat_ttl_positive`, `workload_state_is`, etc. are not).
  `wait_until` takes a real argv, so call the function directly:
  `wait_until 30 2 "description" my_function "$arg"`.
- Fixtures must contain synthetic credentials only (this directory's parent
  `tests/AGENTS.md` rule applies here too) and every unique resource name
  should derive from `unique_suffix`/`$E2E_RUN_ID` so two runs (or two
  suites) never collide.
- Query Postgres directly for assertions (`psql_exec`) rather than trusting
  a CLI's stdout formatting alone -- Postgres is the authoritative
  off-chain state (`AGENTS.md`), Redis and CLI output are not.
- Never write a fixture-building function whose only side effects
  (`register_cleanup`, `export`) are meant to reach the caller, then call
  it as `result="$(my_function ...)"`. Command substitution runs the
  function in a subshell; `register_cleanup` is safe to call this way
  (file-backed, see above), but a plain `export FOO=bar` made inside that
  subshell never reaches the parent shell. If a fixture builder needs to
  export something the *caller* will use afterward, either export it at
  the caller's own top level (as `lib/common.sh` now does for the mTLS
  client env, unconditionally, at file-scope) or have the function itself
  do everything that needs that export before returning, rather than
  relying on it leaking out.
