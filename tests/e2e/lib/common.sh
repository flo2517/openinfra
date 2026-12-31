#!/usr/bin/env bash
# Shared fixtures, cleanup, and wait helpers for every tests/e2e/suites/*.sh
# script. Sourced, never executed directly -- every suite starts with:
#
#   repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
#   export E2E_REPO_ROOT="$repo_root"
#   # shellcheck source=tests/e2e/lib/common.sh
#   . "$repo_root/tests/e2e/lib/common.sh"
#
# Design constraints this file exists to enforce uniformly, per
# tests/AGENTS.md ("isolate fixtures, enforce timeouts, and clean all
# resources automatically"):
#   - every resource a suite creates gets a run-unique name/suffix, so two
#     suites (or two runs of the same suite) never collide;
#   - every cleanup is registered the moment the resource is known to
#     exist, not written once at the bottom of the script -- a failure
#     halfway through must not skip cleanup for what was already created;
#   - cleanup runs on EXIT regardless of pass/fail (set -e + trap), in
#     reverse registration order, and never lets one failed cleanup step
#     abort the rest.
set -euo pipefail

if [[ -z "${E2E_REPO_ROOT:-}" ]]; then
  echo "common.sh: E2E_REPO_ROOT must be set by the sourcing script" >&2
  exit 1
fi
repo_root="$E2E_REPO_ROOT"

compose=(docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml")

set -a
# shellcheck disable=SC1091
. "$repo_root/.env"
set +a

# Some suites serve their images from a registry on this machine, which an Agent refuses by default.
export OPENINFRA_AGENT_PRIVATE_REGISTRIES=127.0.0.1

# run_id: unique per invocation of the *dispatcher* (run.sh exports it so
# every suite in one `make e2e` run shares it and their resource names
# don't collide with a concurrent or previous run); a suite invoked
# standalone falls back to generating its own.
run_id="${E2E_RUN_ID:-$(date +%s)-$$}"
export E2E_RUN_ID="$run_id"

suite_name="$(basename "${BASH_SOURCE[1]:-suite}" .sh)"

# e2e_port <ENV_NAME> <base_port> -- a host port: the explicit environment value
# when set, else base + OPENINFRA_PORT_OFFSET (default 0, the stack's own
# defaults). One offset moves every host port the suites and dev stack use.
e2e_port() { local value="${!1:-}"; echo "${value:-$(( $2 + ${OPENINFRA_PORT_OFFSET:-0} ))}"; }

log() {
  # stderr, not stdout: the start_* helpers are called as $(...) and return
  # their provider id on stdout, so a progress line on stdout would be
  # captured into the id (issue-free regression seen on #430's suite 60).
  printf '[%s] %s\n' "$suite_name" "$*" >&2
}

fail() {
  printf '[%s] FAIL: %s\n' "$suite_name" "$*" >&2
  exit 1
}

# --- cleanup stack -------------------------------------------------------
# Bash has no closures, so each registration is a literal command string
# eval'd at cleanup time -- callers must single-quote anything that should
# be expanded lazily (e.g. 'rm -rf "$some_dir"' with $some_dir set by the
# time cleanup runs, not at registration time) and double-quote/expand
# anything that must be captured now.
#
# Backed by a file, not an in-memory array: `provider_id="$(start_provider_
# agent ...)"` (lib.sh's own fixture builders, called this way from every
# suite) runs the whole function in a command-substitution *subshell* --
# any register_cleanup call made inside it would append to a copy of an
# in-memory array that vanishes when the subshell exits, silently losing
# that cleanup. Confirmed live: this was a real, present bug (every
# start_provider_agent/start_extra_controlplane_worker cleanup was being
# dropped this way) until this file-based rewrite. A plain file's writes
# are visible to the parent shell the instant the subshell's `>>` returns,
# with no such gap.
_cleanup_log="$(mktemp)"

register_cleanup() {
  echo "$1" >>"$_cleanup_log"
}

# --- failure diagnostics -------------------------------------------------
# Saved before any cleanup step deletes state, and before the group runner's
# restore step recreates containers: a recreate wipes a container's docker
# logs. Found in run 51457314532 (suite 00): the Control Plane and Agent logs
# of the failing stop were already gone when CI read them, and the workload
# row was deleted by cleanup. Written to $E2E_LOG_DIR (the CI workflow sets it
# and uploads it), in a directory named for the suite.
_diag_work_logs="$(mktemp)"

remember_work_log() {
  echo "$1" >>"$_diag_work_logs"
}

save_failure_diagnostics() {
  local rc="$1"
  local dir="${E2E_LOG_DIR:-${RUNNER_TEMP:-/tmp}/e2e-logs}/${suite_name:-suite}-failure"
  mkdir -p "$dir" 2>/dev/null || return 0
  log "failure diagnostics (exit $rc) saved to $dir"
  local c f
  while read -r c; do
    [[ -n "$c" ]] || continue
    docker logs --timestamps "$c" >"$dir/container-$c.log" 2>&1 || true
  done < <(docker ps -a --format '{{.Names}}' 2>/dev/null \
    | grep -E 'control-plane|provider-agent|networkvalidator|blockchain-node' || true)
  while read -r f; do
    [[ -n "$f" && -f "$f" ]] && cp "$f" "$dir/process-$(basename "$(dirname "$f")")-$(basename "$f")" 2>/dev/null || true
  done <"$_diag_work_logs"
  psql_exec "SELECT workload_id, state, provider_id, lease_id, attempt_count, error_code, last_error, next_attempt_at, updated_at FROM workloads ORDER BY updated_at DESC LIMIT 20" \
    >"$dir/workloads.log" 2>&1 || true
}

run_cleanups() {
  # First line on purpose: the EXIT trap sees the suite's exit status here.
  local rc=$?
  if [[ "$rc" -ne 0 ]]; then
    save_failure_diagnostics "$rc" || true
  fi
  local cmd
  # mapfile slurps every line up front, not `while read ... done < <(tac
  # ...)`: a cleanup command that itself reads stdin (docker compose exec
  # -T still leaves stdin connected, only TTY allocation is disabled) would
  # otherwise silently steal input from the loop's own process
  # substitution and truncate it after whichever line that command
  # happened to run on -- confirmed live, exactly this way: cleanup was
  # observed processing only the last 2 of 10 registered entries, always
  # stopping right after the first `psql_exec` (docker compose exec)
  # call consumed the rest of the pipe.
  local -a cmds=()
  if [[ -s "$_cleanup_log" ]]; then
    mapfile -t cmds < <(tac "$_cleanup_log")
  fi
  if [[ "${#cmds[@]}" -gt 0 ]]; then
    for cmd in "${cmds[@]}"; do
      [[ -z "$cmd" ]] && continue
      log "cleanup: $cmd"
      eval "$cmd" </dev/null || log "cleanup step failed (continuing): $cmd"
    done
  fi
  rm -f "$_cleanup_log" 2>/dev/null || true
}

trap run_cleanups EXIT

# --- compose/db/redis helpers ---------------------------------------------

psql_exec() {
  # psql_exec <sql>  -- runs against the compose Postgres as POSTGRES_USER/DB.
  "${compose[@]}" exec -T postgres sh -c \
    "psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -v ON_ERROR_STOP=1 -tA -c \"$1\""
}

psql_exec_db() {
  # psql_exec_db <database> <sql> -- same, against an explicit database
  # name rather than $POSTGRES_DB (used by the migrations-rollback suite's
  # scratch database).
  local db="$1" sql="$2"
  "${compose[@]}" exec -T postgres sh -c \
    "psql -U \"\$POSTGRES_USER\" -d \"$db\" -v ON_ERROR_STOP=1 -tA -c \"$sql\""
}

redis_exec() {
  "${compose[@]}" exec -T redis redis-cli "$@"
}

service_container_id() {
  "${compose[@]}" ps -q "$1" 2>/dev/null
}

# control_plane_env <name> -- the value of an environment variable in the
# Control Plane container that is actually running, empty when it is not set.
control_plane_env() {
  docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$(service_container_id control-plane)" \
    | sed -n "s/^$1=//p" | tr -d '[:space:]'
}

# compose_agent_mode -- the chain mode the Compose Agent runs in (off, verify or
# pull), from its own log since it last started; fails when the log does not say.
# The config file is not the answer: the running process read it once, at start.
compose_agent_mode() {
  local cid agent_log
  cid="$(service_container_id provider-agent)" && [[ -n "$cid" ]] || return 1
  agent_log="$(docker logs --since "$(docker inspect --format '{{.State.StartedAt}}' "$cid")" "$cid" 2>&1)"
  if grep -q "chain_mode = pull: the finalized-chain watch loop" <<<"$agent_log"; then
    echo pull
  elif grep -q "with chain_mode off the Agent" <<<"$agent_log"; then
    echo off
  elif grep -q "chain_mode = verify|pull: the auto-bond loop" <<<"$agent_log"; then
    echo verify
  else
    return 1
  fi
}

# wait_service_healthy <service> [timeout_s] -- polls Docker's own health
# status for a service with a healthcheck (deployments/docker-compose.yml
# defines one for every service these suites touch), falling back to
# "container is running" for one that doesn't.
wait_service_healthy() {
  local svc="$1" timeout_s="${2:-60}" waited=0 cid status
  while (( waited < timeout_s )); do
    cid="$(service_container_id "$svc")"
    if [[ -n "$cid" ]]; then
      status="$(docker inspect --format='{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null || true)"
      [[ "$status" == "healthy" || "$status" == "running" ]] && return 0
    fi
    sleep 3
    waited=$((waited + 3))
  done
  return 1
}

require_stack_up() {
  local svc
  for svc in "$@"; do
    "${compose[@]}" ps --status running --services | grep -qx "$svc" \
      || fail "$svc is not running -- run 'make dev-up' first"
  done
}

# wait_until <timeout_s> <interval_s> <description> -- <command...>
# Retries <command...> (a full argv, not a string -- avoids an eval) until
# it exits 0 or the timeout elapses. Every polling loop in these suites
# goes through this helper so no suite hand-rolls its own retry/sleep and
# silently forgets a bound.
wait_until() {
  local timeout_s="$1" interval_s="$2" description="$3"
  shift 3
  local waited=0
  while (( waited < timeout_s )); do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep "$interval_s"
    waited=$((waited + interval_s))
  done
  log "timed out after ${timeout_s}s waiting for: $description"
  return 1
}

# wait_until_reporting <timeout_s> <interval_s> <description> [--fatal <code>] -- <command...>
# wait_until for a chain-side read whose failure has a cause waiting does not
# fix (chainverify offer). On timeout it logs the last exit code and the last
# 20 lines of the command's output. With --fatal <code>, an exit with that code
# ends the wait at once (chainverify's exit 3: a value that does not decode).
# Use it only for commands that print no secret. Key-handling calls stay on
# wait_until, which stays silent.
wait_until_reporting() {
  local timeout_s="$1" interval_s="$2" description="$3"
  shift 3
  local fatal=""
  if [[ "${1:-}" == "--fatal" ]]; then
    fatal="$2"
    shift 2
  fi
  [[ "${1:-}" == "--" ]] && shift
  local waited=0 rc=0 out
  out="$(mktemp)"
  while (( waited < timeout_s )); do
    rc=0
    "$@" >"$out" 2>&1 || rc=$?
    if (( rc == 0 )); then
      rm -f "$out"
      return 0
    fi
    if [[ -n "$fatal" && "$rc" == "$fatal" ]]; then
      log "stopped at once, not retried: $description (exit $rc: waiting does not fix it)"
      tail -n 20 "$out" | sed 's/^/  | /' >&2
      rm -f "$out"
      return 1
    fi
    sleep "$interval_s"
    waited=$((waited + interval_s))
  done
  log "timed out after ${timeout_s}s waiting for: $description (last exit $rc)"
  tail -n 20 "$out" | sed 's/^/  | /' >&2
  rm -f "$out"
  return 1
}

unique_suffix() {
  # Short, filesystem/SQL-identifier-safe, unique within one run_id.
  printf '%s-%s' "$run_id" "$RANDOM"
}

# log_grep <file> <grep-args...> -- grep an Agent's start log with ANSI colour
# codes removed. The tracing logger colours structured field names, so
# `lease_id=N` in the raw file is `\e[..mlease_id\e[..m=N`: a plain grep for
# `lease_id=` never matches. Plain message text is unaffected.
log_grep() {
  local file="$1"
  shift
  sed -e 's/\x1b\[[0-9;]*m//g' "$file" | grep "$@"
}

heartbeat_ttl_positive() {
  # heartbeat_ttl_positive <provider_id> -- exit 0 iff Redis has a live
  # (TTL > 0) heartbeat cache entry for the provider. Argv form so it
  # plugs directly into wait_until without an inner eval/bash -c (a
  # `bash -c` there would run in a fresh process that never inherited
  # this shell's functions in the first place).
  local provider_id="$1" ttl
  ttl="$(redis_exec PTTL "openinfra:heartbeat:$provider_id" 2>/dev/null | tr -d '\r')"
  [[ "$ttl" =~ ^[0-9]+$ ]] && (( ttl > 0 ))
}

heartbeat_ttl_expired() {
  ! heartbeat_ttl_positive "$1"
}

# workload_state <workload_id> -- the authoritative Postgres state string
# for a workload (never trust a cached/derived value -- AGENTS.md).
workload_state() {
  psql_exec "SELECT state FROM workloads WHERE workload_id='$1';" | tr -d '[:space:]'
}

workload_state_is() {
  [[ "$(workload_state "$1")" == "$2" ]]
}

# agent_active_workloads <provider_id> -- the ids of the workloads that hold a
# place on this provider's Agent, by the Agent's own record: what it counts
# against its maximum. Read from its last heartbeat, so up to 15 s old. Fails
# when there is no heartbeat. Needs ensure_chainverify_tool.
agent_active_workloads() {
  # redis-cli ends the value with a newline that is not part of it.
  redis_exec --raw HGET "openinfra:heartbeat:$1" payload | head -c -1 \
    | "$E2E_BIN_DIR/chainverify" agent-active --provider "$1"
}

# release_workload <api_key> <wid> -- the cleanup for a workload a suite
# submitted. It asks the Control Plane to stop the workload, the same path a
# tenant takes (`workloadctl stop`), so the Provider Agent sees the stop and
# releases the capacity it reserved (agent-core's local state). It waits up to
# 30 s for STOPPED or FAILED, and only then removes the container, as a
# fallback for a stop that never landed. Removing the container first, as the
# bare `docker rm -f` cleanups did, left the Agent's capacity reserved
# (issue #152). Best-effort and bounded: a cleanup never fails a suite.
release_workload() {
  local api_key="$1" wid="$2" waited=0 state="" container_id=""
  OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" stop "$wid" >/dev/null 2>&1 || true
  while (( waited < 30 )); do
    state="$(workload_state "$wid" 2>/dev/null || true)"
    case "$state" in
      ""|STOPPED|FAILED) break ;;
    esac
    sleep 3
    waited=$((waited + 3))
  done
  if [[ -n "$state" && "$state" != STOPPED && "$state" != FAILED ]]; then
    log "release_workload: $wid did not reach STOPPED or FAILED within 30s (last state: $state); removing its container as a fallback"
  fi
  container_id="$(psql_exec "SELECT container_id FROM workloads WHERE workload_id='$wid';" 2>/dev/null | tr -d '[:space:]' || true)"
  if [[ -n "$container_id" ]]; then
    docker rm -f "$container_id" >/dev/null 2>&1 || true
  fi
  return 0
}

workload_state_is_not() {
  [[ "$(workload_state "$1")" != "$2" ]]
}

# --- shared binaries -------------------------------------------------------

# agent_disk_settings -- an Agent started here keeps a small disk floor and a small largest pull, so a CI runner
# or a small disk does not refuse every pull. The values are the defaults of this suite matrix; a caller can set
# them first. Prints one df line, so the log shows the disk just before the Agent starts.
agent_disk_settings() {
  export OPENINFRA_AGENT_DISK_FLOOR="${OPENINFRA_AGENT_DISK_FLOOR:-4294967296}"
  export OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES="${OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES:-5368709120}"
  log "disk before the Agent starts (floor ${OPENINFRA_AGENT_DISK_FLOOR} B, largest pull ${OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES} B): $(df -h / | tail -n 1)"
}

build_shared_binaries() {
  local bin_dir="$1"
  log "building agent-cli, workloadctl, controlplane-admin, controlplane into $bin_dir"
  cargo build --quiet --manifest-path "$repo_root/provider-agent/Cargo.toml" -p agent-cli
  install -m 0755 "$repo_root/provider-agent/target/debug/agent-cli" "$bin_dir/agent-cli"
  go build -C "$repo_root/control-plane" -o "$bin_dir/workloadctl" ./cmd/workloadctl
  go build -C "$repo_root/control-plane" -o "$bin_dir/controlplane-admin" ./cmd/controlplane-admin
  go build -C "$repo_root/control-plane" -o "$bin_dir/controlplane" ./cmd/controlplane
}

# ensure_shared_binaries -- lazy, not automatic at source time. Building
# agent-cli (a full `cargo build`) plus three `go build`s is real, non-free
# cost that a suite with no Provider Agent / Control Plane binary
# dependency (30-migrations-rollback: Postgres and a bash/awk ROLLBACK.md
# parser only) has no reason to pay -- this is exactly the "no Substrate/
# provider-agent dependency, only Postgres" property issue #139's CI-wiring
# item relies on to keep that one suite cheap enough for a shared runner.
# Every suite that actually touches $E2E_BIN_DIR (00/10/20, today) must
# call this itself, right after sourcing this file. Built once by run.sh
# (the dispatcher) into $E2E_BIN_DIR and reused by every suite it spawns
# that needs it (run.sh pre-builds only when at least one requested suite
# calls this, see run.sh); a suite run standalone
# (./suites/00-happy-path.sh) builds its own into a throwaway dir instead
# so it stays runnable in isolation. Idempotent: a second call in the same
# process (or a child that inherited $E2E_BIN_DIR from run.sh) is a no-op.
ensure_shared_binaries() {
  if [[ -z "${E2E_BIN_DIR:-}" ]]; then
    E2E_BIN_DIR="$(mktemp -d)"
    export E2E_BIN_DIR
    register_cleanup "rm -rf \"$E2E_BIN_DIR\""
    build_shared_binaries "$E2E_BIN_DIR"
  fi
}

# ADR-079 §5: the suites' Agents run on hosts whose disk cannot enforce a
# quota, against the local Control Plane.
export OPENINFRA_AGENT_ALLOW_UNENFORCED_DISK_QUOTA_DEV=true

# agent_client_tls_env / agent_server_tls_env echo `export` lines for the
# mTLS identities suites need; sourced with `eval "$(agent_client_tls_env)"`
# rather than duplicated as literal `export FOO=...` blocks in each suite.
agent_client_tls_env() {
  cat <<EOF
export TLS_CERT_FILE="$repo_root/deployments/local/certs/client.crt"
export TLS_KEY_FILE="$repo_root/deployments/local/certs/client.key"
export TLS_CA_FILE="$repo_root/deployments/local/certs/ca.crt"
export TLS_SERVER_NAME=control-plane
EOF
}

agent_server_tls_env() {
  cat <<EOF
export AGENT_TLS_CERT_FILE="$repo_root/deployments/local/certs/agent-server.crt"
export AGENT_TLS_KEY_FILE="$repo_root/deployments/local/certs/agent-server.key"
export OPENINFRA_AGENT_PORTAL_KEYS_FILE="$repo_root/deployments/local/certs/portal-public.hex"
EOF
}

# Applied once, right here, for every suite process -- not just left for
# each suite (or start_provider_agent) to `eval` for itself. `.env`
# itself sets TLS_CERT_FILE et al. as *relative* paths (documented as
# relative to control-plane/, for a developer running agent-cli by hand
# from there); this file's own `set -a; . "$repo_root/.env"; set +a`
# above loads that relative form verbatim. Confirmed live: any call site
# that only ever set the absolute form *inside* a `$(some_function ...)`
# command substitution (start_provider_agent used to be the only place
# that did) never actually fixed it for the rest of the suite -- exports
# made inside a command-substitution subshell do not propagate back to
# the parent shell, so workloadctl/controlplane-admin calls made later at
# the suite's own top level (every submission in
# 10-multi-provider-concurrency.sh, every helper in
# 20-chaos-injection.sh) kept using the stale relative path and failed
# outright ("open ../deployments/local/certs/client.crt: no such file or
# directory") unless the current directory happened to be control-plane/.
# Setting it once here, unconditionally, at this file's own top level
# (never inside a subshell), means every suite gets the correct absolute
# paths from the moment it finishes sourcing this file, with nothing
# further for any suite to remember.
eval "$(agent_client_tls_env)"

# start_provider_agent <work_dir> <listen_port> [storage_section_file]
# -- inits and starts a full
# `agent-cli start` daemon (background heartbeat + live mTLS gRPC server),
# registers its cleanup (kill the process, remove Postgres/Redis rows and
# the temp dir), and leaves $work_dir/start.log for debugging. Echoes the
# joined provider_id on success, returns non-zero on failure (join
# timeout/rejection) -- callers must check the exit code, not just look
# for empty output. The daemon's pid is left in $work_dir/agent.pid. A third
# argument replaces the config's `storage:` section (ADR-068, suite 95).
# agent_join_with_retry <work_dir> -- runs `agent-cli join` from within
# work_dir, retrying up to 5 times (each attempt capped at E2E_JOIN_TIMEOUT, default 150s: a bonded join waits for the bond to finalize) and
# echoing the command's stdout on success. Every caller that runs
# `agent-cli join` in this suite matrix goes through this, not just
# start_provider_agent below: CompleteJoin's client-side gRPC deadline is
# hardcoded at 30s in agent-cli itself (crates/agent-cli/src/main.rs,
# complete_request.set_timeout) -- a wrapper `timeout` longer than that
# changes nothing about when the *client* gives up. Every provider join
# (and every lease, offer-announce, and Network Validator evidence
# submission -- all real, ongoing background traffic once more than one
# provider/validator exists in the stack, PR #135) signs with the same
# bridge account (SUBSTRATE_SIGNER_KEY_FILE), so extrinsics queue
# behind each other on a strictly sequential nonce; *any* join, including
# the first in a run, can see its own finality wait pushed past 30s by
# that queue even though the RPC call itself is healthy -- confirmed live
# while developing this suite matrix, worse than the phenomenon tests/e2e/
# run.sh's pre-restructure comment on this exact call already documented
# for a second provider specifically (that comment predates PR #135's
# Network Validators and market-offer reconciler, both additional,
# continuous sources of contention on the same one nonce). A retried join
# is safe: BeginJoin mints a fresh challenge each time, and CompleteJoin
# against an already-finalized registration is the same idempotent-replay
# path ReportHeartbeat already relies on.
agent_join_with_retry() {
  local work_dir="$1" join_output attempt previous_error="" error_text
  for attempt in 1 2 3 4 5; do
    # stderr is captured too: a failed join names its cause there.
    if join_output="$(cd "$work_dir" && timeout "${E2E_JOIN_TIMEOUT:-150}s" "$E2E_BIN_DIR/agent-cli" join 2>&1)"; then
      echo "$join_output"
      return 0
    fi
    log "agent join attempt $attempt/5 in $work_dir failed or timed out: ${join_output:-<none>}"
    # Two identical failures in a row mean the same error will repeat: stop
    # early, unless the error is one that clears with time (the provider
    # registration is not finalized yet, or a reconciler is still running).
    # Such errors keep all five attempts, so a passing run is not weakened.
    error_text="$(grep -E 'Error|error|failed|refus|precondition' <<<"$join_output" | tail -1)"
    if [[ -n "$error_text" && "$error_text" == "$previous_error" ]] \
       && ! grep -qiE 'not (yet )?finalized|finaliz|pending|in progress|reconcil' <<<"$error_text"; then
      log "agent join: the same error twice in a row; stopping early (not a time-clearing error)"
      return 1
    fi
    previous_error="$error_text"
    # 20s, not a token pause: a client-side timeout here does not mean
    # nothing was submitted -- providerjoin.Service's own EnsureActive
    # can still be finalizing server-side after agent-cli's client gives
    # up (its own CompleteJoin deadline is a hard 30s), leaving the
    # provider row in READY. internal/providerjoin's background
    # Reconciler (main.go: `go reconciler.Run(ctx)`) polls READY/RETRY
    # rows every 15s (DefaultReconcilerConfig) and finishes activating
    # them on its own -- but an *immediate* retry races a fresh
    # CompleteJoin for the same deterministic provider_id against that
    # in-flight reconcile, and the loser gets a genuine Postgres
    # serialization failure (SQLSTATE 40001, confirmed live). Waiting out
    # one full reconciler interval first means the retry's own
    # CompleteJoin usually finds status already ACTIVE and returns
    # immediately, without touching the chain or Postgres's write path a
    # second time at all.
    sleep 20
  done
  return 1
}

# verify_provider_by_governance <provider_account_hex> -- ADR-049 Amendment 3:
# a Registered provider is verified by a validator governance proposal, never by
# the Control Plane (it signs no Sudo call). This runs the dev tool that plays the
# three dev validators (deployments/local/validators/, generated by
# generate-dev-certs.sh and registered + staked + Active on the dev chain by
# deployments/scripts/bootstrap-network-validators.sh, which `make dev-up` runs
# even when only one validator DAEMON container is up): propose
# set_status(Verified), vote to two thirds, wait out the (fast-governance)
# timelock on the finalized head, execute, and read the status back from
# finalized storage. Idempotent: an already Verified/Active provider is a no-op.
# The dev stack's node image is built with the `fast-governance` feature
# (deployments/docker-compose.yml); against a default-governance chain the tool
# fails fast naming it.
verify_provider_by_governance() {
  local account="$1" key
  local key_args=()
  for key in "$repo_root/deployments/local/validators/validator-key.pem" \
             "$repo_root/deployments/local/validators/validator-2-key.pem" \
             "$repo_root/deployments/local/validators/validator-3-key.pem"; do
    [[ -s "$key" ]] || { log "dev validator key $key is missing -- run make dev-up (generate-dev-certs.sh)"; return 1; }
    key_args+=(--validator-key "$key")
  done
  local output
  if ! output="$(SUBSTRATE_RPC_URL="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}" \
      "$E2E_BIN_DIR/controlplane-admin" verify-provider "$account" "${key_args[@]}" 2>&1)"; then
    log "controlplane-admin verify-provider failed for $account: $output"
    return 1
  fi
  grep -q "status = \(Verified\|Active\) (read back from finalized storage" <<<"$output" || {
    log "verify-provider did not report a read-back Verified/Active status for $account: $output"
    return 1
  }
  log "provider $account verified by governance (read back from finalized storage)"
}

# register_and_verify_agent_provider <work_dir> <agent_account_hex> -- the two
# steps the join needs BEFORE it can bond and activate (ADR-049 stage D +
# Amendment 3): the Agent's OWN register_provider (`agent-cli register`, signed
# with its key; needs the funded account and a chain source in config.yaml), then
# the validators' governance verification. Neither is something the Control
# Plane does on a provider's behalf any more; the join that follows only finds a
# Verified provider, bonds with the Agent's own key and activates with its own.
register_and_verify_agent_provider() {
  local work_dir="$1" agent_account="$2" register_output
  if ! register_output="$(cd "$work_dir" && "$E2E_BIN_DIR/agent-cli" register 2>&1)"; then
    log "agent-cli register failed in $work_dir: $register_output"
    return 1
  fi
  verify_provider_by_governance "$agent_account"
}

# withdraw_agent_offer <work_dir> -- a cleanup step: `agent-cli pause` takes a
# suite Agent's offer off the chain. The pallet has no offer expiry, so an offer
# left behind would keep drawing the next suites' leases to a dead Agent.
# Registered before the Agent is launched, so it runs once the Agent is stopped.
# A failure is said, and never fails the suite.
withdraw_agent_offer() {
  local work_dir="$1" output
  [[ -f "$work_dir/config.yaml" ]] || return 0
  # The state folder of a wrapped (root) Agent is root-only, so the pause goes through the same wrapper.
  if output="$(cd "$work_dir" && timeout 180 ${E2E_AGENT_WRAPPER:-} "$E2E_BIN_DIR/agent-cli" pause 2>&1)"; then
    log "the offer of the agent in $work_dir is off the chain"
  else
    log "WARNING: the agent in $work_dir may still have an offer on chain; a later suite's lease can go to it: $(tail -n 3 <<<"$output")"
  fi
}

# set_agent_chain_source <work_dir> <source> -- sets the chain source of an `agent-cli init`'d config.yaml. A join reads
# its own chain in every chain mode, so each Agent a suite joins needs one. Only operator_node is wired here: the dev node
# on loopback, the source every bonded-join suite uses. Fails at once, with the reason, when no source is given or when the
# source is not one this helper knows, and leaves config.yaml unchanged in both cases. chain_mode is not touched.
set_agent_chain_source() {
  local work_dir="$1" source="${2:-}"
  if [[ -z "$source" ]]; then
    log "set_agent_chain_source: no chain source given for $work_dir: a join reads the Agent's own chain in every chain mode, so pass operator_node"
    return 1
  fi
  if [[ "$source" != "operator_node" ]]; then
    log "set_agent_chain_source: unknown chain source '$source' for $work_dir (only operator_node is wired here)"
    return 1
  fi
  local substrate_rpc_url="${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}"
  (
    cd "$work_dir" || exit 1
    sed -i "s/^  source: light_client$/  source: operator_node/" config.yaml
    sed -i "s|^  operator_node_endpoint: ''$|  operator_node_endpoint: '$substrate_rpc_url'|" config.yaml
    grep -q "^  source: operator_node$" config.yaml || { echo "config.yaml: chain source was not flipped" >&2; exit 1; }
    grep -q "^  operator_node_endpoint: '$substrate_rpc_url'$" config.yaml || { echo "config.yaml: operator endpoint was not set" >&2; exit 1; }
  ) || { log "could not point the agent in $work_dir at the dev node"; return 1; }
}

# prepare_agent_for_bonded_join <work_dir> <label> -- points an `agent-cli
# init`'d work dir's chain source at the dev node (operator_node, loopback) and
# funds the Agent's account via the explicit dev script, so the join flow can
# place the self-service bond (ADR-044 Amendment 1 rule 4) and the provider can
# reach ACTIVE -- then registers it with its own key and has the validators verify
# it through governance (ADR-049 Amendment 3). chain_mode is left untouched
# (off). Every sed is verified by a
# grep: a config format drift fails loudly here.
prepare_agent_for_bonded_join() {
  local work_dir="$1" label="$2"
  local substrate_rpc_url="${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}"
  set_agent_chain_source "$work_dir" operator_node || return 1
  local agent_account fund_output
  agent_account="$(cd "$work_dir" && "$E2E_BIN_DIR/agent-cli" account)" || {
    log "agent-cli account failed for $work_dir"
    return 1
  }
  if [[ ! "$agent_account" =~ ^[0-9a-f]{64}$ ]]; then
    log "agent-cli account did not print a 64-hex account: '$agent_account'"
    return 1
  fi
  # Joining costs about 41 units, an order 19, and each partial statement 8 (sdk/vectors/provider-fees.json):
  # suite 108 alone sends more than the script's default float of 100 pays for. 1,000 is what the installation
  # plan gives a first provider.
  if ! fund_output="$(SUBSTRATE_RPC_URL="$substrate_rpc_url" FEE_FLOAT="${E2E_AGENT_FEE_FLOAT:-1000}" \
      "$repo_root/deployments/scripts/fund-dev-providers.sh" "$agent_account:$label" 2>&1)"; then
    log "fund-dev-providers.sh failed for the $label agent in $work_dir: $fund_output"
    return 1
  fi
  grep -q "funded" <<<"$fund_output" || {
    log "the funding script did not report funding: $fund_output"
    return 1
  }
  log "$label agent funded ($agent_account) for a bonded join"
  register_cleanup "withdraw_agent_offer \"$work_dir\""
  # ADR-049 Amendment 3: the Control Plane no longer verifies (or activates) a
  # provider -- register with the Agent's own key, then have the validators
  # verify it through a governance proposal, before the join.
  register_and_verify_agent_provider "$work_dir" "$agent_account" || return 1
}

# write_functions_section <file> <tenant_port>: the config block that turns on
# reserved-lease functions (ADR-061 Stage 1) and the tenant listener, on loopback only,
# with the delivered-function caps set (no static lease in the suite, so the caps are
# required). Used by suite 98 only; nothing else calls it.
write_functions_section() {
  local file="$1" port="$2"
  [[ "$port" =~ ^[0-9]+$ ]] || { log "write_functions_section: the port must be a number"; return 1; }
  cat >"$file" <<YAML
functions:
  enabled: true
  reserved: []
  max_delivered: 4
  max_delivered_memory_mb: 512
tenant_callers:
  enabled: true
tenant_listener:
  enabled: true
  address: 127.0.0.1:${port}
YAML
}

# Appends an extra config section. agent-cli init already writes every top-level block with its
# defaults (functions, tenant_listener, ...), so a top-level key the section writes first drops the
# init block of that name: the Agent never sees the same key twice (serde: "duplicate field").
append_section() {
  local config="$1" section="$2" key
  while IFS= read -r key; do
    awk -v k="$key" '/^[A-Za-z_]/ { skip = ($0 == k ":") } !skip { print }' "$config" >"$config.tmp" \
      && mv "$config.tmp" "$config"
  done < <(grep -E '^[A-Za-z_][A-Za-z0-9_]*:$' "$section" | sed 's/:$//')
  cat "$section" >>"$config"
}

start_provider_agent() {
  agent_disk_settings
  local work_dir="$1" listen_port="$2" storage_section="${3:-}" extra_section="${4:-}"
  mkdir -p "$work_dir"
  if [[ -n "${E2E_AGENT_WRAPPER:-}" ]]; then
    register_cleanup "sudo rm -rf \"$work_dir\""  # root-owned state inside
  else
    register_cleanup "rm -rf \"$work_dir\""
  fi
  (
    cd "$work_dir"
    "$E2E_BIN_DIR/agent-cli" init --chain-mode off >/dev/null
    sed -i "s/^  listen_address: .*/  listen_address: 0.0.0.0:${listen_port}/" config.yaml
    sed -i "s#^  advertised_endpoint: ''#  advertised_endpoint: https://host.docker.internal:${listen_port}#" config.yaml
  )

  if [[ -n "$storage_section" ]]; then
    # `storage:` is the last section agent-cli writes.
    sed -i '/^storage:/,$d' "$work_dir/config.yaml"
    cat "$storage_section" >>"$work_dir/config.yaml"
    grep -q "^  enabled: true$" "$work_dir/config.yaml" || { log "the storage section was not written"; return 1; }
  fi

  # Optional extra top-level config (suite 98's functions and loopback tenant listener).
  # Appended before the join; empty by default, so no other suite changes.
  if [[ -n "$extra_section" ]]; then
    append_section "$work_dir/config.yaml" "$extra_section"
  fi

  # ADR-036 §1 / ADR-049: becoming ACTIVE needs the provider's own bond, which
  # only the Agent's own key can place -- so even this chain_mode=off suite agent
  # needs a chain source for the join flow's bond step, and funding to pay for
  # it (ADR-044 Amendment 1 rule 5: the Control Plane never funds a provider).
  # Same recipe as suite 80: the operator-node source on loopback (no
  # light-client sync for a one-shot bond) plus the explicit dev funding script.
  # chain_mode stays `off` unless the suite sets E2E_AGENT_CHAIN_MODE (below): the
  # daemon then builds no chain connection. Without this the
  # join ends on the bond precondition forever (bonded stake 0) -- the break
  # these suites have had since the bond gate (#303) made unbonded joins
  # impossible.
  prepare_agent_for_bonded_join "$work_dir" "e2e-agent" || return 1
  # A root Agent (E2E_AGENT_WRAPPER runs it through sudo) refuses a config.yaml that belongs to the
  # runner's uid (trusted_file: it must belong to the Agent's user or to root). Hand it to root
  # after the last edit, before the join.
  if [[ -n "${E2E_AGENT_WRAPPER:-}" ]]; then
    sudo chown root:root "$work_dir/config.yaml" || return 1
  fi

  local join_output provider_id
  eval "$(agent_client_tls_env)"
  if ! join_output="$(agent_join_with_retry "$work_dir")"; then
    log "agent join in $work_dir did not succeed after 5 attempts"
    return 1
  fi
  provider_id="$(sed -n 's/^Provider ACTIVE: //p' <<<"$join_output")"
  if [[ ! "$provider_id" =~ ^[0-9a-f]{64}$ ]]; then
    log "agent in $work_dir did not report a valid provider_id"
    return 1
  fi
  register_cleanup "redis_exec DEL \"openinfra:heartbeat:$provider_id\" >/dev/null 2>&1 || true"
  register_cleanup "psql_exec \"DELETE FROM provider_chain_registrations WHERE provider_id='$provider_id'; DELETE FROM provider_join_completions WHERE provider_id='$provider_id'; DELETE FROM provider_join_challenges WHERE provider_id='$provider_id'; DELETE FROM providers WHERE provider_id='$provider_id';\" >/dev/null 2>&1 || true"

  # A suite whose daemon must use the chain sets E2E_AGENT_CHAIN_MODE for that agent:
  # 95 (the storage node checks a read grant's lease there), and every suite whose
  # workloads may run on it (10, 20, 50), since only the provider's own Agent can
  # activate a lease and an Agent in off never does (LEASE_NOT_ACTIVE).
  if [[ -n "${E2E_AGENT_CHAIN_MODE:-}" ]]; then
    sed -i "s/^  chain_mode: off$/  chain_mode: ${E2E_AGENT_CHAIN_MODE}/" "$work_dir/config.yaml"
    grep -q "^  chain_mode: ${E2E_AGENT_CHAIN_MODE}$" "$work_dir/config.yaml" \
      || { log "config.yaml: chain_mode was not set to ${E2E_AGENT_CHAIN_MODE}"; return 1; }
  fi

  # The payment and statement settings, as start_chain_mode_agent applies them (ADR-029 Amendment 2):
  # a suite that starts its Agent here gets the same terms. Only set when E2E_AGENT_PAYMENT is set,
  # so every other suite starts exactly as before. Statements run every 20 s, with a minimum of 1.
  if [[ -n "${E2E_AGENT_PAYMENT:-}" ]]; then
    local funded_secs="${E2E_AGENT_MIN_FUNDED_SECS:-60}"
    # The serde defaults are not written by `agent-cli init`, so the keys may be absent: remove any
    # copy, then add the settings under the chain section, after chain_mode.
    sed -i -e '/^  partial_statement_secs:/d' -e '/^  partial_statement_min_charge:/d' -e '/^  close_escrow_wait_secs:/d' "$work_dir/config.yaml"
    sed -i "s/^  chain_mode: ${E2E_AGENT_CHAIN_MODE:-off}\$/&\n  partial_statement_secs: 20\n  partial_statement_min_charge: 1\n  close_escrow_wait_secs: 30\n  payment:\n    min_price_cpu_core_second: 1\n    min_funded_secs: ${funded_secs}/" "$work_dir/config.yaml"
    grep -q "^  partial_statement_secs: 20\$" "$work_dir/config.yaml" \
      && grep -q "^    min_funded_secs: ${funded_secs}\$" "$work_dir/config.yaml" \
      || { log "config.yaml: the payment settings were not added"; return 1; }
  fi

  # A suite whose daemon has to know the chain is a test network (suite 105: it
  # then dials validators on private addresses) gives its chain spec here.
  if [[ -n "${E2E_AGENT_CHAIN_SPEC:-}" ]]; then
    sed -i "s|^  chain_spec_path: .*|  chain_spec_path: ${E2E_AGENT_CHAIN_SPEC}|" "$work_dir/config.yaml"
    grep -q "^  chain_spec_path: ${E2E_AGENT_CHAIN_SPEC}$" "$work_dir/config.yaml" \
      || { log "config.yaml: chain_spec_path was not set"; return 1; }
  elif [[ -n "${E2E_AGENT_CHAIN_MODE:-}" && -z "${E2E_AGENT_PAYMENT:-}" ]]; then
    # An Agent that reads the chain and asks no price starts on a development chain only, and the
    # chain spec is what says so. The chain itself is read from the operator node, not from this file.
    printf '%s\n' '{"name": "E2E", "id": "openinfra-dev", "chainType": "Development", "bootNodes": [], "genesis": {"raw": {}}}' >"$work_dir/chain-spec-type.json"
    sed -i "s|^  chain_spec_path: .*|  chain_spec_path: ${work_dir}/chain-spec-type.json|" "$work_dir/config.yaml"
    grep -q "^  chain_spec_path: ${work_dir}/chain-spec-type.json$" "$work_dir/config.yaml" \
      || { log "config.yaml: chain_spec_path was not set"; return 1; }
  fi

  # A suite whose Agent pulls its work from a mailbox names it here (ADR-045 section 4), as
  # start_chain_mode_agent takes it.
  if [[ -n "${E2E_AGENT_MAILBOXES:-}" ]]; then
    sed -i "s|^  mailboxes: \[\]$|  mailboxes: [${E2E_AGENT_MAILBOXES}]|" "$work_dir/config.yaml"
    grep -q "^  mailboxes: \[${E2E_AGENT_MAILBOXES}\]$" "$work_dir/config.yaml" \
      || { log "config.yaml: mailboxes was not set to ${E2E_AGENT_MAILBOXES}"; return 1; }
  fi

  eval "$(agent_server_tls_env)"
  # The sed edits above replace config.yaml as the runner, so it belongs to the runner again: hand it
  # to root once more, before the wrapped start.
  if [[ -n "${E2E_AGENT_WRAPPER:-}" ]]; then
    sudo chown root:root "$work_dir/config.yaml" || return 1
    # The Portal keys file is read by the root Agent through a trusted-file check too; it is the
    # checkout's copy, which the runner owns.
    [[ -z "${OPENINFRA_AGENT_PORTAL_KEYS_FILE:-}" ]] || sudo chown root:root "$OPENINFRA_AGENT_PORTAL_KEYS_FILE" || return 1
  fi
  # `exec` here, not `cd ... && agent-cli start`: without it, bash forks a
  # subshell process to run this pipeline and $! below would be *that*
  # subshell's pid, not agent-cli's -- kill $! would then have nothing to
  # actually propagate the signal to agent-cli, leaking it as an orphan.
  # `exec` replaces the subshell's own process image with agent-cli, so
  # $! is agent-cli's real pid and `kill $!` reaches it directly.
  ( cd "$work_dir" || exit 1
    # Suite 108: a host Agent that runs VMs must be root; its wrapper (sudo -E) is given here.
    exec ${E2E_AGENT_WRAPPER:-} "$E2E_BIN_DIR/agent-cli" start >"$work_dir/start.log" 2>&1
  ) &
  local agent_pid=$!
  echo "$agent_pid" >"$work_dir/agent.pid"
  remember_work_log "$work_dir/start.log"
  register_cleanup "kill $agent_pid >/dev/null 2>&1 || true; wait $agent_pid 2>/dev/null || true"

  if ! wait_until 15 1 "heartbeat TTL for $provider_id" heartbeat_ttl_positive "$provider_id"; then
    log "agent in $work_dir never reported a live heartbeat"
    return 1
  fi

  echo "$provider_id"
}

# start_extra_controlplane_worker <work_dir> <grpc_port> <http_port> --
# runs a second (third, ...) `controlplane` process against the same
# Postgres/Redis/Substrate the Compose control-plane service already uses,
# the same way a horizontally-scaled deployment would: each instance gets
# its own random orchestrator.Worker workerID (uuid, generated in
# NewWorker) and races the others for workload claims via the
# version+worker_lease_until optimistic lock in
# internal/workloadapi/postgres.go. Not reachable by any client in this
# suite -- it exists purely to prove concurrent claiming is safe, so its
# own gRPC/HTTP ports are never dialed.
#
# It runs on the host, so it cannot reach an Agent by its advertised name: a
# suite whose extra worker must deploy uses start_compose_controlplane_worker.
start_extra_controlplane_worker() {
  local work_dir="$1" grpc_port="$2" http_port="$3"
  mkdir -p "$work_dir"
  register_cleanup "rm -rf \"$work_dir\""
  # See start_provider_agent's comment on why this is `exec`'d: without
  # it, $! below would name a subshell wrapping controlplane rather than
  # controlplane itself, and `kill $!` would leak it as an orphan.
  (
    export DATABASE_URL REDIS_URL SUBSTRATE_RPC_URL
    export SUBSTRATE_SIGNER_KEY_FILE="$repo_root/deployments/local/certs/bridge-key.pem"
    export CONTROL_PLANE_GRPC_ADDR="127.0.0.1:${grpc_port}"
    export CONTROL_PLANE_HTTP_ADDR="127.0.0.1:${http_port}"
    # The OpenStack API defaults to 127.0.0.1:8087, which the main stack's
    # Control Plane already holds (its Compose port). Give each extra worker
    # its own port, derived from its dashboard port so it stays unique per i.
    export OPENSTACK_API_HTTP_ADDR="127.0.0.1:$((http_port + 100))"
    export TLS_CERT_FILE="$repo_root/deployments/local/certs/server.crt"
    export TLS_KEY_FILE="$repo_root/deployments/local/certs/server.key"
    export TLS_CLIENT_CA_FILE="$repo_root/deployments/local/certs/ca.crt"
    export AGENT_CLIENT_TLS_CERT_FILE="$repo_root/deployments/local/certs/client.crt"
    export AGENT_CLIENT_TLS_KEY_FILE="$repo_root/deployments/local/certs/client.key"
    export AGENT_CLIENT_TLS_CA_FILE="$repo_root/deployments/local/certs/ca.crt"
    # Same dev setting as the Compose control-plane service (deployments/docker-compose.yml): the
    # dev Agents may announce a private Docker address, so an extra worker must accept it too.
    export OPENINFRA_DEV_ALLOW_INTERNAL_AGENT_ENDPOINTS=true
    exec "$E2E_BIN_DIR/controlplane" >"$work_dir/controlplane.log" 2>&1
  ) &
  local worker_pid=$!
  remember_work_log "$work_dir/controlplane.log"
  register_cleanup "kill $worker_pid >/dev/null 2>&1 || true; wait $worker_pid 2>/dev/null || true"

  wait_until 30 1 "extra control-plane worker in $work_dir ready" \
    grep -q "Control Plane gRPC listening" "$work_dir/controlplane.log" \
    || { log "extra control-plane worker in $work_dir never became ready:"; cat "$work_dir/controlplane.log" >&2 || true; return 1; }

  echo "$worker_pid"
}

# start_compose_controlplane_worker <work_dir> [database_url_override] --
# start_extra_controlplane_worker's counterpart for a worker that must reach
# the Agents: a one-off container of the Compose control-plane service, on the
# stack's own network and without its published ports. A worker started on the
# host resolves neither host.docker.internal (a CI runner has no such name) nor
# the Compose Agent's provider-agent name, so every deployment it claimed failed
# (run 51587570086). Echoes the container id.
start_compose_controlplane_worker() {
  local work_dir="$1" database_url_override="${2:-}" container_id
  local -a env_args=()
  [[ -z "$database_url_override" ]] || env_args=(-e "DATABASE_URL=$database_url_override")
  mkdir -p "$work_dir"
  register_cleanup "rm -rf \"$work_dir\""
  container_id="$("${compose[@]}" run -d --no-deps "${env_args[@]}" control-plane 2>"$work_dir/run.err" | tail -1)"
  if [[ ! "$container_id" =~ ^[0-9a-f]{12,64}$ ]]; then
    log "extra control-plane worker did not start: $container_id $(cat "$work_dir/run.err")"
    return 1
  fi
  register_cleanup "docker rm -f $container_id >/dev/null 2>&1 || true"
  # Its logs are read by save_failure_diagnostics, as every control-plane container's.
  wait_until 30 1 "extra control-plane worker $container_id ready" \
    controlplane_worker_listens "$container_id" \
    || { log "extra control-plane worker $container_id never became ready:"; docker logs "$container_id" >&2 || true; return 1; }
  echo "$container_id"
}

controlplane_worker_listens() {
  docker logs "$1" 2>&1 | grep "Control Plane gRPC listening" >/dev/null
}

container_running() {
  [[ "$(docker inspect --format '{{.State.Running}}' "$1" 2>/dev/null)" == "true" ]]
}

# --- issue #228 Phase A chain-verification helpers (suite 60) ---------------
# Everything below exists for tests/e2e/suites/60-agent-chain-verify.sh and
# is deliberately NOT folded into the helpers the other suites share: those
# suites run chain_mode=off agents against the untouched default stack, and
# none of this may add cost or behaviour to their runs.

ensure_chainverify_tool() {
  # Builds tests/e2e/tools/chainverify (the forged-push + confirmation-marker
  # E2E helper) into $E2E_BIN_DIR, same lazy idiom as ensure_shared_binaries:
  # idempotent, and only suites that need it pay the build. run.sh's pre-build
  # only greps for ensure_shared_binaries, so a matrix run builds this when
  # suite 60 itself gets there -- seconds with a warm module cache.
  if [[ -x "${E2E_BIN_DIR:-}/chainverify" ]]; then
    return 0
  fi
  if [[ -z "${E2E_BIN_DIR:-}" ]]; then
    E2E_BIN_DIR="$(mktemp -d)"
    export E2E_BIN_DIR
    register_cleanup "rm -rf \"$E2E_BIN_DIR\""
  fi
  log "building the chainverify E2E tool into $E2E_BIN_DIR"
  # Module downloads are retried (a transient proxy or network failure looked like
  # a silent exit 1 on the runner); go build's own error is printed, not hidden.
  local attempt
  for attempt in 1 2 3; do
    if ( cd "$repo_root/tests/e2e/tools/chainverify" && go mod download ); then
      break
    fi
    log "go mod download for chainverify failed (attempt $attempt of 3)"
    sleep $((attempt * 10))
  done
  # -buildvcs=false: a test-only tool needs no VCS stamp, and the stamp is the one step
  # that reads the checkout's git state (ownership, safe.directory) during the build.
  ( cd "$repo_root/tests/e2e/tools/chainverify" && go build -buildvcs=false -o "$E2E_BIN_DIR/chainverify" . ) || {
    log "go build of chainverify failed (see the go error above); uid=$(id -u), bin dir: $(ls -ld "$E2E_BIN_DIR" 2>&1)"
    return 1
  }
}

blockchain_node_peer_id() {
  # The dev stack's chain node p2p peer id. The node service does not pin
  # --node-key (its identity lives in the substrate-data volume), so the id
  # is discovered from the node's own startup log -- sc-network logs
  # "Local node identity is: <peer-id>" at info level, which the node's
  # default log filter shows (verified against sc-network 0.58.0's
  # service.rs). The Agent's chain spec needs it as the boot-node trust
  # anchor (ADR-044 §1 / design §6): a spec whose boot list is empty or
  # wrong is refused by the Agent at config load, never silently worked
  # around. Echoes the peer id; non-zero exit when the log line is absent
  # (the node is not running, or the log filter hid it -- both are honest
  # failures here, not something to guess around).
  local peer_id
  peer_id="$("${compose[@]}" logs blockchain-node 2>/dev/null \
    | sed -n 's/.*Local node identity is: //p' \
    | sed 's/[[:space:]]*$//' \
    | tail -1)"
  # Base58btc peer ids: no 0OIl, start with the multihash prefix digit.
  [[ "$peer_id" =~ ^1[A-HJ-NP-Za-km-z1-9]{44,53}$ ]] || {
    log "blockchain-node's p2p peer id was not found in its logs (is the node running with default logging?)"
    return 1
  }
  echo "$peer_id"
}

# node_genesis_hash -- the running dev node's genesis block hash (chain_getBlockHash
# at height 0), from its JSON-RPC on loopback. Empty when the node does not answer.
node_genesis_hash() {
  curl -sf -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[0]}' \
    http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)/ 2>/dev/null | sed -n 's/.*"result":"\(0x[0-9a-f]\{64\}\)".*/\1/p'
}

# genesis_matches_agent <start_log> -- after an Agent has started, compares the
# genesis block hash it loaded from its spec with the running node's
# chain_getBlockHash(0). The block hash is never pruned, unlike state (a
# :code read at genesis fails once the node has pruned it). Three outcomes,
# kept distinct: match (0), a real mismatch (1, GENESIS MISMATCH), and
# unreadable (1, CANNOT CHECK GENESIS).
genesis_matches_agent() {
  # The genesis gate. Three outcomes, each with its own message. A mismatch and
  # an unreadable hash both fail the start: an unreadable hash must not pass,
  # or the gate would check nothing.
  #   0  the Agent's genesis (abbreviated or full) matches the node's block 0
  #   1  GENESIS GATE: MISMATCH
  #   2  GENESIS GATE: UNREADABLE (node RPC or Agent log gave no hash)
  local start_log="$1" node parts prefix suffix
  node="$(node_genesis_hash)"
  if [[ -z "$node" ]]; then
    log "GENESIS GATE: UNREADABLE -- the running node did not answer chain_getBlockHash(0) on 127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944). This is the gate, not the join."
    return 2
  fi
  parts="$(agent_genesis_hash "$start_log")"
  if [[ -z "$parts" ]]; then
    log "GENESIS GATE: UNREADABLE -- the Agent's log in $start_log names no genesis hash. This is the gate, not the join."
    return 2
  fi
  prefix="${parts% *}"
  suffix="${parts#* }"
  if [[ "$node" == "0x$prefix"* && "$node" == *"$suffix" ]]; then
    log "the Agent's chain spec genesis matches the running node ($node)"
    return 0
  fi
  log "GENESIS GATE: MISMATCH -- the running node's genesis is $node, the Agent logged 0x$prefix...$suffix. The Agent cannot peer with the node. This is the gate, not the join. Run make dev-clean after the build, then make dev-up again."
  return 1
}

# agent_genesis_hash <start_log> -- the genesis hash an Agent's light client
# printed at startup (smoldot initializes with it), ANSI-stripped. Empty when
# the log has none yet.
agent_genesis_hash() {
  # Prints "<prefix> <suffix>" of the genesis hash the Agent logged. The Agent
  # abbreviates it ("Genesis hash: 0xe1a6…0c1c": hex, U+2026, hex), so the
  # check compares the ends; a full 64-hex hash is printed as "<full> <full>".
  local line
  line="$(log_grep "$1" 'Genesis hash:' 2>/dev/null | tail -1)"
  [[ -n "$line" ]] || return 0
  if [[ "$line" =~ Genesis\ hash:\ 0x([0-9a-f]{4,64})…([0-9a-f]{4,64}) ]]; then
    echo "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
  elif [[ "$line" =~ Genesis\ hash:\ 0x([0-9a-f]{64}) ]]; then
    echo "${BASH_REMATCH[1]} ${BASH_REMATCH[1]}"
  fi
}

# genesis_mismatch_diagnostic <start_log> -- prints both genesis hashes and fails
# loudly when an Agent's light client and the running node disagree on genesis.
# A light client on another genesis never gets a peer (0 peers, no finalized
# head), so this is the usual cause of a join that times out with no submit.
genesis_mismatch_diagnostic() {
  local node agent
  node="$(node_genesis_hash)"
  agent="$(agent_genesis_hash "$1")"
  if [[ -n "$node" && -n "$agent" && "$node" != "$agent" ]]; then
    log "GENESIS MISMATCH: the running node's genesis is $node, but the Agent's chain spec gives $agent. The Agent cannot peer with the node. Check that the exported spec came from the node's own image (export_dev_chain_spec), or run make dev-clean to reset the chain volume."
  fi
}

export_dev_chain_spec() {
  # export_dev_chain_spec <out_path> <boot_multiaddr>
  # Exports the Agent's chain spec for the dev stack's chain (openinfra-dev
  # -- the chain the Compose control-plane writes its leases to, which is
  # what a verify-mode Agent must see) via the repo's export script, using
  # the running stack's own node image so the spec's embedded runtime WASM
  # matches the chain exactly. RAW genesis export (no --rpc-endpoint state-
  # root injection): smoldot computes the state root from genesis.raw itself
  # -- the mode slice 1's live integration ran on. The checkpoint warp-sync
  # mode is residual #274 (node-side gap), named here and in
  # deployments/provider-agent.md.
  local out="$1" boot_node="$2" node_image
  # The image ID of the container that is RUNNING, not its tag: a built
  # service's tag moves on every rebuild, so a tag can name a newer image
  # than the node that serves the chain, and a spec exported from it would
  # carry a different runtime and genesis (suite 60's genesis mismatch).
  node_image="$(docker inspect --format '{{.Image}}' "$("${compose[@]}" ps -q blockchain-node)" 2>/dev/null)"
  [[ -n "$node_image" ]] || { log "cannot determine the running blockchain-node image"; return 1; }
  "$repo_root/deployments/scripts/export-agent-chain-spec.sh" \
    --chain openinfra-dev \
    --node-image "$node_image" \
    --boot-node "$boot_node" \
    --out "$out"
}

# probe_from_public_registry <config.yaml> -- points the Agent's isolation probe (ADR-079) at the
# busybox 1.37.0 digest, from a registry that serves it now. The probe runs before every start and
# asks the registry only when the image is not on the host yet. Every anonymous registry has a pull
# limit that a shared runner reaches: Docker Hub in run 51621686390, public.ecr.aws in run 51644727038
# (suite 60: six refused pulls, so no container and no confirmation). So the image is brought to the
# host here, from the first of three registries that gives it. The digest is the same in all three.
# Docker finds an image by its name too, so the name must be one that the Agent's own engine holds:
# suite 99's Agents have an engine each, with no way to a registry once they run.
probe_from_public_registry() {
  local config="$1" digest="sha256:5cec3fc171c87218698e85a52af7087de727372aae264a787b8112901a5b0092"
  local repository image="" output
  local engine=(docker)
  [[ -z "${E2E_AGENT_DOCKER_HOST:-}" ]] || engine=(docker -H "$E2E_AGENT_DOCKER_HOST")
  for repository in public.ecr.aws/docker/library/busybox mirror.gcr.io/library/busybox docker.io/library/busybox; do
    if "${engine[@]}" image inspect "$repository@$digest" >/dev/null 2>&1; then image="$repository@$digest"; break; fi
  done
  if [[ -z "$image" ]]; then
    for repository in public.ecr.aws/docker/library/busybox mirror.gcr.io/library/busybox docker.io/library/busybox; do
      if output="$("${engine[@]}" pull -q "$repository@$digest" 2>&1)"; then image="$repository@$digest"; break; fi
      echo "isolation probe image: $repository refused the pull: $(tail -n 1 <<<"$output")" >&2
    done
  fi
  [[ -n "$image" ]] || { echo "isolation probe image: no registry gave it (not a product fault)" >&2; return 1; }
  sed -i "s#^  isolation_probe_image: .*#  isolation_probe_image: ${image}#" "$config"
  grep -q "^  isolation_probe_image: ${image}\$" "$config" || { echo "config.yaml: isolation_probe_image was not set" >&2; return 1; }
}

# registry_refusal <workload_id> -- the Control Plane's last line that says a registry's pull limit
# refused this workload's deployment. Empty when there is none.
registry_refusal() {
  "${compose[@]}" logs --no-color --tail 2000 control-plane 2>/dev/null \
    | grep -F "toomanyrequests" | grep -F "$1" | tail -n 1 || true
}

# start_chain_verify_agent <work_dir> <listen_port> <chain_spec_path> <pid_file>
# start_provider_agent's shape, with the Phase A chain verification switched
# on: the agent-cli init config's chain section is flipped to
# `chain_mode: verify` + `source: light_client` + the exported dev-chain spec
# (design §7.4 / OQ5 -- the dev stack's Agent uses the light_client source
# against the chain's peers; there is no separate submit endpoint, the
# confirmation rides the same smoldot p2p channel as the reads). The daemon's
# PID is written to <pid_file> so a suite can kill/restart it literally
# (suite 60's restart row -- ADR-044 required test 7's E2E half). Echoes the
# provider_id on success, non-zero on failure.
start_chain_verify_agent() {
  start_chain_mode_agent "$1" "$2" "$3" "$4" "verify"
}

# launch_agent <work_dir> <pid_file> -- starts `agent-cli start` in work_dir,
# logging to work_dir/start.log, and passes the genesis gate.
launch_agent() {
  local work_dir="$1" pid_file="$2"
  # On a restart, the gate below must not read the previous process's log.
  rm -f "$work_dir/start.log"
  # `exec` for the same reason start_provider_agent's does: $! must be
  # agent-cli's real pid so the suite's kill and the cleanup trap reach it.
  # The server TLS environment stays inside the subshell.
  ( cd "$work_dir" || exit 1
    eval "$(agent_server_tls_env)"
    # A suite that gives an Agent a Docker engine of its own (suite 99) says so
    # here, so that the suite's own docker calls stay on the host's engine.
    [[ -z "${E2E_AGENT_DOCKER_HOST:-}" ]] || export DOCKER_HOST="$E2E_AGENT_DOCKER_HOST"
    # Optional, empty by default: suite 82 edits the config and adds --lease-records.
    if [[ -n "${E2E_AGENT_CONFIG_EDIT:-}" ]]; then eval "$E2E_AGENT_CONFIG_EDIT" || exit 1; fi
    exec "$E2E_BIN_DIR/agent-cli" start ${E2E_AGENT_START_FLAGS:-} >"$work_dir/start.log" 2>&1
  ) &
  local agent_pid=$!
  echo "$agent_pid" >"$pid_file"
  remember_work_log "$work_dir/start.log"
  register_cleanup "kill $agent_pid >/dev/null 2>&1 || true; wait $agent_pid 2>/dev/null || true"
  # The genesis gate runs once the Agent has logged its spec's genesis, before
  # its join can time out for 15 minutes with no peer.
  # Both a mismatch (1) and an unreadable hash (2) stop the start, each with
  # its own GENESIS GATE message.
  if ! wait_until 60 2 "the Agent's genesis hash line" grep -q "Genesis hash:" "$work_dir/start.log"; then
    log "GENESIS GATE: UNREADABLE -- the Agent logged no genesis hash within 60s. This is the gate, not the join."
    return 1
  fi
  genesis_matches_agent "$work_dir/start.log"
}

# start_chain_mode_agent <work_dir> <listen_port> <chain_spec_path> <pid_file> <mode> [mailboxes_url]
# start_chain_verify_agent's shape, parameterized by chain mode (Phase B,
# issue #228 / ADR-044 §4): <mode> is `verify` (Phase A) or `pull` (Phase B
# -- the watch loop + fail-closed abandon on top of verify's checks). Same
# config-flip discipline: every sed is verified by a grep, so a config format
# drift fails loudly here, never starts an agent on the wrong mode.
#
# [mailboxes_url] (optional, issue #229 slice 2 / ADR-045 §4): an
# operator-configured mailbox base URL (http://host:port) the pull agent
# polls IN ADDITION to each lease's on-chain delivery locators. Written into
# the config's `mailboxes` list (the init default `mailboxes: []` is flipped
# by the same grep-verified sed discipline); empty = the default (no
# operator-configured mailbox). Echoes the provider_id on success, non-zero
# on failure.
start_chain_mode_agent() {
  local work_dir="$1" listen_port="$2" chain_spec_path="$3" pid_file="$4" mode="$5" mailboxes_url="${6:-}" extra_section="${7:-}"
  [[ "$mode" == "verify" || "$mode" == "pull" ]] || {
    log "start_chain_mode_agent: unknown chain mode '$mode' (verify|pull)"
    return 1
  }
  mkdir -p "$work_dir"
  register_cleanup "rm -rf \"$work_dir\""
  (
    cd "$work_dir"
    "$E2E_BIN_DIR/agent-cli" init --chain-mode off >/dev/null
    sed -i "s/^  listen_address: .*/  listen_address: 0.0.0.0:${listen_port}/" config.yaml
    sed -i "s#^  advertised_endpoint: ''#  advertised_endpoint: https://host.docker.internal:${listen_port}#" config.yaml
    # executor.state_path as an ABSOLUTE path -- the compose Agent's
    # entrypoint convention, and load-bearing beyond the executor: the
    # heartbeat's resource capabilities come from the inventory, which
    # resolves the provider's storage total by matching state_path against
    # the disk mount points (agent-inventory's disk_for_path). A RELATIVE
    # state_path (agent-cli init's default) matches no mount point, and the
    # inventory silently reports 0 GB storage -- which the Control Plane's
    # reconciler then announces verbatim, and the runtime refuses
    # (do_announce's storage > 0 guard, InvalidResources): the provider's
    # on-chain offer never lands, it is never a scheduling candidate, and
    # every on-chain scheduling submission reverts NoEligibleProvider.
    # Found by #281's fresh-stack suite-70 re-run (block-level evidence: the
    # announce extrinsic carried storage=0). The executor itself is
    # unaffected -- the daemon runs with this work dir as CWD, so the
    # absolute path names the very same .openinfra-state directory the
    # relative one did.
    sed -i "s|^  state_path: .*|  state_path: ${work_dir}/.openinfra-state|" config.yaml
    grep -q "^  state_path: ${work_dir}/.openinfra-state$" config.yaml || { echo "config.yaml: state_path was not set to the absolute work-dir path" >&2; exit 1; }
    # The chain section agent-cli init wrote with defaults (chain_mode: off,
    # empty chain_spec_path): flip exactly those two lines. Every sed is
    # verified by a grep below -- a config format drift fails loudly here,
    # never starts an agent on the wrong mode.
    sed -i "s/^  chain_mode: off$/  chain_mode: ${mode}/" config.yaml
    sed -i "s|^  chain_spec_path: ''$|  chain_spec_path: '${chain_spec_path}'|" config.yaml
    # The dev opt-in for loopback mailbox locators (chain.allow_non_public_locators_dev, default
    # false, never for production), set only by a suite that names it (suite 101, as suite 76 does).
    if [[ "${E2E_AGENT_ALLOW_NON_PUBLIC_LOCATORS:-}" == "1" ]]; then
      sed -i '/^  allow_non_public_locators_dev:/d' config.yaml
      sed -i '/^chain:/a\  allow_non_public_locators_dev: true' config.yaml
      grep -q "^  allow_non_public_locators_dev: true$" config.yaml || { echo "config.yaml: the dev locator opt-in was not written" >&2; exit 1; }
    fi
    grep -q "^  chain_mode: ${mode}$" config.yaml || { echo "config.yaml: chain_mode was not flipped to ${mode}" >&2; exit 1; }
    probe_from_public_registry config.yaml || exit 1
    if [[ -n "${E2E_AGENT_PAYMENT:-}" ]]; then
      # [chain.payment] (ADR-029 Amendment 2): the Agent starts a lease only
      # once its escrow is funded on these terms. Opt-in: a suite that sets it
      # must fund every lease it expects to see deployed. The escrow must cover
      # E2E_AGENT_MIN_FUNDED_SECS (default 60) at the workload's limits.
      local funded_secs="${E2E_AGENT_MIN_FUNDED_SECS:-60}"
      sed -i "s/^  chain_mode: ${mode}$/&\n  payment:\n    min_price_cpu_core_second: 1\n    min_funded_secs: ${funded_secs}/" config.yaml
      grep -q "^    min_funded_secs: ${funded_secs}\$" config.yaml || { echo "config.yaml: chain.payment was not added" >&2; exit 1; }
    fi
    grep -q "^  chain_spec_path: '${chain_spec_path}'\$" config.yaml || { echo "config.yaml: chain_spec_path was not set" >&2; exit 1; }
    grep -q '^  source: light_client$' config.yaml || { echo "config.yaml: unexpected chain source (expected the light_client default)" >&2; exit 1; }
    if [[ -n "${E2E_AGENT_QUICK_STATEMENTS:-}" ]]; then
      # Statements and the closing within a test's time (hourly by default).
      sed -i -e "s/^  partial_statement_secs: .*/  partial_statement_secs: 20/" \
        -e "s/^  partial_statement_min_charge: .*/  partial_statement_min_charge: 1/" \
        -e "s/^  close_escrow_wait_secs: .*/  close_escrow_wait_secs: 30/" config.yaml
      sed -i "s/^    min_funded_secs: 60$/    min_funded_secs: 1/" config.yaml
      for setting in '  partial_statement_secs: 20' '  partial_statement_min_charge: 1' \
        '  close_escrow_wait_secs: 30' '    min_funded_secs: 1'; do
        grep -qx "$setting" config.yaml || { echo "config.yaml: '$setting' was not set" >&2; exit 1; }
      done
    fi
    if [[ -n "${E2E_AGENT_EXHAUSTED_STOP_SECS:-}" ]]; then
      # The wait between the notice and the stop of a workload whose escrow can
      # pay nothing more (one hour by default).
      sed -i "s/^  exhausted_stop_secs: .*/  exhausted_stop_secs: ${E2E_AGENT_EXHAUSTED_STOP_SECS}/" config.yaml
      grep -qx "  exhausted_stop_secs: ${E2E_AGENT_EXHAUSTED_STOP_SECS}" config.yaml || { echo "config.yaml: exhausted_stop_secs was not set" >&2; exit 1; }
    fi
    if [[ -n "${E2E_AGENT_ZONE:-}" ]]; then
      # Optional placement zone (ADR-026): the Agent declares it in its join
      # capabilities and in its on-chain offer (declare_offer_attributes), and a
      # workload submitted with `workloadctl submit ... --zone <zone>` can only
      # land here -- the way a suite steers the CHAIN's own scheduling decision
      # (the on-chain candidate set has no liveness, so stopping the always-on
      # Compose Agents does not remove them from it).
      sed -i "s/^  zone: ''$/  zone: '${E2E_AGENT_ZONE}'/" config.yaml
      grep -q "^  zone: '${E2E_AGENT_ZONE}'\$" config.yaml || { echo "config.yaml: zone was not set to ${E2E_AGENT_ZONE}" >&2; exit 1; }
    fi
    if [[ -n "$mailboxes_url" ]]; then
      # ADR-045 §4's operator-configured mailbox: flip the init default's
      # empty `mailboxes: []` to the one URL (YAML flow style -- serde_yaml
      # parses it; the agent's SpecDelivery validates it at construction).
      sed -i "s|^  mailboxes: \[\]$|  mailboxes: [${mailboxes_url}]|" config.yaml
      grep -q "^  mailboxes: \[${mailboxes_url}\]$" config.yaml || { echo "config.yaml: mailboxes was not set to ${mailboxes_url}" >&2; exit 1; }
    fi
  )

  # Optional extra top-level config (suite 98's functions block); empty by default.
  if [[ -n "$extra_section" ]]; then
    append_section "$work_dir/config.yaml" "$extra_section"
  fi
  # A suite that has to change the config before the join (suite 113: two Portals) names a function here; it is
  # given the config file, in the shell that runs the join.
  if [[ -n "${E2E_AGENT_PREPARE_CONFIG:-}" ]]; then
    "$E2E_AGENT_PREPARE_CONFIG" "$work_dir/config.yaml" || return 1
  fi
  # Dev opt-in for suites whose mailbox is loopback (suite 98): on-chain locators on loopback are
  # refused by the address policy (#300) unless chain.allow_non_public_locators_dev is set. Set
  # before the join, so the pull watcher reads it at start. Off unless the suite asks for it.
  if [[ "${E2E_AGENT_ALLOW_LOOPBACK_LOCATORS:-}" == "1" ]]; then
    sed -i '/^  allow_non_public_locators_dev:/d' "$work_dir/config.yaml"
    sed -i '/^chain:/a\  allow_non_public_locators_dev: true' "$work_dir/config.yaml"
    grep -q "^  allow_non_public_locators_dev: true$" "$work_dir/config.yaml" \
      || { log "config.yaml: the loopback locator opt-in was not written"; return 1; }
  fi


  # ADR-046 §2 operational float, BEFORE the join (owner decision
  # 2026-12-09, B2 option 1 -- ADR-044 Amendment 1 rule 5: "No Control
  # Plane code path ever transfers funds to a provider"; the join-time CP
  # transfer was removed). The Agent's first provider-signed writes (the
  # encryption-key publication loop, confirm_deployed_by_provider) need
  # float from the start, and the dev funding path is the EXPLICIT script:
  # fund-dev-providers.sh funds MinProviderStake + FEE_FLOAT (it covers the
  # ADR-036 bond too), guards the chain spec itself (system_chain must be
  # openinfra-dev/openinfra-local -- a hard refusal otherwise), and waits
  # for finality before returning. Self-contained: no Control Plane change,
  # no dev-up change -- the script lives in deployments/ (merged, #306).
  local agent_account fund_output
  agent_account="$(cd "$work_dir" && "$E2E_BIN_DIR/agent-cli" account)" || {
    log "agent-cli account failed for $work_dir"
    return 1
  }
  if [[ ! "$agent_account" =~ ^[0-9a-f]{64}$ ]]; then
    log "agent-cli account did not print a 64-hex account: '$agent_account'"
    return 1
  fi
  # The same float as in prepare_agent_for_bonded_join: the Agent keeps the fees that end its open orders and takes
  # no new one below that (ADR-044 Amendment 11), so the script's default of 100 stops a suite at its fourth order.
  if ! fund_output="$(SUBSTRATE_RPC_URL="${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}" \
      FEE_FLOAT="${E2E_AGENT_FEE_FLOAT:-1000}" \
      "$repo_root/deployments/scripts/fund-dev-providers.sh" "$agent_account:${mode}-agent" 2>&1)"; then
    log "fund-dev-providers.sh failed for the ${mode} agent in $work_dir: $fund_output"
    return 1
  fi
  grep -q "chain spec guard passed" <<<"$fund_output" || {
    log "the funding script did not pass its own chain-spec guard: $fund_output"
    return 1
  }
  grep -q "funded" <<<"$fund_output" || {
    log "the funding script did not report funding: $fund_output"
    return 1
  }
  log "${mode} agent funded ($agent_account) via fund-dev-providers.sh"
  register_cleanup "withdraw_agent_offer \"$work_dir\""
  # ADR-049 Amendment 3: own registration, then the validators' governance
  # verification, before the join (the Control Plane verifies nothing).
  register_and_verify_agent_provider "$work_dir" "$agent_account" || return 1

  # No Control Plane (suite 70's key rotation run): the Agent is started as it
  # is and bonds, activates and publishes its offer by itself. Echoes the chain
  # account, since there is no Control Plane provider id.
  if [[ -n "${E2E_AGENT_NO_JOIN:-}" ]]; then
    launch_agent "$work_dir" "$pid_file" || return 1
    echo "$agent_account"
    return 0
  fi

  local join_output provider_id
  eval "$(agent_client_tls_env)"
  if [[ -n "${E2E_AGENT_ENROLL:-}" ]]; then
    # ADR-027: with no static client certificate the join enrolls the Agent, as
    # on a real provider and in the Compose stack, and the Control Plane issues it
    # a certificate in its own name. The calls the Control Plane binds to the
    # certificate (the attestation entries) are refused under the shared dev one.
    unset TLS_CERT_FILE TLS_KEY_FILE
  fi
  if ! join_output="$(agent_join_with_retry "$work_dir")"; then
    log "${mode} agent join in $work_dir did not succeed after 5 attempts"
    return 1
  fi
  # An Agent of several Portals names itself once for each: the same id each time.
  provider_id="$(sed -n 's/^Provider ACTIVE: //p' <<<"$join_output" | sort -u)"
  if [[ ! "$provider_id" =~ ^[0-9a-f]{64}$ ]]; then
    log "${mode} agent in $work_dir did not report a valid provider_id"
    return 1
  fi
  if [[ -n "${E2E_AGENT_ENROLL:-}" ]] && ! grep -q "certificate issued and persisted" <<<"$join_output"; then
    log "the ${mode} agent joined without a certificate of its own (E2E_AGENT_ENROLL is set): $join_output"
    return 1
  fi
  register_cleanup "redis_exec DEL \"openinfra:heartbeat:$provider_id\" >/dev/null 2>&1 || true"
  register_cleanup "psql_exec \"DELETE FROM provider_chain_registrations WHERE provider_id='$provider_id'; DELETE FROM provider_join_completions WHERE provider_id='$provider_id'; DELETE FROM provider_join_challenges WHERE provider_id='$provider_id'; DELETE FROM providers WHERE provider_id='$provider_id';\" >/dev/null 2>&1 || true"

  eval "$(agent_server_tls_env)"
  launch_agent "$work_dir" "$pid_file" || return 1

  if ! wait_until 15 1 "heartbeat TTL for $provider_id" heartbeat_ttl_positive "$provider_id"; then
    log "${mode} agent in $work_dir never reported a live heartbeat; last lines of its log:"
    tail -n 80 "$work_dir/start.log" >&2 || true
    return 1
  fi

  echo "$provider_id"
}

# forge_deploy_push <listen_port> <workload_id> <lease_id> [image]
# Sends a DeployRequest straight to a host-process Agent's mTLS gRPC endpoint
# via the chainverify tool -- the forged push of ADR-044's threat table, which
# no Control Plane path produces. Prints the tool's verdict line
# (DEPLOY_REFUSED <code> <message> / DEPLOY_OK ... / DEPLOY_TRANSPORT_ERROR
# ...); the caller branches on the exit code (2 = transport, retry/wait) and
# greps the verdict.
forge_deploy_push() {
  local port="$1" workload_id="$2" lease_id="$3" image="${4:-}"
  local -a extra=()
  [[ -n "$image" ]] && extra=(--image "$image")
  "$E2E_BIN_DIR/chainverify" deploy-push \
    --agent "127.0.0.1:${port}" \
    --workload-id "$workload_id" \
    --lease-id "$lease_id" \
    "${extra[@]}" \
    --tls-cert "$repo_root/deployments/local/certs/client.crt" \
    --tls-key "$repo_root/deployments/local/certs/client.key" \
    --tls-ca "$repo_root/deployments/local/certs/ca.crt" \
    --tls-server-name localhost
}

# deploy_confirmation_block <lease_id>
# Echoes the DeployConfirmations[lease_id] block number read at the chain's
# finalized head via the chainverify tool (0 = unconfirmed). Non-zero exit =
# the read itself failed (the suite retries through wait_until); the tool's
# malformed-value refusal (exit 3) propagates as a failure, never a 0.
deploy_confirmation_block() {
  local lease_id="$1" output
  output="$("$E2E_BIN_DIR/chainverify" confirmation --lease-id "$lease_id" \
    --rpc "${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}")" || return 1
  case "$output" in
    CONFIRMATION_BLOCK\ *) echo "${output#CONFIRMATION_BLOCK }" ;;
    CONFIRMATION_UNCONFIRMED) echo 0 ;;
    *) log "unexpected chainverify confirmation output: $output"; return 1 ;;
  esac
}

# lease_state_on_chain <lease_id>
# Echoes the lease's state (Created, Active, Completed, Expired, Disputed) at
# the chain's finalized head. Needs tenantctl in $E2E_BIN_DIR. Non-zero exit =
# the read failed or there is no such lease.
lease_state_on_chain() {
  local output
  output="$("$E2E_BIN_DIR/tenantctl" status --lease-id "$1" \
    --chain "${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}")" || return 1
  sed -n 's/^state: *//p' <<<"$output"
}

# lease_state_is <lease_id> <state> -- names the state it read when it differs,
# for wait_until_reporting.
lease_state_is() {
  local state
  state="$(lease_state_on_chain "$1")" || return 1
  [[ "$state" == "$2" ]] || { echo "lease $1 is $state on the finalized chain, expected $2"; return 1; }
}

