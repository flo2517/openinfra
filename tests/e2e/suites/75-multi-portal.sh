#!/usr/bin/env bash
# Suite 75-multi-portal: ADR-064 §8 slice 4 (issue #34) -- several Control
# Plane replicas on one PostgreSQL, the singleton gate's holder killed, and a
# Byzantine relay / replay checked against a verify-mode Agent.
#
# Covers ADR-064 "Tests required":
#   1/2  gate exclusion and failover: two replicas, one loop holder at a time;
#        SIGKILL the holder and the survivor takes over, with exactly one
#        takeover per loop (no loop runs twice beyond that one handover)
#        -- part 1 below.
#   7    Byzantine relay: a forged DeployRequest for a finalized lease, with a
#        definition that is not the one committed on chain, is refused and
#        starts nothing -- part 2 below.
#   8    replay: the valid DeployRequest, re-sent for an already deployed
#        lease, starts nothing new -- part 2 below.
#
# NOT covered here (named, not silently dropped):
#   - 6  Agent endpoint failover (ADR-064 §4, slice 3, Rust): not yet built.
#   - 9  partition from PostgreSQL / the chain (slice 4 later pass): needs a
#        network-level fault this suite does not inject.
#   - 10 rolling upgrade across N-1 / N replicas: needs two built releases.
#   - a third Portal with its own database (ADR-064 §8 slice 4): not built.
#
# Prerequisite: the singleton gate (ADR-064 §2, slice 2, control-plane/
# internal/singleton) must be wired into cmd/controlplane/main.go on the code
# under test. Without it, no replica logs "singleton: acquired lock" and part 1
# fails at its first wait, loudly, rather than passing on nothing.
#
# Part 2 quiesces the Compose providers (as suite 60 does) so the verify-mode
# Agent is the only schedulable candidate, then reuses suite 60's chain-spec
# export, light-client sync probe and forged-push tool (chainverify).
#
# Precondition: the Compose stack is up (`make dev-up`). Part 1 stops the
# Compose control-plane for its own body and restores it before part 2; the
# cleanup trap restores it on any exit.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy
ensure_shared_binaries
ensure_chainverify_tool

# --- helpers ----------------------------------------------------------------

# acquisitions_in <log> -- prints the loop name of every "acquired lock" line.
acquisitions_in() {
  sed -n 's/.*singleton: acquired lock, running loop.*loop="\{0,1\}\([^" ]*\).*/\1/p' "$1" 2>/dev/null || true
}

# any_acquisition <log>... -- succeeds once some replica has taken a loop.
any_acquisition() {
  local f
  for f in "$@"; do
    [[ -n "$(acquisitions_in "$f")" ]] && return 0
  done
  return 1
}

# loop_acquired_in <loop> <log> -- succeeds when that log shows the loop taken.
loop_acquired_in() {
  acquisitions_in "$2" | grep -qx "$1"
}

# count_acquisitions <loop> <log>... -- total takes of one loop across replicas.
count_acquisitions() {
  local loop="$1" f
  shift
  for f in "$@"; do
    acquisitions_in "$f"
  done | grep -cx "$loop" || true
}

# --- part 1: gate exclusion and holder failover (ADR-064 tests 1 and 2) -----
log "part 1: two Control Plane replicas on one PostgreSQL, one gate per loop"

# Replica A (the Compose control-plane) is stopped so the two replicas below
# are the only contenders for each loop: a three-way race would make "which
# replica holds the lock" depend on a process this suite does not control.
"${compose[@]}" stop control-plane >/dev/null || fail "could not stop the Compose control-plane for part 1"
register_cleanup "${compose[*]} start control-plane >/dev/null 2>&1 || true"

rep_b_dir="$(mktemp -d)"
rep_c_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$rep_b_dir\" \"$rep_c_dir\""
# Each replica also binds its own OpenStack API listener. The default
# (127.0.0.1:8087) is the port Compose publishes, and two replicas on it fail
# with "address already in use". Export a per-replica value so the helper's
# subshell inherits it; 8097/8098 are unpublished.
export OPENSTACK_API_HTTP_ADDR=127.0.0.1:8097
pid_b="$(start_extra_controlplane_worker "$rep_b_dir" 50091 8091)" \
  || fail "replica B did not start"
export OPENSTACK_API_HTTP_ADDR=127.0.0.1:8098
pid_c="$(start_extra_controlplane_worker "$rep_c_dir" 50092 8092)" \
  || fail "replica C did not start"
unset OPENSTACK_API_HTTP_ADDR
log "replica B (pid $pid_b) and replica C (pid $pid_c) are up"

wait_until 90 2 "a replica takes a singleton loop" \
  any_acquisition "$rep_b_dir/controlplane.log" "$rep_c_dir/controlplane.log" \
  || { cat "$rep_b_dir/controlplane.log" "$rep_c_dir/controlplane.log" >&2 || true; fail "no replica ever acquired a singleton loop (is the gate wired into this build?)"; }

# Exclusion: let both replicas compete for several retry intervals (5 s each
# with jitter) and check that every loop was taken exactly once across them.
sleep 25
mapfile -t loops < <({ acquisitions_in "$rep_b_dir/controlplane.log"; acquisitions_in "$rep_c_dir/controlplane.log"; } | sort -u)
[[ "${#loops[@]}" -gt 0 ]] || fail "no loop was taken after the wait"
for loop in "${loops[@]}"; do
  taken="$(count_acquisitions "$loop" "$rep_b_dir/controlplane.log" "$rep_c_dir/controlplane.log")"
  [[ "$taken" == "1" ]] \
    || fail "loop '$loop' was taken $taken times across two replicas; exactly one holder is required (ADR-064 test 1)"
  log "loop '$loop': held by exactly one replica"
done

# Failover: SIGKILL the replica that holds each loop. The server drops its
# session, PostgreSQL releases the advisory lock, and the survivor takes it on
# its next try (ADR-064 test 2).
holder_log=""; holder_pid=""; survivor_log=""
if any_acquisition "$rep_b_dir/controlplane.log"; then
  for loop in "${loops[@]}"; do
    if loop_acquired_in "$loop" "$rep_b_dir/controlplane.log"; then
      holder_log="$rep_b_dir/controlplane.log"; holder_pid="$pid_b"
      survivor_log="$rep_c_dir/controlplane.log"
    fi
  done
fi
if [[ -z "$holder_log" ]]; then
  holder_log="$rep_c_dir/controlplane.log"; holder_pid="$pid_c"
  survivor_log="$rep_b_dir/controlplane.log"
fi
held_loops="$(acquisitions_in "$holder_log")"
log "killing the gate holder (pid $holder_pid), which held: $(echo "$held_loops" | tr '\n' ' ')"
kill -9 "$holder_pid" 2>/dev/null || true
# "Dead" means gone or zombie. A zombie has already exited and closed its
# sockets, so PostgreSQL has released its lock, but kill -0 still succeeds on
# it until its parent reaps it. The parent here is a subshell that has exited,
# so the process is reparented and may stay a zombie for a while (WSL init).
holder_dead() {
  local st
  st="$(ps -o stat= -p "$1" 2>/dev/null | tr -d '[:space:]')"
  [[ -z "$st" || "$st" == Z* ]]
}
wait_until 15 1 "the holder (pid $holder_pid) exits after SIGKILL" holder_dead "$holder_pid" \
  || fail "the holder (pid $holder_pid) survived SIGKILL (state: $(ps -o stat= -p "$holder_pid" 2>/dev/null || echo gone))"

while IFS= read -r loop; do
  [[ -n "$loop" ]] || continue
  wait_until 60 2 "the surviving replica takes over loop '$loop'" \
    loop_acquired_in "$loop" "$survivor_log" \
    || { cat "$survivor_log" >&2 || true; fail "the survivor never took over loop '$loop' after the holder was killed (ADR-064 test 2)"; }
  # One takeover is the only allowed second take: the holder took it once,
  # the survivor took it once. A third take would mean a loop restarted again.
  taken="$(count_acquisitions "$loop" "$rep_b_dir/controlplane.log" "$rep_c_dir/controlplane.log")"
  [[ "$taken" == "2" ]] \
    || fail "loop '$loop' was taken $taken times after failover; expected 2 (holder, then survivor)"
  log "loop '$loop': survivor took over with exactly one handover"
done <<<"$held_loops"

kill "$pid_b" "$pid_c" 2>/dev/null || true
"${compose[@]}" start control-plane >/dev/null || fail "could not restart the Compose control-plane after part 1"
wait_service_healthy control-plane 120 || fail "the Compose control-plane did not become healthy after part 1"
log "part 1 passed: exclusion held, the survivor took over, no loop ran twice beyond one handover"

# --- part 2: Byzantine relay and replay (ADR-064 tests 7 and 8) -------------
log "part 2: a verify-mode Agent, a forged DeployRequest and a replay"

# Quiesce the Compose providers so the verify-mode Agent below is the only
# schedulable candidate (same fixture as suite 60; restored by cleanup).
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null || fail "could not stop $svc for the candidate-set fixture"
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
  log "stopped for part 2: ${stopped_services[*]} (cleanup restores them)"
fi

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export for openinfra-dev failed"

# With on-chain scheduling (a run that includes suite 60 or 70 turns it on) the
# chain picks the provider and its candidate set has no liveness, so Agents left
# by earlier suites stay candidates. A zone unique to this run leaves this Agent
# as the only one (see suite 60's note on placement zones).
zone_75="e2e-75-$(date +%s)-$RANDOM"

agent_dir="$(mktemp -d)"
agent_port=50130
provider_id="$(E2E_AGENT_ZONE="$zone_75" start_chain_verify_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid")" \
  || fail "verify-mode agent failed to join/start"

# Probe: a push naming a lease that never existed is refused lease_absent once
# the light client has synced; before that it refuses chain_readiness. Retry
# on transport errors while the daemon starts.
wait_agent_synced() {
  local port="$1" waited=0 output rc
  while (( waited < 300 )); do
    set +e
    output="$(forge_deploy_push "$port" "e2e-multi-portal-probe" 999999999 2>&1)"
    rc=$?
    set -e
    case "$output" in
      *lease_absent*) return 0 ;;
      *chain_readiness*) sleep 5; waited=$((waited + 5)); continue ;;
    esac
    if (( rc == 2 )); then sleep 3; waited=$((waited + 3)); continue; fi
    log "unexpected verdict probing the agent's chain readiness: $output"
    return 1
  done
  log "the agent's light client did not sync within ${waited}s (residual #274)"
  return 1
}
wait_agent_synced "$agent_port" || fail "the verify-mode agent never synced"

create_user_output="$("$E2E_BIN_DIR/controlplane-admin" create-user "e2e-multi-portal")"
user_id="$(sed -n 's/^user_id: //p' <<<"$create_user_output")"
api_key="$(sed -n 's/^api_key: //p' <<<"$create_user_output" | awk '{print $1}')"
[[ "$user_id" =~ ^[0-9a-f-]{36}$ ]] || fail "create-user did not return a user_id"
[[ "$api_key" =~ ^oiu_[0-9a-f]{64}$ ]] || fail "create-user did not return an api_key"
register_cleanup "psql_exec \"DELETE FROM api_keys WHERE user_id='$user_id'; DELETE FROM users WHERE user_id='$user_id';\" >/dev/null 2>&1 || true"

deploy_image="registry.k8s.io/pause:3.9"
docker pull -q "$deploy_image" >/dev/null
deploy_image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$deploy_image")"

cd "$repo_root"
# Wait for the verify Agent's on-chain offer before submitting. The Agent logs
# "the finalized offer matches this Agent's inventory" once the finalized
# offer is in sync. Until then the chain has no candidate in this zone, and a
# submit sits in SCHEDULING with no provider (run 51022853166: 180 s, no
# provider). Waiting here turns that race into a named, bounded wait.
offer_wait_s=300
chain_offer_dump() {
  echo "offer: verify-mode Agent lines about the offer and provider state (last 20):" >&2
  grep -iE "offer|not Active|Active on chain|bond|announce|provider" "$agent_dir/start.log" 2>/dev/null | tail -20 >&2 || true
  echo "offer: providers row for $provider_id (status is the on-chain provider state as the Control Plane read it):" >&2
  psql_exec "SELECT provider_id, status, agent_endpoint FROM providers WHERE provider_id='$provider_id';" >&2 || true
  echo "offer: zone $zone_75 is set on this Agent's config (expect a non-empty zone line):" >&2
  grep -E "^  zone:" "$agent_dir/config.yaml" >&2 || true
}
if ! wait_until "$offer_wait_s" 3 "the verify agent's on-chain offer is finalized in sync" \
  grep -q "the finalized offer matches this Agent's inventory" "$agent_dir/start.log"; then
  chain_offer_dump
  fail "the verify agent's offer did not reach finalized state within ${offer_wait_s}s (dump above)"
fi
log "verify agent's on-chain offer is in sync; submitting"

submit_output="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" submit "$deploy_image_ref" 0.1 64 0 3600 --zone "$zone_75")"
workload_id="$(sed -n 's/^workload_id: //p' <<<"$submit_output")"
[[ "$workload_id" =~ ^[0-9a-f-]{36}$ ]] || fail "submit did not return a workload_id"
register_cleanup "psql_exec \"DELETE FROM workloads WHERE workload_id='$workload_id';\" >/dev/null 2>&1 || true"

# Placement evidence on failure (no secrets): where the Control Plane put the
# workload, and the last lines of both Agents. One failed run is enough to
# tell a placement miss (lease on another provider) from an Agent refusal.
placement_dump() {
  echo "placement: workloads row for $workload_id:" >&2
  psql_exec "SELECT state, COALESCE(provider_id,'-'), COALESCE(lease_id::text,'-'), COALESCE(error_code,'-') FROM workloads WHERE workload_id='$workload_id';" >&2 || true
  echo "placement: providers known to the Control Plane (endpoint, most recent first):" >&2
  psql_exec "SELECT agent_endpoint, provider_id FROM providers ORDER BY registered_at DESC LIMIT 8;" >&2 || true
  echo "verify-mode Agent (last 15 lines of $agent_dir/start.log):" >&2
  tail -15 "$agent_dir/start.log" >&2 || true
  echo "compose provider-agent (last 15 lines):" >&2
  "${compose[@]}" logs --tail 15 provider-agent >&2 2>/dev/null || true
}
if ! wait_until 180 2 "the verify-mode agent deploys the workload" \
  grep -q "deploy confirmation enqueued" "$agent_dir/start.log"; then
  placement_dump
  fail "the agent never deployed the workload (the lease is most likely placed on another provider; see the placement dump above)"
fi
wait_until 60 2 "workload $workload_id is RUNNING" workload_state_is "$workload_id" RUNNING \
  || fail "workload $workload_id is not RUNNING (state: $(workload_state "$workload_id"))"
placed_on="$(psql_exec "SELECT provider_id FROM workloads WHERE workload_id='$workload_id';" | tr -d '[:space:]')"
[[ "$placed_on" == "$provider_id" ]] \
  || { placement_dump; fail "the workload was placed on $placed_on, not on this suite's verify agent $provider_id (zone $zone_75)"; }

lease_id="$(psql_exec "SELECT lease_id FROM workloads WHERE workload_id='$workload_id';" | tr -d '[:space:]')"
[[ "$lease_id" =~ ^[0-9]+$ ]] || fail "the workload has no on-chain lease_id (lease_id='$lease_id')"

deployments_before="$(grep -c "deploy confirmation enqueued" "$agent_dir/start.log" || true)"

# Byzantine relay (ADR-064 test 7): a DeployRequest for this finalized lease
# but with a different image, i.e. a definition the chain never committed.
# The Agent must refuse it and start nothing. The forged push is sent straight
# to the Agent, the way a hostile relay would deliver it.
set +e
# Pinned by digest so the refusal comes from the resource-hash check this test
# targets, not from the Agent's tag check (ADR-052 Stage 0).
docker pull -q registry.k8s.io/pause:3.8 >/dev/null
byzantine_image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.8)"
byzantine_output="$(forge_deploy_push "$agent_port" "$workload_id" "$lease_id" "$byzantine_image_ref" 2>&1)"
byzantine_rc=$?
set -e
[[ "$byzantine_rc" != "2" ]] || fail "the forged push could not be delivered (transport): $byzantine_output"
grep -q "DEPLOY_REFUSED" <<<"$byzantine_output" \
  || fail "the Byzantine DeployRequest was not refused: $byzantine_output"
log "Byzantine relay refused: $byzantine_output"

# Replay (ADR-064 test 8): the original valid DeployRequest, re-sent for the
# already deployed lease. It must start nothing new.
set +e
replay_output="$(forge_deploy_push "$agent_port" "$workload_id" "$lease_id" "$deploy_image_ref" 2>&1)"
set -e
log "replay verdict: $replay_output"

sleep 5
deployments_after="$(grep -c "deploy confirmation enqueued" "$agent_dir/start.log" || true)"
[[ "$deployments_after" == "$deployments_before" ]] \
  || fail "the replay started a second deployment ($deployments_before -> $deployments_after confirmations)"
workload_state_is "$workload_id" RUNNING \
  || fail "the workload left RUNNING after the Byzantine push and the replay (state: $(workload_state "$workload_id"))"

log "part 2 passed: the Byzantine DeployRequest was refused, the replay started nothing, the workload stayed RUNNING"
log "all parts passed (exclusion, holder failover, Byzantine relay, replay)"
