#!/usr/bin/env bash
# Suite 00: the full target lifecycle against the real Compose stack --
# Join -> ACTIVE -> offer -> lease -> deploy -> observe -> stop -> reward.
# Single provider, single tenant, no injected failures: this is the
# baseline every other suite in tests/e2e/ builds on top of. Historically
# this suite's content was the entirety of tests/e2e/run.sh (issue #117);
# it now lives here as one suite among several, run.sh dispatches it.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# --- Join + heartbeat (issue #16) ---------------------------------------
provider_id=""
(
  cd "$test_dir"
  "$E2E_BIN_DIR/agent-cli" init --chain-mode off >/dev/null
)
eval "$(agent_client_tls_env)"
# A bonded join needs a chain source and funds (ADR-036 §1, ADR-049): see
# prepare_agent_for_bonded_join in lib/common.sh.
prepare_agent_for_bonded_join "$test_dir" "e2e-happy-path-agent" || fail "could not prepare the suite agent for a bonded join"

join_output="$(agent_join_with_retry "$test_dir")" || fail "join did not succeed after 5 attempts"
provider_id="$(sed -n 's/^Provider ACTIVE: //p' <<<"$join_output")"
[[ "$provider_id" =~ ^[0-9a-f]{64}$ ]] || fail "join did not report a valid provider_id"
register_cleanup "redis_exec DEL \"openinfra:heartbeat:$provider_id\" >/dev/null 2>&1 || true"
register_cleanup "psql_exec \"DELETE FROM provider_chain_registrations WHERE provider_id='$provider_id'; DELETE FROM provider_join_completions WHERE provider_id='$provider_id'; DELETE FROM provider_join_challenges WHERE provider_id='$provider_id'; DELETE FROM providers WHERE provider_id='$provider_id';\" >/dev/null 2>&1 || true"

heartbeat_output="$(cd "$test_dir" && timeout 20s "$E2E_BIN_DIR/agent-cli" heartbeat)"
grep -q "Provider ACTIVE: $provider_id (heartbeat 1)" <<<"$heartbeat_output" || fail "heartbeat did not report ACTIVE"
[[ "$(redis_exec HGET "openinfra:heartbeat:$provider_id" sequence | tr -d '\r')" == "1" ]] || fail "heartbeat sequence not cached in Redis"
heartbeat_ttl_positive "$provider_id" || fail "heartbeat TTL not positive after heartbeat"

log "Join + Heartbeat passed for $provider_id"

# --- offer (ADR: resource-market reconciler mirrors capacity on-chain) --
# Checked against *some* provider in the stack (not necessarily
# $provider_id above). Since ADR-049 §2 (issue #337) the Control Plane no
# longer publishes offers: each Agent publishes its own at the end of a join
# that has a chain source (this suite's agents do, see
# prepare_agent_for_bonded_join) and the always-on Compose provider-agent
# (chain_mode off, no chain source) does not.
overview_url="${E2E_DASHBOARD_URL:-http://127.0.0.1:8080}/api/v1/overview"
wait_until 90 3 "at least one provider has a found on-chain offer on /api/v1/overview" \
  bash -c "curl -fsS '$overview_url' | grep -q '\"offer\":{\"found\":true'" \
  || fail "no provider in the stack has a found on-chain offer (offer reconciliation)"
log "Offer observed via $overview_url"

# --- dashboard RBAC + tenant isolation (issue #76) ----------------------
cd "$repo_root/control-plane"
E2E_DASHBOARD_URL="${E2E_DASHBOARD_URL:-http://127.0.0.1:8080}" \
E2E_GRPC_ADDR="${CONTROL_PLANE_GRPC_ADDR:-127.0.0.1:50051}" \
E2E_COMPOSE="${compose[*]}" \
  go test -tags e2e -count=1 -timeout 10m -run 'TestE2E' ./internal/dashboard/
log "Dashboard RBAC + tenant isolation passed"

# --- SubmitWorkload -> lease -> deploy -> RUNNING (issue #117) ----------
# Deployed onto a second, disposable provider this suite joins itself in pull
# (start_chain_mode_agent), not the always-on Compose provider-agent --
# even though that agent is already ACTIVE and would save a join. This is
# how the original pre-restructure tests/e2e/run.sh's "second provider"
# already worked, and is kept for the same reason: it gives the suite a
# provider it fully owns and controls (registered fresh, cleaned up
# unconditionally), independent of whatever else is scheduled onto the
# shared Compose agent by other suites or tests running in the same
# session (notably control-plane/internal/dashboard's own e2e_rbac_test.go,
# exercised a few lines above this). While developing this suite matrix
# this same independence also incidentally routed around two real
# Provider Agent bugs this session found and fixed directly
# (BollardEngine::connect() not honoring a tcp:// DOCKER_HOST, and
# get_status() hard-erroring instead of reporting a clean status for a
# container-less/just-removed workload -- see provider-agent/crates/
# agent-executor/src/lib.rs and the follow-up issue filed alongside this
# suite matrix for what's still open) -- the Compose agent path is
# confirmed working now too (both are exercised across this suite
# matrix), but there is no reason to give this suite two live providers
# to reason about when one, fully owned, is simpler and already proves
# the same lease->deploy->RUNNING pipeline.
# The deploy Agent runs in pull, as the Compose Agent does: the Control Plane
# refuses an off-mode provider, so an off Agent here would never take the
# deployment. It gets the same mailbox and chain spec as suite 83's pull Agent.
chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
deploy_chain_spec="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$deploy_chain_spec" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export for openinfra-dev failed"
deploy_mailbox_port=28100
( "$E2E_BIN_DIR/mailbox" --chain "$chain" --listen "127.0.0.1:${deploy_mailbox_port}" --max-leases 64 --sweep-secs 10 ) \
  >"$test_dir/mailbox.log" 2>&1 &
deploy_mailbox_pid=$!
register_cleanup "kill $deploy_mailbox_pid >/dev/null 2>&1 || true; wait $deploy_mailbox_pid 2>/dev/null || true"
deploy_agent_dir="$(mktemp -d)"
deploy_provider_id="$(E2E_AGENT_ZONE=e2e-zone-a start_chain_mode_agent "$deploy_agent_dir" 50098 "$deploy_chain_spec" "$deploy_agent_dir/agent.pid" "pull" "http://127.0.0.1:${deploy_mailbox_port}")" \
  || fail "deploy agent failed to join/start in pull"

create_user_output="$("$E2E_BIN_DIR/controlplane-admin" create-user "e2e-happy-path")"
deploy_user_id="$(sed -n 's/^user_id: //p' <<<"$create_user_output")"
deploy_api_key="$(sed -n 's/^api_key: //p' <<<"$create_user_output" | awk '{print $1}')"
[[ "$deploy_user_id" =~ ^[0-9a-f-]{36}$ ]] || fail "create-user did not return a user_id"
[[ "$deploy_api_key" =~ ^oiu_[0-9a-f]{64}$ ]] || fail "create-user did not return an api_key"
register_cleanup "psql_exec \"DELETE FROM api_keys WHERE user_id='$deploy_user_id'; DELETE FROM users WHERE user_id='$deploy_user_id';\" >/dev/null 2>&1 || true"

# A small, well-known image pinned by digest (validateSubmission requires
# it). registry.k8s.io/pause, not alpine/nginx: the Agent's executor runs
# every container with cap_drop=ALL + no-new-privileges, and pause's whole
# job is to sit idle forever with zero privileges.
deploy_image="registry.k8s.io/pause:3.9"
docker pull -q "$deploy_image" >/dev/null
deploy_image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$deploy_image")"

cd "$repo_root"
submit_output="$(OPENINFRA_API_KEY="$deploy_api_key" "$E2E_BIN_DIR/workloadctl" submit "$deploy_image_ref" 0.1 64 0 300 --zone e2e-zone-a)"
deploy_workload_id="$(sed -n 's/^workload_id: //p' <<<"$submit_output")"
[[ "$deploy_workload_id" =~ ^[0-9a-f-]{36}$ ]] || fail "submit did not return a workload_id"
grep -q "state: WORKLOAD_STATE_REQUESTED" <<<"$submit_output" || fail "submit did not report REQUESTED"
register_cleanup "psql_exec \"DELETE FROM workloads WHERE workload_id='$deploy_workload_id';\" >/dev/null 2>&1 || true"

# The full REQUESTED -> SCHEDULING -> LEASE_PENDING -> LEASED -> DEPLOYING
# -> RUNNING pipeline crosses two on-chain finality waits; 90 x 3s gives it
# generous room without hanging forever on a genuine regression.
deploy_state="" get_output="" deploy_container_id="" deploy_provider_id=""
for _ in $(seq 1 90); do
  get_output="$(OPENINFRA_API_KEY="$deploy_api_key" "$E2E_BIN_DIR/workloadctl" get "$deploy_workload_id")"
  deploy_state="$(sed -n 's/^state: //p' <<<"$get_output")"
  deploy_container_id="$(sed -n 's/^container_id: //p' <<<"$get_output")"
  deploy_provider_id="$(sed -n 's/^provider_id: //p' <<<"$get_output")"
  [[ "$deploy_state" == "WORKLOAD_STATE_RUNNING" || "$deploy_state" == "WORKLOAD_STATE_FAILED" ]] && break
  sleep 3
done
# Registered after the workload's row DELETE, so it runs before the row goes:
# release_workload stops the workload through the Control Plane and waits for
# the Agent to release its capacity, and only then removes the container (#152).
# If the loop below fails, cleanup still releases the workload.
register_cleanup "release_workload \"$deploy_api_key\" \"$deploy_workload_id\""
[[ "$deploy_state" == "WORKLOAD_STATE_RUNNING" ]] || fail "workload $deploy_workload_id never reached RUNNING (last state: $deploy_state; $get_output)"
[[ -n "$deploy_container_id" ]] || fail "RUNNING workload has no container_id"
[[ -n "$deploy_provider_id" ]] || fail "RUNNING workload has no provider_id"
[[ "$(docker inspect --format='{{.State.Running}}' "$deploy_container_id")" == "true" ]] || fail "reported container is not actually running"

log "Lease + Deploy -> RUNNING passed for workload $deploy_workload_id (container $deploy_container_id on provider $deploy_provider_id)"

# --- observe: reward points readable on-chain (pallet-rewards) ---------
onchain_url="${E2E_DASHBOARD_URL:-http://127.0.0.1:8080}/api/v1/provider/$deploy_provider_id/onchain"
onchain_output="$(curl -fsS "$onchain_url")" || fail "provider onchain endpoint unreachable"
grep -q '"available":true' <<<"$onchain_output" || fail "provider onchain earnings read unavailable: $onchain_output"
# A short-lived local devnet reward-accrual cadence is validator-round
# based (ADR-013): this only asserts the read path works end to end, not
# that RewardPoints > 0 -- see tests/e2e/AGENTS.md for why balance-growth
# is out of scope for this suite's timebox.
grep -q '"reward_points"' <<<"$onchain_output" || fail "provider onchain response missing reward_points"
log "Reward Points observable via $onchain_url: $onchain_output"

# --- a stop is not delayed by another tenant's slow deployment ----------
# A second tenant submits a workload whose image is served by a registry that
# accepts the connection and never answers, so its pull hangs (about 70 s,
# measured by hand). That attempt is still in flight when the stop starts and
# when the stop ends. The stop must finish within 30 s, and the Control Plane's
# log must show that attempt in flight at the stop's end, or this check proves
# nothing.
hang_port=28200
python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(128)
conns = []
while True:
    c, _ = s.accept()
    conns.append(c)
' "$hang_port" >"$test_dir/hang-registry.log" 2>&1 &
hang_pid=$!
register_cleanup "kill $hang_pid >/dev/null 2>&1 || true; wait $hang_pid 2>/dev/null || true"
for _ in $(seq 1 50); do
  (exec 3<>"/dev/tcp/127.0.0.1/$hang_port") 2>/dev/null && break
  sleep 0.2
done
# The other tenant's workload runs on a second Agent that this suite owns, in
# its own zone: the two Agents share no lock, and each workload lands only on
# its own Agent (a zoned workload is placed only in that zone).
hang_agent_dir="$(mktemp -d)"
hang_agent_provider_id="$(E2E_AGENT_ZONE=e2e-zone-b start_chain_mode_agent "$hang_agent_dir" 50099 "$deploy_chain_spec" "$hang_agent_dir/agent.pid" "pull" "http://127.0.0.1:${deploy_mailbox_port}")" \
  || fail "second agent failed to join/start in pull"
noisy_output="$("$E2E_BIN_DIR/controlplane-admin" create-user "e2e-happy-path-noisy")"
noisy_user_id="$(sed -n 's/^user_id: //p' <<<"$noisy_output")"
noisy_api_key="$(sed -n 's/^api_key: //p' <<<"$noisy_output" | awk '{print $1}')"
[[ "$noisy_user_id" =~ ^[0-9a-f-]{36}$ ]] || fail "create-user did not return a user_id for the second tenant"
register_cleanup "psql_exec \"DELETE FROM api_keys WHERE user_id='$noisy_user_id'; DELETE FROM users WHERE user_id='$noisy_user_id';\" >/dev/null 2>&1 || true"
noisy_image="127.0.0.1:${hang_port}/hang@sha256:$(printf 'a%.0s' $(seq 1 64))"
noisy_submit="$(OPENINFRA_API_KEY="$noisy_api_key" "$E2E_BIN_DIR/workloadctl" submit "$noisy_image" 0.1 64 0 300 --zone e2e-zone-b)"
noisy_workload_id="$(sed -n 's/^workload_id: //p' <<<"$noisy_submit")"
[[ "$noisy_workload_id" =~ ^[0-9a-f-]{36}$ ]] || fail "submit did not return a workload_id for the second tenant"
register_cleanup "psql_exec \"DELETE FROM workloads WHERE workload_id='$noisy_workload_id';\" >/dev/null 2>&1 || true"
register_cleanup "release_workload \"$noisy_api_key\" \"$noisy_workload_id\""
cp_container="$(service_container_id control-plane)"
# Wait until its attempt has started, then stop: the attempt is in flight.
noisy_started=0
for _ in $(seq 1 60); do
  noisy_started="$(docker logs "$cp_container" 2>&1 | grep "deployment attempt started" | grep -c "workload_id=$noisy_workload_id" || true)"
  [[ "$noisy_started" -ge 1 ]] && break
  sleep 0.5
done
[[ "$noisy_started" -ge 1 ]] || fail "the second tenant's workload $noisy_workload_id never started a deployment attempt"

# --- stop: explicit StopWorkload -> STOPPED, not just cleanup ----------
stop_since_ns="$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"
stop_started="$(date +%s)"
OPENINFRA_API_KEY="$deploy_api_key" "$E2E_BIN_DIR/workloadctl" stop "$deploy_workload_id" >/dev/null
stop_state=""
for _ in $(seq 1 20); do
  stop_state="$(OPENINFRA_API_KEY="$deploy_api_key" "$E2E_BIN_DIR/workloadctl" get "$deploy_workload_id" 2>/dev/null | sed -n 's/^state: //p')" || true
  [[ "$stop_state" == "WORKLOAD_STATE_STOPPED" || "$stop_state" == "WORKLOAD_STATE_FAILED" ]] && break
  sleep 3
done
[[ "$stop_state" == "WORKLOAD_STATE_STOPPED" ]] || fail "workload $deploy_workload_id never reached STOPPED (last state: $stop_state)"
stop_until_ns="$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"
stop_elapsed=$(( $(date +%s) - stop_started ))
(( stop_elapsed <= 30 )) || fail "stop took ${stop_elapsed}s while another tenant's deployment was failing (limit 30s)"
# The attempt counts when it started before the stop began and had not failed
# by the time the stop ended: a failure logged after stop_end, or none yet.
# Timestamps are full precision (docker's RFC 3339 nanoseconds).
noisy_overlaps="$(docker logs --timestamps "$cp_container" 2>&1 | awk -v id="workload_id=$noisy_workload_id" -v since="$stop_since_ns" -v stop_end="$stop_until_ns" '
  index($0, id) == 0 { next }
  /deployment attempt started/ { if (open == "") open = $1; next }
  /will retry/ { if (open != "" && open <= since && $1 > stop_end) n++; open = ""; next }
  END { if (open != "" && open <= since) n++; print n + 0 }')"
[[ "$noisy_overlaps" -ge 1 ]] || fail "no attempt of the second tenant's workload was in flight across the stop ($stop_since_ns to $stop_until_ns), so the check proves nothing"
log "Stop of $deploy_workload_id took ${stop_elapsed}s with $noisy_overlaps attempt(s) of another tenant still in flight at its end"
# 90s: registry.k8s.io/pause has no SIGTERM handler (its entire job is to
# sit idle), so bollard's stop_container grace period (agent-executor's
# StopContainerOptions{t: 10}) routinely runs its full 10s before Docker
# SIGKILLs it, on top of remove_container and the gRPC round trip --
# confirmed live, twice, on a busy stack: 20s and then 40s each flaked
# here even though the container was, in fact, removed correctly a few
# seconds later both times. Generous on purpose rather than chasing the
# exact number further -- this check's job is to catch a genuine leak,
# not to pin down this host's exact Docker stop latency.
wait_until 90 1 "container $deploy_container_id removed after stop" \
  bash -c "! docker inspect \"$deploy_container_id\" >/dev/null 2>&1" \
  || fail "container $deploy_container_id still present after StopWorkload reported STOPPED"

log "Stop passed: workload $deploy_workload_id STOPPED and container $deploy_container_id removed"

# --- idempotence: re-driving Stop on an already-stopped workload -------
restop_output="$(OPENINFRA_API_KEY="$deploy_api_key" "$E2E_BIN_DIR/workloadctl" stop "$deploy_workload_id" 2>&1)" || true
restop_state="$(OPENINFRA_API_KEY="$deploy_api_key" "$E2E_BIN_DIR/workloadctl" get "$deploy_workload_id" | sed -n 's/^state: //p')"
[[ "$restop_state" == "WORKLOAD_STATE_STOPPED" ]] || fail "re-driving stop mutated a STOPPED workload's state (got $restop_state): $restop_output"
container_count="$(psql_exec "SELECT count(*) FROM workloads WHERE workload_id='$deploy_workload_id';" | tr -d '[:space:]')"
[[ "$container_count" == "1" ]] || fail "re-driving stop duplicated the workload row (count=$container_count)"

log "Idempotence passed: re-driving Stop on workload $deploy_workload_id caused no duplicate row/state change"

echo "E2E happy-path suite PASSED"
