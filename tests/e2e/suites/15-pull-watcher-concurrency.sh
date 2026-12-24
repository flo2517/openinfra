#!/usr/bin/env bash
# Suite 15: PQ4 on the real Agent. With on-chain scheduling and the Compose Agent in pull mode, two
# tenants' leases reach that Agent through its pull watcher. The first tenant's image is served by a
# registry that accepts the connection and never answers, so its pull hangs (the Agent gives it up
# after 30 s without progress). The second tenant's image is already on the host, so its deployment
# needs no pull. The second must reach RUNNING while the first is still deploying. The watcher's old
# serial pass could not do that: a hanging pull held every later lease until it gave up.
#
# Needs the Compose stack started with:
#   AGENT_CHAIN_MODE=pull OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED=true make dev-up
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent

[[ "$(control_plane_env OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED)" == "true" ]] \
  || fail "on-chain scheduling is off: start the stack with OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED=true"
wait_until 60 2 "the Compose Agent to name its chain mode" compose_agent_mode \
  || fail "the Compose Agent's log does not name its chain mode"
[[ "$(compose_agent_mode)" == "pull" ]] || fail "the Compose Agent runs in $(compose_agent_mode), and pull was needed"

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

hang_port=28300
hang_log="$test_dir/hang-registry.log"
python3 -u -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(128)
conns = []
n = 0
while True:
    c, _ = s.accept()
    conns.append(c)
    n += 1
    print("accepted %d" % n, flush=True)
' "$hang_port" >"$hang_log" 2>&1 &
hang_pid=$!
register_cleanup "kill $hang_pid >/dev/null 2>&1 || true; wait $hang_pid 2>/dev/null || true"
for _ in $(seq 1 50); do
  (exec 3<>"/dev/tcp/127.0.0.1/$hang_port") 2>/dev/null && break
  sleep 0.2
done

new_tenant() {
  local out
  out="$("$E2E_BIN_DIR/controlplane-admin" create-user "$1")"
  local uid key
  uid="$(sed -n 's/^user_id: //p' <<<"$out")"
  key="$(sed -n 's/^api_key: //p' <<<"$out" | awk '{print $1}')"
  [[ "$uid" =~ ^[0-9a-f-]{36}$ ]] || fail "create-user $1 returned no user_id"
  register_cleanup "psql_exec \"DELETE FROM api_keys WHERE user_id='$uid'; DELETE FROM users WHERE user_id='$uid';\" >/dev/null 2>&1 || true"
  printf '%s %s\n' "$uid" "$key"
}
read -r _slow_user slow_key <<<"$(new_tenant "e2e-pq4-slow")"
read -r _fast_user fast_key <<<"$(new_tenant "e2e-pq4-fast")"

slow_image="127.0.0.1:${hang_port}/hang@sha256:$(printf 'b%.0s' $(seq 1 64))"
fast_image="registry.k8s.io/pause:3.9"
docker pull -q "$fast_image" >/dev/null
fast_image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$fast_image")"

state_of() {
  OPENINFRA_API_KEY="$1" "$E2E_BIN_DIR/workloadctl" get "$2" 2>/dev/null | sed -n 's/^state: WORKLOAD_STATE_//p'
}

slow_out="$(OPENINFRA_API_KEY="$slow_key" "$E2E_BIN_DIR/workloadctl" submit "$slow_image" 0.1 64 0 300)"
slow_id="$(sed -n 's/^workload_id: //p' <<<"$slow_out")"
[[ "$slow_id" =~ ^[0-9a-f-]{36}$ ]] || fail "submit of the slow image returned no workload_id"
register_cleanup "release_workload \"$slow_key\" \"$slow_id\""

# The first lease is in flight once the Agent's pull has reached the hanging registry.
wait_until 120 2 "the slow image's pull to reach the hanging registry" \
  bash -c "grep -q accepted '$hang_log'" \
  || fail "the slow image's pull never reached the registry (see $hang_log)"
log "tenant A's pull is hanging: the registry has accepted a connection"

fast_out="$(OPENINFRA_API_KEY="$fast_key" "$E2E_BIN_DIR/workloadctl" submit "$fast_image_ref" 0.1 64 0 300)"
fast_id="$(sed -n 's/^workload_id: //p' <<<"$fast_out")"
[[ "$fast_id" =~ ^[0-9a-f-]{36}$ ]] || fail "submit of the fast image returned no workload_id"
register_cleanup "release_workload \"$fast_key\" \"$fast_id\""

# The second lease must reach RUNNING while the first is still deploying. If the first has
# failed by then, the second ran only after the first gave up: the serial pass this suite proves
# against.
second_running=0
for _ in $(seq 1 60); do
  fast_state="$(state_of "$fast_key" "$fast_id")"
  slow_state="$(state_of "$slow_key" "$slow_id")"
  if [[ "$fast_state" == "RUNNING" ]]; then
    second_running=1
    break
  fi
  if [[ "$slow_state" == "FAILED" || "$slow_state" == "STOPPED" ]]; then
    fail "tenant A's workload ended ($slow_state) before tenant B's reached RUNNING (B is $fast_state): the second lease waited for the first"
  fi
  sleep 2
done
[[ "$second_running" == "1" ]] || fail "tenant B's workload never reached RUNNING while A's pull hung (B: $fast_state, A: $slow_state)"
slow_state="$(state_of "$slow_key" "$slow_id")"
[[ "$slow_state" != "FAILED" && "$slow_state" != "STOPPED" ]] \
  || fail "tenant A's workload was already $slow_state when B ran"
log "PQ4 proof: tenant B's workload is RUNNING while tenant A's pull still hangs (A: $slow_state)"

release_workload "$fast_key" "$fast_id"
log "suite 15-pull-watcher-concurrency PASSED"
