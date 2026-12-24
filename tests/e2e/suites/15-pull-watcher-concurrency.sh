#!/usr/bin/env bash
# Suite 15: PQ4, PQ13 and PQ15 on the real Agent, with on-chain scheduling and the Compose Agent in
# pull mode, so every lease reaches the Agent through its pull watcher.
#
#   PQ13  One tenant submits two images served by a registry that accepts the connection and never
#         answers: both hang and take the provider's two work slots. A third tenant's image is already
#         on the host. It must reach RUNNING within 120 s, so the wait is bounded. Then each hung pull
#         must give up with the 30 s no-progress error about 30 s after its first attempt.
#         PQ13 at unit level (eight deploy tasks, four pull slots) is covered by agent-chain tests.
#   PQ4   The same proof, in its serial form: the old watcher held every later lease behind a hang.
#   PQ15  A hanging lease gives up after 30 s without progress, its record is Failed, and the lease
#         is tried again (the registry sees a new connection), not left tracked forever.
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
  local out uid key
  out="$("$E2E_BIN_DIR/controlplane-admin" create-user "$1")"
  uid="$(sed -n 's/^user_id: //p' <<<"$out")"
  key="$(sed -n 's/^api_key: //p' <<<"$out" | awk '{print $1}')"
  [[ "$uid" =~ ^[0-9a-f-]{36}$ ]] || fail "create-user $1 returned no user_id"
  register_cleanup "psql_exec \"DELETE FROM api_keys WHERE user_id='$uid'; DELETE FROM users WHERE user_id='$uid';\" >/dev/null 2>&1 || true"
  printf '%s\n' "$key"
}
slow_key_1="$(new_tenant "e2e-pq13-slow-1")"
fast_key="$(new_tenant "e2e-pq13-fast")"

fast_image="registry.k8s.io/pause:3.9"
docker pull -q "$fast_image" >/dev/null
fast_image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$fast_image")"

state_of() {
  OPENINFRA_API_KEY="$1" "$E2E_BIN_DIR/workloadctl" get "$2" 2>/dev/null | sed -n 's/^state: WORKLOAD_STATE_//p'
}

submit_slow() {
  local key="$1" digit="$2" out wid
  out="$(OPENINFRA_API_KEY="$key" "$E2E_BIN_DIR/workloadctl" submit "127.0.0.1:${hang_port}/hang@sha256:$(printf "$digit%.0s" $(seq 1 64))" 0.1 64 0 300)"
  wid="$(sed -n 's/^workload_id: //p' <<<"$out")"
  [[ "$wid" =~ ^[0-9a-f-]{36}$ ]] || fail "submit of a slow image returned no workload_id"
  register_cleanup "release_workload \"$key\" \"$wid\""
  printf '%s\n' "$wid"
}
slow_ids=()
slow_ids+=("$(submit_slow "$slow_key_1" b)")
slow_ids+=("$(submit_slow "$slow_key_1" c)")

# The two slow pulls are in flight once the registry has accepted two connections. The Control
# Plane allows two work steps per provider (defaultPerProviderSlots), so two hung pulls take both.
wait_until 180 2 "the two slow pulls to reach the hanging registry" \
  bash -c "[[ \$(grep -c accepted '$hang_log') -ge 2 ]]" \
  || fail "fewer than two slow pulls reached the registry (see $hang_log)"
log "PQ13: two slow pulls hang on the Agent and hold both of the provider's work slots"

fast_out="$(OPENINFRA_API_KEY="$fast_key" "$E2E_BIN_DIR/workloadctl" submit "$fast_image_ref" 0.1 64 0 300)"
fast_id="$(sed -n 's/^workload_id: //p' <<<"$fast_out")"
[[ "$fast_id" =~ ^[0-9a-f-]{36}$ ]] || fail "submit of the fast image returned no workload_id"
register_cleanup "release_workload \"$fast_key\" \"$fast_id\""

# PQ13: with both work slots held by hung pulls, the third tenant must still reach RUNNING within a
# bound, once a hung pull gives up and frees its slot. The bound is 120 s from the third tenant's
# submit: the hung pulls fail at about 30 s, and the slot is then given to the waiting tenant.
fast_started="$(date +%s)"
fast_state=""
for _ in $(seq 1 60); do
  fast_state="$(state_of "$fast_key" "$fast_id")"
  if [[ "$fast_state" == "RUNNING" ]]; then
    break
  fi
  sleep 2
done
fast_waited=$(( $(date +%s) - fast_started ))
[[ "$fast_state" == "RUNNING" ]] || fail "the third tenant did not reach RUNNING within 120 s while two hung pulls held the provider's slots (state: ${fast_state:-none})"
log "PQ13 proof: the third tenant reached RUNNING ${fast_waited} s after its submit, while two hung pulls held both slots first"

# The hung pulls now end on their own. Each must fail with the first-event error, about 30 s after
# its first attempt, and not by a cancel from this suite (the cleanup runs after these checks).
slow_gave_up() { [[ "$(state_of "$(slow_key_for "$1")" "${slow_ids[$1]}")" == FAILED ]]; }
cp_container="$(service_container_id control-plane)"
for i in "${!slow_ids[@]}"; do
  wid="${slow_ids[$i]}"
  wait_until 120 2 "hung pull $i to give up" slow_gave_up "$i" \
    || fail "hung pull $i did not give up within 120 s (it is not failed, so the 30 s limit is not shown)"
  logs="$(docker logs --timestamps "$cp_container" 2>&1 || true)"
  started="$(grep -F "workload deployment attempt started workload_id=$wid attempt=1" <<<"$logs" | head -1 || true)"
  given_up="$(grep -F "workload step will retry workload_id=$wid " <<<"$logs" | grep -F "attempt=1 " | head -1 || true)"
  [[ -n "$started" && -n "$given_up" ]] || fail "hung pull $i: the Control Plane log has no first attempt and failure for $wid"
  grep -qF "no progress for 30s pulling image" <<<"$given_up" \
    || fail "hung pull $i failed, but not with the 30 s no-progress error: $given_up"
  started_s="$(date -d "${started%% *}" +%s.%N)"
  given_up_s="$(date -d "${given_up%% *}" +%s.%N)"
  gap="$(awk -v a="$given_up_s" -v b="$started_s" 'BEGIN { printf "%.1f", a - b }')"
  awk -v g="$gap" 'BEGIN { exit !(g >= 25 && g <= 45) }' \
    || fail "hung pull $i gave up $gap s after its first attempt; the 30 s limit should show about 30 s"
  log "PQ13 proof: hung pull $i gave up $gap s after its first attempt with the 30 s no-progress error"
done

# PQ15: a pull that gives up leaves its record Failed without a container; the lease is tried again,
# so the registry sees a new connection after the first ones end.
accepted_now="$(grep -c accepted "$hang_log")"
wait_until 240 3 "a hanging lease to be tried again after its pull gave up" \
  bash -c "[[ \$(grep -c accepted '$hang_log') -gt $accepted_now ]]" \
  || fail "no hanging lease was tried again after its pull gave up (the lease stayed tracked, PQ15); see $hang_log"
log "PQ15 proof: a hanging lease was tried again after its pull gave up (connections: $(grep -c accepted "$hang_log"))"

release_workload "$fast_key" "$fast_id"
log "suite 15-pull-watcher-concurrency PASSED"
