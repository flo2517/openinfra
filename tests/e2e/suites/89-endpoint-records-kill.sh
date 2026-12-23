#!/usr/bin/env bash
# Suite 89: ADR-043 §2 K6, first piece -- the endpoint-record route, end to end,
# with the Control Plane STOPPED. When a step fails, the mailbox, Agent and
# validator logs, and the last chain snapshot, are printed.
#
#   1. a fresh Agent identity joins without the Control Plane (suite 85's steps:
#      register, bond, governance verification, activate);
#   2. the standalone mailbox runs with --endpoint-records (its own process, no
#      Control Plane, no database, no secret);
#   3. the Agent daemon runs in verify mode with AGENT_ENDPOINT_MAILBOXES pointing
#      at that mailbox and advertised_endpoint https://host.docker.internal:<port>; it signs
#      and publishes its record (PB1: no Control Plane needed);
#   4. the mailbox holds the record (GET 200);
#   5. the Go check reads it with the dashboard fallback off, the batched
#      live-provider read runs against the node, and the record's address is the
#      advertised one in host:port form (RR1). Dev option: the Agent is on loopback.
#
#   6. PART 2 (K6 row, ADR-043 §2, docs/adr/043-control-plane-optional-end-state.md
#      line 144, quoted): "Challenges are issued, proofs submitted, reputation
#      updated and rewards accrued". Three dev validators run with the fallback off
#      and the Control Plane stopped; each challenges the Agent at the record's
#      address and gets a full pass (steps 1 and 2 below); in every dimension a round
#      closes with three submissions and a full-pass score (step 3); the reputation
#      vector, read from finalized storage before and after, carries those scores
#      (step 4). An Agent that fails its challenges fails the suite. Rewards accrue only per settled lease (pallet-rewards
#      ProcessedLeases, a K2 to K5 workload), so this suite REPORTS the reward points
#      and does not assert them: the row is not complete until a lease is settled.
#
#   7. A live provider that publishes no record (the stack's own Agent) is scored
#      failed: a round closes at 0 with three submissions in every dimension, and its
#      reputation is 0 (step 5). This leaves that provider at 0 on the chain, so run
#      this suite last on a stack.
#
# Layout note: the mailbox and the Agent listen on 0.0.0.0 so the validator containers
# reach them through host.docker.internal (the mailbox's PUT route is then open on the
# host network: a dev run only). Steps 2, 3 and 5 wait at most 20, 30 and 25 minutes, so set
# E2E_SUITE_TIMEOUT_SECONDS=5400: a wait that runs out must reach its own failure
# message and logs, not the runner's timeout.
set -euo pipefail
# The checkout's VCS state can make a Go build refuse to run (run 51239128765).
export GOFLAGS="${GOFLAGS:+$GOFLAGS }-buildvcs=false"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

# Preflight (review after run 51235857352): everything this suite names must exist on
# the checked-out branch before the stack is started. A missing test, service or
# helper fails here in seconds, not after a 40-minute run.
preflight() {
  local missing=0 t svc
  for t in TestK6Assert TestK6NoRecord TestK6RecordReaderAgainstALiveMailbox TestK6Snapshot; do
    listed="$(cd "$repo_root/control-plane" && go test -list "^${t}\$" ./internal/networkvalidator/ 2>&1)" || true
    if ! grep -qx "$t" <<<"$listed"; then
      echo "preflight: test $t is not listed in control-plane/internal/networkvalidator. go test said:" >&2
      echo "$listed" | tail -n 5 >&2; missing=1
    fi
  done
  for svc in control-plane networkvalidator networkvalidator-2 networkvalidator-3; do
    if ! grep -q "^  ${svc}:\$" "$repo_root/deployments/docker-compose.yml"; then
      echo "preflight: compose service $svc is not in deployments/docker-compose.yml" >&2; missing=1
    fi
  done
  for f in tests/e2e/lib/common.sh deployments/docker-compose.yml; do
    [[ -f "$repo_root/$f" ]] || { echo "preflight: $f is missing" >&2; missing=1; }
  done
  (( missing == 0 )) || fail "preflight failed: the branch lacks a piece this suite names"
  log "preflight: all named tests, services and scripts are on this branch"
}
preflight

suite_name="89-endpoint-records-kill"
mailbox_port=28090
mailbox2_port=28092 # a "no record" verdict needs two mailboxes that answer (RR9d)
agent_port=28091
chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"

# On a failed step, print the logs a reviewer needs: the mailbox, the Agent and
# the validator's Go check.
dump_logs() {
  log "--- mailbox.log (tail) ---"; tail -n 40 "${mailbox_log:-/dev/null}" "${mailbox2_log:-/dev/null}" >&2 || true
  log "--- agent start.log (tail) ---"; tail -n 60 "${agent_log:-/dev/null}" >&2 || true
  # The tail above is all heartbeat errors once the Control Plane is down: the publisher's
  # lines (what was signed, PUT and its answer) are older, so pick them out too.
  log "--- agent endpoint and publish lines (last 60) ---"
  grep -iE 'endpoint|publish|signed|mailbox' "${agent_log:-/dev/null}" 2>/dev/null | tail -n 60 >&2 || true
  if [[ -n "${record_url:-}" ]]; then
    log "--- the mailbox now answers for the Agent's record: HTTP $(curl -s -o /dev/null -w '%{http_code}' "$record_url" 2>/dev/null || echo 000) ---"
  fi
  log "--- validator check (tail) ---"; tail -n 40 "${check_log:-/dev/null}" >&2 || true
  for svc in networkvalidator networkvalidator-2 networkvalidator-3; do
    log "--- $svc (tail) ---"; "${compose[@]}" logs --no-color --tail 60 "$svc" >&2 2>/dev/null || true
  done
  for f in k6-before.log k6-before.json k6-after.log k6-after.json k6-no-record.log; do
    [[ -s "${work_dir:-}/$f" ]] && { log "--- $f (tail) ---"; tail -n 120 "$work_dir/$f" >&2; }
  done
  return 0
}
fail_with_logs() { dump_logs; fail "$@"; }

# Is a compose service running? The list is read into a variable first: with
# pipefail, `ps | grep -q` can report "not running" for a service that is, when
# grep leaves before ps has finished writing.
svc_running() {
  local running
  running="$("${compose[@]}" ps --status running --services 2>/dev/null || true)"
  grep -qx "$1" <<<"$running"
}

ensure_shared_binaries
require_stack_up blockchain-node

# The kill: the Control Plane must not run during the body (cleanup restores it).
if svc_running control-plane; then
  "${compose[@]}" stop control-plane >/dev/null || fail "could not stop control-plane -- K6 needs it down"
  register_cleanup "${compose[*]} start control-plane >/dev/null 2>&1 || true"
fi
log "control-plane STOPPED for the K6 body"

work_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$work_dir\""
mailbox_log="$work_dir/mailbox.log"
mailbox2_log="$work_dir/mailbox2.log"
agent_log="$work_dir/agent.log"
check_log="$work_dir/check.log"

# --- the provider joins with no Control Plane (suite 85's steps) ---------------
agent_dir="$work_dir/agent"
mkdir -p "$agent_dir"
(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" init >/dev/null) || fail "agent-cli init failed"
prepare_agent_for_bonded_join "$agent_dir" "k6-agent" || fail "could not fund and point the K6 provider at the dev node"
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "no 64-hex account: '$agent_account'"

agent_step() {
  local step="$1"
  if ! last_out="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" "$step" 2>&1)"; then
    fail "agent-cli $step failed for $agent_account: $last_out"
  fi
  log "agent-cli $step: $last_out"
}
agent_step register
agent_step bond

validator_dir="$repo_root/deployments/local/validators"
verify_out="$(cd "$repo_root/control-plane" && SUBSTRATE_RPC_URL="$chain_rpc" \
  "$E2E_BIN_DIR/controlplane-admin" verify-provider "$agent_account" \
    --validator-key "$validator_dir/validator-key.pem" \
    --validator-key "$validator_dir/validator-2-key.pem" \
    --validator-key "$validator_dir/validator-3-key.pem" 2>&1)" \
  || fail "governance verification of the K6 provider failed: $verify_out"
log "governance verification: $verify_out"
agent_step activate
grep -qE '^(Activated|Already active)' <<<"$last_out" || fail "activate did not report Active: $last_out"

if svc_running control-plane; then
  fail "control-plane was running during K6 -- the row would not prove a no-CP publish"
fi

# --- the chain spec for verify mode (suite 60's pattern) -----------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$work_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export failed"

# --- configure the Agent daemon: verify mode, loopback listen, absolute state ---
(
  cd "$agent_dir"
  sed -i "s/^  listen_address: .*/  listen_address: 0.0.0.0:${agent_port}/" config.yaml
  sed -i "s#^  advertised_endpoint: ''#  advertised_endpoint: https://host.docker.internal:${agent_port}#" config.yaml
  sed -i "s|^  state_path: .*|  state_path: ${agent_dir}/.openinfra-state|" config.yaml
  sed -i "s/^  chain_mode: off$/  chain_mode: verify/" config.yaml
  sed -i "s|^  chain_spec_path: ''$|  chain_spec_path: '${chain_spec_path}'|" config.yaml
  grep -q "^  chain_mode: verify$" config.yaml || { echo "chain_mode was not set" >&2; exit 1; }
  grep -q "^  advertised_endpoint: https://host.docker.internal:${agent_port}$" config.yaml || { echo "advertised_endpoint was not set" >&2; exit 1; }
) || fail "could not configure the K6 Agent"

# --- the mailbox: its own process, the record route on -------------------------
if [[ ! -x "$E2E_BIN_DIR/mailbox" ]]; then
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox ) || fail "building the mailbox failed"
fi
start_mailbox() {
  local port="$1" log_file="$2" pid code
  ( exec "$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "0.0.0.0:${port}" \
      --endpoint-records --sweep-secs 0 ) >"$log_file" 2>&1 &
  pid=$!
  register_cleanup "kill $pid >/dev/null 2>&1 || true; wait $pid 2>/dev/null || true"
  # An unknown provider answers 503 for six minutes after a start (RR10a), then 404:
  # both mean the record route is up.
  for _ in $(seq 1 60); do
    code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}/endpoint-records/0000000000000000000000000000000000000000000000000000000000000000" || true)"
    if [[ "$code" == "404" || "$code" == "503" ]]; then
      log "mailbox up on :${port} with the endpoint-record route"
      return 0
    fi
    sleep 1
  done
  fail_with_logs "the mailbox did not answer on :${port}"
}
start_mailbox "$mailbox_port" "$mailbox_log"
start_mailbox "$mailbox2_port" "$mailbox2_log"

# --- the Agent daemon: publishes its record without a Control Plane -----------
eval "$(agent_server_tls_env)"
(
  cd "$agent_dir"
  exec env AGENT_ENDPOINT_MAILBOXES="http://127.0.0.1:${mailbox_port},http://127.0.0.1:${mailbox2_port}" \
    AGENT_ENDPOINT_INGRESS_KBPS=2000 AGENT_ENDPOINT_EGRESS_KBPS=1000 \
    "$E2E_BIN_DIR/agent-cli" start
) >"$agent_log" 2>&1 &
agent_pid=$!
register_cleanup "kill $agent_pid >/dev/null 2>&1 || true; wait $agent_pid 2>/dev/null || true"

# --- the mailbox holds the record (publisher tick 30 s; genesis retry 30 s) ----
record_url="http://127.0.0.1:${mailbox_port}/endpoint-records/${agent_account}"
record_ready=0
for _ in $(seq 1 180); do
  if [[ "$(curl -s -o /dev/null -w '%{http_code}' "$record_url")" == "200" ]]; then
    record_ready=1; break
  fi
  sleep 1
done
(( record_ready == 1 )) || fail_with_logs "the mailbox never held a record for $agent_account with the Control Plane stopped"
log "the mailbox holds the Agent's record with the Control Plane stopped"

# --- the Go check: fallback off, batched read, address from the record ---------
expect="host.docker.internal:${agent_port}"
if ! ( cd "$repo_root/control-plane" && \
    E2E_K6_MAILBOX="http://127.0.0.1:${mailbox_port}" \
    E2E_K6_ACCOUNT="$agent_account" E2E_K6_EXPECT_ENDPOINT="$expect" E2E_CHAIN_RPC="$chain_rpc" \
    go test ./internal/networkvalidator/ -run TestK6RecordReaderAgainstALiveMailbox -count=1 -v ) >"$check_log" 2>&1; then
  fail_with_logs "the validator's check failed: see the log above"
fi
grep -q -- "--- PASS: TestK6RecordReaderAgainstALiveMailbox" "$check_log" \
  || fail_with_logs "the validator's check did not pass (not run, or skipped)"
grep -q "keys skipped as undecodable" "$check_log" || fail_with_logs "the batched read's skipped count was not logged"

log "part 1 pass: the Agent published its record with the Control Plane stopped; the validator read it with the fallback off, and the batched read ran against the node"

# ============================ PART 2: K6 row ==================================
# Round length and the head come from the chain (100 blocks per round, ADR-047 §1).
head_number() {
  curl -s --max-time 10 -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"chain_getHeader","params":[]}' "$chain_rpc" \
    | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["result"]["number"],16))'
}
round_length=100
# Prints the current round, or fails: one RPC call that does not answer must not
# reach an arithmetic expression, where bash would stop the whole script.
current_round() {
  local head
  head="$(head_number 2>/dev/null)" || return 1
  [[ "$head" =~ ^[0-9]+$ ]] || return 1
  echo $(( head / round_length ))
}
start_round="$(current_round)" || fail_with_logs "could not read the chain's head"
log "round length $round_length blocks; the run starts in round $start_round"

provider_id="$(printf '%s' "$agent_account" | xxd -r -p | sha256sum | cut -d' ' -f1)"
[[ "$provider_id" =~ ^[0-9a-f]{64}$ ]] || fail "could not derive the provider_id"

# The snapshot helper: runs TestK6Snapshot for the rounds around the run.
snapshot() {
  local out="$1" from="$2" to="$3"
  ( cd "$repo_root/control-plane" && \
    E2E_CHAIN_RPC="$chain_rpc" E2E_K6_PROVIDER="$agent_account" \
    E2E_K6_OUT="$out" E2E_K6_ROUND_FROM="$from" E2E_K6_ROUND_TO="$to" \
    go test ./internal/networkvalidator/ -run TestK6Snapshot -count=1 -v )
}

# Step 4 (before): the reputation and reward state before any challenge.
before_snap="$work_dir/k6-before.json"
snapshot "$before_snap" "$start_round" "$((start_round + 3))" >"$work_dir/k6-before.log" 2>&1 \
  || fail_with_logs "step 4 (before): the finalized snapshot failed: see the log above"
log "step 4 (before) snapshot taken from finalized state"

# Reachability probe, for the log only: can a container with the validators' host
# mapping reach the mailbox and the Agent's port? The mailbox must answer 200. The
# Agent refuses a TLS client without a certificate, so an HTTP code says nothing
# about it: curl's exit code does (6, 7 and 28 mean the port was not reached).
probe() {
  docker run --rm --add-host=host.docker.internal:host-gateway curlimages/curl:8.11.1 \
    -sk -o /dev/null -w '%{http_code}' --max-time 10 "$1" 2>/dev/null
}
mailbox_probe="$(probe "http://host.docker.internal:${mailbox_port}/endpoint-records/${agent_account}")" || true
agent_rc=0; probe "https://host.docker.internal:${agent_port}/" >/dev/null || agent_rc=$?
case "$agent_rc" in
  6|7|28) agent_probe="NOT reached (curl exit $agent_rc)" ;;
  125|126|127) agent_probe="unknown (the probe container did not run)" ;;
  *) agent_probe="reached (curl exit $agent_rc)" ;;
esac
log "reachability from a container: mailbox GET code=${mailbox_probe:-none} (200 expected), Agent port ${agent_probe}"

# Steps 1 and 2: three validators with the fallback off and the mailbox set.
# networkvalidator-3 is in the multi-node compose profile: enable it, or the third validator never starts.
# Cleanup puts back the validators that ran before, with their own configuration: a
# later suite must not inherit "fallback off" and a mailbox that is gone.
validators_before=()
for svc in networkvalidator networkvalidator-2 networkvalidator-3; do
  if svc_running "$svc"; then validators_before+=("$svc"); fi
done
if (( ${#validators_before[@]} > 0 )); then
  register_cleanup "env -u VALIDATOR_ENDPOINT_MAILBOXES -u VALIDATOR_DASHBOARD_FALLBACK ${compose[*]} up -d --no-deps ${validators_before[*]} >/dev/null 2>&1 || true"
fi
export COMPOSE_PROFILES=multi-node
export VALIDATOR_ENDPOINT_MAILBOXES="http://host.docker.internal:${mailbox_port},http://host.docker.internal:${mailbox2_port}"
export VALIDATOR_DASHBOARD_FALLBACK=off
"${compose[@]}" up -d --no-deps networkvalidator networkvalidator-2 networkvalidator-3 >/dev/null \
  || fail_with_logs "could not start the three validators"
register_cleanup "${compose[*]} stop networkvalidator networkvalidator-2 networkvalidator-3 >/dev/null 2>&1 || true"

# Each check polls for up to 60 s: a validator logs its start lines a moment after
# `up -d` returns, and a single read right after it races that (run 51256365518).
wait_for_log() {
  local svc="$1" pattern="$2" i
  for i in $(seq 1 60); do
    logs_out="$("${compose[@]}" logs --no-color "$svc" 2>/dev/null || true)"
    if grep -q "$pattern" <<<"$logs_out"; then
      return 0
    fi
    sleep 1
  done
  return 1
}
for svc in networkvalidator networkvalidator-2 networkvalidator-3; do
  svc_up=0
  for _ in $(seq 1 60); do
    if svc_running "$svc"; then svc_up=1; break; fi
    sleep 1
  done
  (( svc_up == 1 )) || fail_with_logs "step 1 FAIL: $svc is not running"
  wait_for_log "$svc" "VALIDATOR_DASHBOARD_FALLBACK=off" \
    || fail_with_logs "step 1 FAIL: $svc did not start with the fallback off"
  wait_for_log "$svc" "endpoints from signed records" \
    || fail_with_logs "step 1 FAIL: $svc did not start the signed-record reader"
  log "step 1 pass: $svc is running with the fallback off and the signed-record reader"
done

# Step 2: each validator challenges the Agent at the record's address, and the Agent
# passes. A score of 0 (no record, dial failed, bad signature) does not count: only
# "score_bps=10000" shows that the Agent answered. awk reads all of its input, so a
# long log cannot break the pipe.
challenge_wait=1200 # a round is about 5 min
step_start=$SECONDS
challenged_ok=0
while (( SECONDS - step_start < challenge_wait )); do
  challenged_ok=0
  for svc in networkvalidator networkvalidator-2 networkvalidator-3; do
    logs_out="$("${compose[@]}" logs --no-color "$svc" 2>/dev/null || true)"
    passes="$(awk -v id="provider_id=${provider_id}" \
      'index($0, id) && /challenge scored/ && /score_bps=10000 / { n++ } END { print n + 0 }' <<<"$logs_out")"
    if (( passes > 0 )); then challenged_ok=$((challenged_ok + 1)); fi
  done
  (( challenged_ok == 3 )) && break
  sleep 5
done
(( challenged_ok == 3 )) || fail_with_logs "step 2 FAIL: only $challenged_ok of 3 validators got a full pass from the Agent"
log "step 2 pass: all three validators challenged the Agent at the record's address and it passed ($((SECONDS - step_start)) s)"

# Steps 3 and 4, read from finalized state: every dimension has a round closed with
# three submissions and a full-pass score, and the reputation vector carries it.
close_wait=1800 # a round closes within three rounds of its end, about 15 min
step_start=$SECONDS
round_closed=0
after_snap="$work_dir/k6-after.json"
while (( SECONDS - step_start < close_wait )); do
  if end_round="$(current_round)" \
     && snapshot "$after_snap" "$start_round" "$end_round" >"$work_dir/k6-after.log" 2>&1 \
     && ( cd "$repo_root/control-plane" && E2E_K6_BEFORE="$before_snap" E2E_K6_AFTER="$after_snap" \
          go test ./internal/networkvalidator/ -run TestK6Assert -count=1 -v ) >"$work_dir/k6-assert.log" 2>&1; then
    round_closed=1; break
  fi
  sleep 30
done
cat "$work_dir/k6-assert.log" >&2 2>/dev/null || true
(( round_closed == 1 )) || fail_with_logs "steps 3 and 4 FAIL: see the assertion above and the last snapshot below"
grep -q -- "--- PASS: TestK6Assert" "$work_dir/k6-assert.log" || fail_with_logs "steps 3 and 4 FAIL: the assertion was skipped"
log "steps 3 and 4 pass: every dimension closed with 3 submissions and a full pass, and the reputation carries it ($((SECONDS - step_start)) s)"
# Step 5: a live provider with no record is marked down. The validators wait ten
# minutes before a provider they only just saw is scored for it (RR9b), then a round
# has to end and close.
no_record_wait=1500
step_start=$SECONDS
marked_down=0
while (( SECONDS - step_start < no_record_wait )); do
  if end_round="$(current_round)" \
     && ( cd "$repo_root/control-plane" && E2E_CHAIN_RPC="$chain_rpc" E2E_K6_PROVIDER="$agent_account" \
          E2E_K6_MAILBOX="http://127.0.0.1:${mailbox_port}" \
          E2E_K6_ROUND_FROM="$start_round" E2E_K6_ROUND_TO="$end_round" \
          go test ./internal/networkvalidator/ -run TestK6NoRecord -count=1 -v ) >"$work_dir/k6-no-record.log" 2>&1 \
     && grep -q -- "--- PASS: TestK6NoRecord" "$work_dir/k6-no-record.log"; then
    marked_down=1; break
  fi
  sleep 30
done
(( marked_down == 1 )) || fail_with_logs "step 5 FAIL: no live provider without a record had a round closed at 0 in every dimension"
cat "$work_dir/k6-no-record.log" >&2
log "step 5 pass: a live provider that publishes no record is scored 0 by three validators ($((SECONDS - step_start)) s)"
log "K6 row: reward points are reported above; rewards need a settled lease, which suite 90's K6 row covers"
