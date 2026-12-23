#!/usr/bin/env bash
# Suite 96: ADR-043 §2 K6, first piece -- the endpoint-record route, end to end,
# with the Control Plane STOPPED. DRAFT: written in a sandbox without Docker. Its
# first live run (the E2E job) is the evidence; when a step fails, the mailbox,
# Agent and validator logs are printed.
#
#   1. a fresh Agent identity joins without the Control Plane (suite 85's steps:
#      register, bond, governance verification, activate);
#   2. the standalone mailbox runs with --endpoint-records (its own process, no
#      Control Plane, no database, no secret);
#   3. the Agent daemon runs in verify mode with AGENT_ENDPOINT_MAILBOXES pointing
#      at that mailbox and advertised_endpoint https://127.0.0.1:<port>; it signs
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
#      address (step 1 and 2 below); three submissions are on chain and a round
#      closes (step 3); the reputation vector is read from finalized storage before
#      and after (step 4). Rewards accrue only per settled lease (pallet-rewards
#      ProcessedLeases, a K2 to K5 workload), so this suite REPORTS the reward points
#      and does not assert them: the row is not complete until a lease is settled.
#
# Layout note: the mailbox and the Agent listen on 0.0.0.0 so the validator containers
# reach them through host.docker.internal (the mailbox's PUT route is then open on the
# host network: a dev run only). The run needs E2E_SUITE_TIMEOUT_SECONDS of about 3000
# (the default 1800 is shorter than two rounds plus start-up).
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

# Preflight (review after run 51235857352): everything this suite names must exist on
# the checked-out branch before the stack is started. A missing test, service or
# helper fails here in seconds, not after a 40-minute run.
preflight() {
  local missing=0 t svc
  for t in TestK6Assert TestK6RecordReaderAgainstALiveMailbox TestK6Snapshot; do
    # -buildvcs=false: the checkout's VCS state can make go test refuse to build, and
    # that must not read as "test missing" (run 51239128765 did exactly that).
    listed="$(cd "$repo_root/control-plane" && go test -buildvcs=false -list "^${t}\$" ./internal/networkvalidator/ 2>&1)" || true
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

suite_name="96-endpoint-records-kill"
mailbox_port=28090
agent_port=28091
chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"

# On a failed step, print the logs a reviewer needs: the mailbox, the Agent and
# the validator's Go check.
dump_logs() {
  log "--- mailbox.log (tail) ---"; tail -n 40 "${mailbox_log:-/dev/null}" >&2 || true
  log "--- agent start.log (tail) ---"; tail -n 60 "${agent_log:-/dev/null}" >&2 || true
  # The tail above is all heartbeat errors once the Control Plane is down: the publisher's
  # lines (what was signed, PUT and its answer) are older, so pick them out too.
  log "--- mailbox requests by method, path and status (all of the run) ---"
  grep ' request ' "${mailbox_log:-/dev/null}" 2>/dev/null \
    | sed -E 's/time=[^ ]+ //; s/level=[A-Z]+ //; s/msg=request //; s/from=[^ ]+//; s/endpoint-records\/[0-9a-f]{64}/endpoint-records\/<key>/' \
    | sort | uniq -c >&2 || true
  log "--- agent endpoint and publish lines (last 60) ---"
  grep -iE 'endpoint|publish|signed|mailbox' "${agent_log:-/dev/null}" 2>/dev/null | tail -n 60 >&2 || true
  if [[ -n "${record_url:-}" ]]; then
    log "--- the mailbox now answers for the Agent's record: HTTP $(curl -s -o /dev/null -w '%{http_code}' "$record_url" 2>/dev/null || echo 000) ---"
  fi
  log "--- validator check (tail) ---"; tail -n 40 "${check_log:-/dev/null}" >&2 || true
  for svc in networkvalidator networkvalidator-2 networkvalidator-3; do
    log "--- $svc (tail) ---"; "${compose[@]}" logs --no-color --tail 60 "$svc" >&2 2>/dev/null || true
  done
}
fail_with_logs() { dump_logs; fail "$@"; }

ensure_shared_binaries
require_stack_up blockchain-node

# The kill: the Control Plane must not run during the body (cleanup restores it).
if "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx control-plane; then
  "${compose[@]}" stop control-plane >/dev/null || fail "could not stop control-plane -- K6 needs it down"
  register_cleanup "${compose[*]} start control-plane >/dev/null 2>&1 || true"
fi
log "control-plane STOPPED for the K6 body"

work_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$work_dir\""
mailbox_log="$work_dir/mailbox.log"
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

if "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx control-plane; then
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
( MAILBOX_REQUEST_LOG=1 "$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "0.0.0.0:${mailbox_port}" \
    --endpoint-records --sweep-secs 0 ) >"$mailbox_log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
mailbox_ready=0
for _ in $(seq 1 30); do
  if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${mailbox_port}/endpoint-records/0000000000000000000000000000000000000000000000000000000000000000" | grep -qx 404; then
    mailbox_ready=1; break
  fi
  sleep 1
done
(( mailbox_ready == 1 )) || fail_with_logs "the mailbox did not answer on :${mailbox_port}"
log "mailbox up on :${mailbox_port} with the endpoint-record route"

# --- the Agent daemon: publishes its record without a Control Plane -----------
eval "$(agent_server_tls_env)"
(
  cd "$agent_dir"
  exec env AGENT_ENDPOINT_MAILBOXES="http://127.0.0.1:${mailbox_port}" \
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
  curl -s -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"chain_getHeader","params":[]}' "$chain_rpc" \
    | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["result"]["number"],16))'
}
round_length=100
start_round=$(( $(head_number) / round_length ))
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

# Reachability probe (review of the run 51230881597): the validators reach the mailbox
# and the Agent through host.docker.internal, which the compose file maps to the host
# gateway for the validator services. Probe the same two addresses from a container
# with the same mapping, and print the codes, so a step-2 failure says which hop broke.
# 000 means the connection failed; the mailbox must answer 200 for the Agent's account.
probe_code() {
  docker run --rm --add-host=host.docker.internal:host-gateway curlimages/curl:8.11.1 \
    -sk -o /dev/null -w '%{http_code}' --max-time 10 "$1" 2>/dev/null || echo "000"
}
mailbox_probe="$(probe_code "http://host.docker.internal:${mailbox_port}/endpoint-records/${agent_account}")"
agent_probe="$(probe_code "https://host.docker.internal:${agent_port}/")"
log "reachability from a container: mailbox GET code=${mailbox_probe} (200 expected), Agent https code=${agent_probe} (000 means the connection failed)"
[[ "$mailbox_probe" == "200" ]] || log "reachability: the mailbox is not reachable at host.docker.internal from a container"

# Steps 1 and 2: three validators with the fallback off and the mailbox set.
# networkvalidator-3 is in the multi-node compose profile: enable it, or the third validator never starts.
export COMPOSE_PROFILES=multi-node
export VALIDATOR_ENDPOINT_MAILBOXES="http://host.docker.internal:${mailbox_port}"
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
  svc_running=0
  for _ in $(seq 1 60); do
    if "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc"; then
      svc_running=1; break
    fi
    sleep 1
  done
  (( svc_running == 1 )) || fail_with_logs "step 1 FAIL: $svc is not running"
  wait_for_log "$svc" "VALIDATOR_DASHBOARD_FALLBACK=off" \
    || fail_with_logs "step 1 FAIL: $svc did not start with the fallback off"
  wait_for_log "$svc" "endpoints from signed records" \
    || fail_with_logs "step 1 FAIL: $svc did not start the signed-record reader"
  log "step 1 pass: $svc is running with the fallback off and the signed-record reader"
done

# Step 2: each validator challenges the Agent, scored, at the record's address.
challenged_ok=0
# The first challenge comes at a round's end (about 5 min per round): up to 25 min here.
for _ in $(seq 1 300); do
  challenged_ok=0
  for svc in networkvalidator networkvalidator-2 networkvalidator-3; do
    logs_out="$("${compose[@]}" logs --no-color "$svc" 2>/dev/null || true)"
    # A challenge that found no record scores 0 and says so: it does not count as
    # the Agent being challenged at its address (review of run 51259776797).
    if grep "provider_id=${provider_id}" <<<"$logs_out" | grep "challenge scored" \
        | grep -vq "no signed endpoint record"; then
      challenged_ok=$((challenged_ok + 1))
    fi
  done
  (( challenged_ok == 3 )) && break
  sleep 5
done
(( challenged_ok == 3 )) || fail_with_logs "step 2 FAIL: only $challenged_ok of 3 validators scored a challenge against the Agent"
log "step 2 pass: all three validators challenged the Agent at the record's address and scored it"

# Step 3: three submissions on chain and a round closes, read from finalized state.
round_closed=0
after_snap="$work_dir/k6-after.json"
end_round=$(( $(head_number) / round_length + 2 ))
# The Agent's rounds close a round or two after its first challenge: up to 60 min.
for _ in $(seq 1 120); do
  if snapshot "$after_snap" "$start_round" "$end_round" >"$work_dir/k6-after.log" 2>&1 \
     && ( cd "$repo_root/control-plane" && E2E_K6_BEFORE="$before_snap" E2E_K6_AFTER="$after_snap" \
          go test ./internal/networkvalidator/ -run TestK6Assert -count=1 -v ) >"$work_dir/k6-assert.log" 2>&1; then
    round_closed=1; break
  fi
  end_round=$(( $(head_number) / round_length + 2 ))
  sleep 30
done
cat "$work_dir/k6-assert.log" >&2 2>/dev/null || true
(( round_closed == 1 )) || fail_with_logs "steps 3 and 4 FAIL: no closed round with 3 submissions and a changed reputation within the window"
log "steps 3 and 4 pass: a round closed with at least 3 submissions and the reputation vector changed"
log "K6 row: reward points before and after are reported in the log above; the row is not complete until a lease settles"
