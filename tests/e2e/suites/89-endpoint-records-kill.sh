#!/usr/bin/env bash
# Suite 89: ADR-043 §2 K6, first piece -- the endpoint-record route, end to end,
# with the Control Plane STOPPED. When a step fails, the mailbox, Agent and
# validator logs, and the last chain snapshot, are printed.
#
#   1. a fresh Agent identity joins without the Control Plane (suite 85's steps:
#      register, bond, governance verification, activate);
#   2. the standalone mailbox runs with --endpoint-records (its own process, no
#      Control Plane, no database, no secret);
#   3. the Agent daemon runs in verify mode with a chain spec that publishes the
#      mailbox list (ADR-013 Amendment 2) and advertised_endpoint https://host.docker.internal:<port>; it signs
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
#   7. A second provider joins and publishes nothing. It is scored failed: a round
#      closes at 0 with three submissions in every dimension and its reputation goes
#      to 0 (step 5). Then its Agent starts and publishes, and the same rounds and
#      reputation go back to a full pass (step 6).
#
# The stack's own Agent publishes no record either, so this suite leaves it at 0 on
# the chain: run it last on a stack.
#
# The Agents and the validators read the same published list from their chain spec
# file, with no mailbox setting of their own (RR11). It names two mailboxes on two
# addresses of this host, each with its own CA (HT2), reached over https (RR9f); the
# dev switches for http are not set. The suite's own probes use each
# mailbox's plain port, on loopback.
#
# Layout note: the mailbox's TLS port and the Agent listen on 0.0.0.0 so the validator
# containers reach them through the host's addresses (the mailbox's PUT route is then
# open on the host network: a dev run only). The steps end at most 70 minutes after the validators start, so set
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
  for t in TestK6Assert TestK6RecordReaderAgainstALiveMailbox TestK6Snapshot; do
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
late_port=28093
mailbox_tls_port=28094
mailbox2_tls_port=28095
chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"

# On a failed step, print the logs a reviewer needs: the mailbox, the Agent and
# the validator's Go check.
dump_logs() {
  log "--- mailbox.log (tail) ---"; tail -n 40 "${mailbox_log:-/dev/null}" "${mailbox2_log:-/dev/null}" >&2 || true
  log "--- agent start.log (tail) ---"; tail -n 60 "${agent_log:-/dev/null}" >&2 || true
  # The tail above is all heartbeat errors once the Control Plane is down: the publisher's
  # lines (what was signed, PUT and its answer) are older, so pick them out too.
  if [[ -s "${late_log:-}" ]]; then log "--- the late provider's Agent (tail) ---"; tail -n 60 "$late_log" >&2 || true; fi
  log "--- agent endpoint and publish lines (last 60) ---"
  grep -iE 'endpoint|publish|signed|mailbox' "${agent_log:-/dev/null}" 2>/dev/null | tail -n 60 >&2 || true
  if [[ -n "${record_url:-}" ]]; then
    log "--- the mailbox now answers for the Agent's record: HTTP $(curl -s -o /dev/null -w '%{http_code}' "$record_url" 2>/dev/null || echo 000) ---"
  fi
  log "--- validator check (tail) ---"; tail -n 40 "${check_log:-/dev/null}" >&2 || true
  for svc in networkvalidator networkvalidator-2 networkvalidator-3; do
    log "--- $svc (tail) ---"; "${compose[@]}" logs --no-color --tail 60 "$svc" >&2 2>/dev/null || true
  done
  for f in k6-before.log k6-before.json k6-after.log k6-after.json k6-late-down.json k6-late-up.json k6-assert.log; do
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

# --- the providers join with no Control Plane (suite 85's steps) ---------------
agent_step() {
  local dir="$1" step="$2"
  if ! last_out="$(cd "$dir" && "$E2E_BIN_DIR/agent-cli" "$step" 2>&1)"; then
    fail "agent-cli $step failed in $dir: $last_out"
  fi
  log "agent-cli $step: $last_out"
}
validator_dir="$repo_root/deployments/local/validators"
# Sets joined_account.
join_provider() {
  local dir="$1" label="$2" verify_out
  mkdir -p "$dir"
  agent_disk_settings
  (cd "$dir" && "$E2E_BIN_DIR/agent-cli" init --chain-mode off >/dev/null) || fail "agent-cli init failed for $label"
  prepare_agent_for_bonded_join "$dir" "$label" || fail "could not fund and point $label at the dev node"
  joined_account="$(cd "$dir" && "$E2E_BIN_DIR/agent-cli" account)"
  [[ "$joined_account" =~ ^[0-9a-f]{64}$ ]] || fail "no 64-hex account: '$joined_account'"
  agent_step "$dir" register
  agent_step "$dir" bond
  verify_out="$(cd "$repo_root/control-plane" && SUBSTRATE_RPC_URL="$chain_rpc" \
    "$E2E_BIN_DIR/controlplane-admin" verify-provider "$joined_account" \
      --validator-key "$validator_dir/validator-key.pem" \
      --validator-key "$validator_dir/validator-2-key.pem" \
      --validator-key "$validator_dir/validator-3-key.pem" 2>&1)" \
    || fail "governance verification of $label failed: $verify_out"
  log "governance verification: $verify_out"
  agent_step "$dir" activate
  grep -qE '^(Activated|Already active)' <<<"$last_out" || fail "activate did not report Active: $last_out"
}
agent_dir="$work_dir/agent"
join_provider "$agent_dir" "k6-agent"
agent_account="$joined_account"
# The late provider: live on the chain, its Agent not started before step 6.
late_dir="$work_dir/late"
late_log="$work_dir/late.log"
join_provider "$late_dir" "k6-late"
late_account="$joined_account"

if svc_running control-plane; then
  fail "control-plane was running during K6 -- the row would not prove a no-CP publish"
fi

# --- the chain spec for verify mode (suite 60's pattern) -----------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$work_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export failed"

# --- configure the Agent daemons: verify mode, absolute state -------------------
configure_agent() {
  local dir="$1" port="$2"
  (
    cd "$dir"
    sed -i "s/^  listen_address: .*/  listen_address: 0.0.0.0:${port}/" config.yaml
    sed -i "s#^  advertised_endpoint: ''#  advertised_endpoint: https://host.docker.internal:${port}#" config.yaml
    sed -i "s|^  state_path: .*|  state_path: ${dir}/.openinfra-state|" config.yaml
    sed -i "s/^  chain_mode: off$/  chain_mode: verify/" config.yaml
    probe_from_public_registry config.yaml || fail "config.yaml: the isolation probe image was not set for $label"
    sed -i "s|^  chain_spec_path: ''$|  chain_spec_path: '${chain_spec_path}'|" config.yaml
    grep -q "^  chain_mode: verify$" config.yaml || { echo "chain_mode was not set" >&2; exit 1; }
    grep -q "^  advertised_endpoint: https://host.docker.internal:${port}$" config.yaml || { echo "advertised_endpoint was not set" >&2; exit 1; }
  ) || fail "could not configure the Agent in $dir"
}

# --- the published mailbox list: two addresses of this host that containers reach
# too, and one CA per mailbox ----------------------------------------------------
gateway_of() { docker network inspect "$1" --format '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null; }
stack_network="$(docker inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' \
  "$("${compose[@]}" ps -q blockchain-node)" | head -n 1)"
mailbox_host="$(gateway_of bridge)"
mailbox2_host="$(gateway_of "$stack_network")"
[[ -n "$mailbox_host" && -n "$mailbox2_host" && "$mailbox_host" != "$mailbox2_host" ]] \
  || fail "need two host addresses for two mailboxes, got '$mailbox_host' and '$mailbox2_host'"
make_mailbox_certs() {
  local name="$1" address="$2" dir="$work_dir/$1"
  mkdir -p "$dir"
  openssl req -x509 -newkey ed25519 -nodes -keyout "$dir/ca.key" -out "$dir/ca.crt" -days 2 \
    -subj "/CN=$name CA" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null \
    && openssl req -newkey ed25519 -nodes -keyout "$dir/tls.key" -out "$dir/tls.csr" -subj "/CN=$name" 2>/dev/null \
    && openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days 2 \
      -extfile <(printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$address") -out "$dir/tls.crt" 2>/dev/null \
    || fail "could not make the certificates of $name"
}
make_mailbox_certs mailbox-1 "$mailbox_host"
make_mailbox_certs mailbox-2 "$mailbox2_host"
mailbox_ca="$work_dir/mailbox-1/ca.crt"
jq --arg url1 "https://${mailbox_host}:${mailbox_tls_port}" --rawfile ca1 "$work_dir/mailbox-1/ca.crt" \
   --arg url2 "https://${mailbox2_host}:${mailbox2_tls_port}" --rawfile ca2 "$work_dir/mailbox-2/ca.crt" \
   '.properties.endpointMailboxes = [
      {url: $url1, ca: $ca1, operator: "E2E operator 1"},
      {url: $url2, ca: $ca2, operator: "E2E operator 2"}]' "$chain_spec_path" >"$chain_spec_path.new" \
  && mv "$chain_spec_path.new" "$chain_spec_path" || fail "could not publish the mailbox list in the chain spec"
# The validators read the same file, through the directory compose already mounts.
validator_spec="$validator_dir/e2e-89-chain-spec.json"
install -m 0644 "$chain_spec_path" "$validator_spec" || fail "could not give the chain spec to the validators"
register_cleanup "rm -f \"$validator_spec\""
list_check="$(cd "$repo_root/control-plane" && go run ./cmd/networkvalidator mailboxes "$chain_spec_path" 2>&1)" || true
log "the published mailbox list: $list_check"
list_hash="$(sed -n 's/^2 mailboxes, counting as 2; list hash \([0-9a-f]\{64\}\)$/\1/p' <<<"$list_check")"
[[ -n "$list_hash" ]] || fail "the published list is not two mailboxes that count as two"

configure_agent "$agent_dir" "$agent_port"
configure_agent "$late_dir" "$late_port"

# --- the mailbox: its own process, the record route on -------------------------
if [[ ! -x "$E2E_BIN_DIR/mailbox" ]]; then
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox ) || fail "building the mailbox failed"
fi
start_mailbox() {
  local port="$1" tls_port="$2" log_file="$3" certs="$4" pid code
  ( exec "$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${port}" \
      --tls-listen "0.0.0.0:${tls_port}" \
      --tls-cert "$certs/tls.crt" \
      --tls-key "$certs/tls.key" \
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
start_mailbox "$mailbox_port" "$mailbox_tls_port" "$mailbox_log" "$work_dir/mailbox-1"
start_mailbox "$mailbox2_port" "$mailbox2_tls_port" "$mailbox2_log" "$work_dir/mailbox-2"

# --- the Agent daemon: publishes its record without a Control Plane -----------
eval "$(agent_server_tls_env)"
start_agent() {
  local dir="$1" log_file="$2" pid
  (
    cd "$dir"
    exec env -u AGENT_ENDPOINT_MAILBOXES -u AGENT_ENDPOINT_MAILBOX_CA_FILE \
      AGENT_ENDPOINT_INGRESS_KBPS=2000 AGENT_ENDPOINT_EGRESS_KBPS=1000 \
      "$E2E_BIN_DIR/agent-cli" start
  ) >"$log_file" 2>&1 &
  pid=$!
  register_cleanup "kill $pid >/dev/null 2>&1 || true; wait $pid 2>/dev/null || true"
}
# The mailbox holds the record within the publisher's tick (30 s) and its genesis
# retry (30 s).
wait_for_record() {
  local account="$1"
  for _ in $(seq 1 180); do
    if [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${mailbox_port}/endpoint-records/${account}")" == "200" ]]; then
      return 0
    fi
    sleep 1
  done
  return 1
}
record_url="http://127.0.0.1:${mailbox_port}/endpoint-records/${agent_account}"
start_agent "$agent_dir" "$agent_log"
wait_for_record "$agent_account" || fail_with_logs "the mailbox never held a record for $agent_account with the Control Plane stopped"
grep -q "$list_hash" "$agent_log" || fail_with_logs "the Agent did not log the published list's hash $list_hash"
log "the mailbox holds the Agent's record with the Control Plane stopped; the Agent took the mailbox from the published list"

# --- the Go check: fallback off, batched read, address from the record ---------
expect="host.docker.internal:${agent_port}"
if ! ( cd "$repo_root/control-plane" && \
    E2E_K6_MAILBOX="https://${mailbox_host}:${mailbox_tls_port}" E2E_K6_MAILBOX_CA="$mailbox_ca" \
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
  local account="$1" out="$2" from="$3" to="$4"
  ( cd "$repo_root/control-plane" && \
    E2E_CHAIN_RPC="$chain_rpc" E2E_K6_PROVIDER="$account" \
    E2E_K6_OUT="$out" E2E_K6_ROUND_FROM="$from" E2E_K6_ROUND_TO="$to" \
    go test ./internal/networkvalidator/ -run TestK6Snapshot -count=1 -v )
}

# Step 4 (before): the reputation and reward state before any challenge.
before_snap="$work_dir/k6-before.json"
snapshot "$agent_account" "$before_snap" "$start_round" "$((start_round + 3))" >"$work_dir/k6-before.log" 2>&1 \
  || fail_with_logs "step 4 (before): the finalized snapshot failed: see the log above"
late_before="$work_dir/k6-late-before.json"
snapshot "$late_account" "$late_before" "$start_round" "$((start_round + 3))" >"$work_dir/k6-before.log" 2>&1 \
  || fail_with_logs "step 5 (before): the finalized snapshot failed: see the log above"
log "step 4 (before) snapshot taken from finalized state"

# Reachability probe, for the log only: can a container with the validators' host
# mapping reach the mailbox and the Agent's port? The mailbox must answer 200. The
# Agent refuses a TLS client without a certificate, so an HTTP code says nothing
# about it: curl's exit code does (6, 7 and 28 mean the port was not reached).
probe() {
  docker run --rm --add-host=host.docker.internal:host-gateway curlimages/curl:8.11.1 \
    -sk -o /dev/null -w '%{http_code}' --max-time 10 "$1" 2>/dev/null
}
mailbox_probe="$(probe "https://${mailbox_host}:${mailbox_tls_port}/endpoint-records/${agent_account}")" || true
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
  register_cleanup "env -u VALIDATOR_CHAIN_SPEC_FILE -u VALIDATOR_DASHBOARD_FALLBACK ${compose[*]} up -d --no-deps ${validators_before[*]} >/dev/null 2>&1 || true"
fi
export COMPOSE_PROFILES=multi-node
unset VALIDATOR_ENDPOINT_MAILBOXES
export VALIDATOR_CHAIN_SPEC_FILE="/run/openinfra-validator/$(basename "$validator_spec")"
export VALIDATOR_DASHBOARD_FALLBACK=off
"${compose[@]}" up -d --no-deps networkvalidator networkvalidator-2 networkvalidator-3 >/dev/null \
  || fail_with_logs "could not start the three validators"
validators_start=$SECONDS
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
  wait_for_log "$svc" "list hash $list_hash" \
    || fail_with_logs "step 1 FAIL: $svc did not read the published mailbox list $list_hash"
  wait_for_log "$svc" "2 mailboxes, counting as 2" \
    || fail_with_logs "step 1 FAIL: $svc does not count the two mailboxes as two"
  log "step 1 pass: $svc is running with the fallback off and the signed-record reader, on the published mailbox list"
done

# Step 2: each validator challenges the Agent at the record's address, and the Agent
# passes. A score of 0 (no record, dial failed, bad signature) does not count: only
# "score_bps=10000" shows that the Agent answered. awk reads all of its input, so a
# long log cannot break the pipe.
challenge_until=$((validators_start + 900)) # a round is about 5 min
challenged_ok=0
while (( SECONDS < challenge_until )); do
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
log "step 2 pass: all three validators challenged the Agent at the record's address and it passed ($((SECONDS - validators_start)) s after the start)"

# The chain steps read finalized state until it holds or the time is up: every
# dimension has a round closed with three submissions, the latest one at the wanted
# score, and the reputation moved from the "before" snapshot to that score.
wait_for_score() {
  local account="$1" before="$2" after="$3" score="$4" until_second="$5" to
  : >"$work_dir/k6-assert.log"
  while (( SECONDS < until_second )); do
    if to="$(current_round)" \
       && snapshot "$account" "$after" "$start_round" "$to" >"$work_dir/k6-after.log" 2>&1 \
       && ( cd "$repo_root/control-plane" && E2E_K6_BEFORE="$before" E2E_K6_AFTER="$after" E2E_K6_SCORE="$score" \
            go test ./internal/networkvalidator/ -run TestK6Assert -count=1 -v ) >"$work_dir/k6-assert.log" 2>&1 \
       && grep -q -- "--- PASS: TestK6Assert" "$work_dir/k6-assert.log"; then
      cat "$work_dir/k6-assert.log" >&2
      return 0
    fi
    sleep 30
  done
  return 1
}

# Steps 3 and 4: the Agent's rounds close at a full pass. A round closes within three
# rounds of its end, about 15 min.
wait_for_score "$agent_account" "$before_snap" "$work_dir/k6-after.json" 10000 $((validators_start + 2100)) \
  || fail_with_logs "steps 3 and 4 FAIL: see the assertion and the last snapshot below"
log "steps 3 and 4 pass: every dimension closed with 3 submissions and a full pass, and the reputation carries it ($((SECONDS - validators_start)) s after the start)"

# Step 5: the late provider is live and publishes nothing, so it is marked down. The
# validators wait ten minutes for a provider they only just saw (RR9b), then a round
# has to end and close.
late_url="http://127.0.0.1:${mailbox_port}/endpoint-records/${late_account}"
wait_for_score "$late_account" "$late_before" "$work_dir/k6-late-down.json" 0 $((validators_start + 2700)) \
  || fail_with_logs "step 5 FAIL: the provider without a record was not marked down: see the assertion and the last snapshot below"
late_code="$(curl -s -o /dev/null -w '%{http_code}' "$late_url" || true)"
[[ "$late_code" == "404" ]] || fail_with_logs "step 5 FAIL: the mailbox answers $late_code, not 404, for the provider without a record"
for svc in networkvalidator networkvalidator-2 networkvalidator-3; do
  logs_out="$("${compose[@]}" logs --no-color "$svc" 2>/dev/null || true)"
  awk -v id="provider=${late_account}" \
    'index($0, id) && /scored failed without a challenge/ && /nonce=/ && /: 404/ { found = 1 } END { exit !found }' <<<"$logs_out" \
    || fail_with_logs "step 5 FAIL: $svc did not log what the mailboxes answered for its failed score (RR12)"
done
log "step 5 pass: a live provider that publishes no record is scored 0 by three validators, which log why ($((SECONDS - validators_start)) s after the start)"

# Step 6: its Agent starts and publishes, and the score comes back.
start_agent "$late_dir" "$late_log"
wait_for_record "$late_account" || fail_with_logs "step 6 FAIL: the mailbox never held the late provider's record"
wait_for_score "$late_account" "$work_dir/k6-late-down.json" "$work_dir/k6-late-up.json" 10000 $((validators_start + 4200)) \
  || fail_with_logs "step 6 FAIL: the score did not come back after the provider published: see the assertion and the last snapshot below"
log "step 6 pass: once the provider published its address, its score came back to a full pass ($((SECONDS - validators_start)) s after the start)"
log "K6 row: reward points are reported above; rewards need a settled lease, which suite 90's K6 row covers"
