#!/usr/bin/env bash
# Suite 118: the logs of a customer whose key changes, on the running stack (ADR-044 Amendment 10, ADR-053 Amendment 4,
# ADR-068 Amendment 2). The key change itself is suite 117's (ADR-045 Amendment 12).
#
# Setup, as suite 107: three storage nodes (joined Agents with their storage node on), a mailbox of the suite's own, and
# one log Agent (pull mode, the log switch on) as the only candidate. The tenant has two keys: the old one, which signs
# the first order's log grant, and a new one, which replaces it with `keys rotate` once that order is logging. The
# storage nodes list both keys, so the grant of either can be written and read. The log Agent's replaced-key period is
# shortened to TEST_PERIOD_SECONDS (OPENINFRA_KEY_CHANGE_TEST_PERIOD_SECONDS, default 600 s), and its ingress pass is on,
# as in suite 117.
#
# Which pass reads the change: two passes can. The log session's own replaced-key check (every 60 s, log_observer) asks
# the key store about the lease's grant, and the ingress pass reads every lease. This suite does not claim which of the
# two reads the change first. The period starts at the first sighting, whichever pass makes it, and the time of the
# "key change period started" line is that sighting.
#
# Keys: the storage nodes list the tenant account, which stays the replaced key's public key. The new key keeps the
# ML-DSA half of the key it replaces (ADR-068 Amendment 5), so a grant signed by the new key is accepted under the account.
# Reads from the rotation on use the new key: a storage node refuses a read signed by a replaced key (its own rule).
#
# How the rows are read: the writer prints "at <unix seconds> line <N>" every 0.25 s, so each line the reader prints
# carries the time it was written. The Agent sends a batch of 256 records at a time, so a read shows lines in steps of
# about a minute, and a read taken straight after a stop shows what was sent before it. A line the Agent accepts is one
# that is read; row b checks the write times of the old grant's lines against the period's end.
#
#   row a  an order whose log grant is signed by the old key, applied before the rotation, keeps producing log lines
#          during the period: lines written after the period began are read under that grant.
#   row b  after the period ends the old key's grant takes no more lines: no line written after the "key change period
#          ended" line is read from it, the end is logged once, and the old grant's read does not grow while the new
#          key's lines keep arriving.
#   row c  an Agent restart in the middle of the period: the lines before and after it are read, none repeated, and the
#          only sequences missing are the gap the Agent declares at a restart (ADR-053 Amendment 5: the block of 256
#          numbers it had reserved). The restarted Agent begins no new period. The writer containers keep their id and
#          start time. Note: a line the Agent had not sent before the restart is declared missing, not recovered; the
#          row checks that it is declared and where it sits, not that no line was lost.
#   row d  a grant signed by the new key, made after the rotation, keeps its logs after the period ends.
#
# Not covered: the 28,800-block limit of the period (the test override shortens only the seconds). Needs the Compose
# stack and about 30 minutes.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"
# shellcheck source=tests/e2e/lib/line_sequence.sh
. "$repo_root/tests/e2e/lib/line_sequence.sh"

TEST_PERIOD_SECONDS="${TEST_PERIOD_SECONDS:-600}"
FUND_AMOUNT_SUITE=12000
e2e_read_dir="${E2E_LOG_DIR:-/tmp/e2e-logs}/118-reads"
gap_d_from=""
gap_d_to=""

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent
chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
test_dir="$(mktemp -d)"
# A failed run keeps the storage nodes' folders and their logs (copied to the failure folder); a passed run removes all.
keep_node_state_on_failure() {
  if [[ -f "$test_dir/PASSED" ]]; then
    rm -rf "$test_dir"
    return 0
  fi
  local kept="${E2E_LOG_DIR:-${RUNNER_TEMP:-/tmp}/e2e-logs}/118-customer-key-change-logs-state"
  mkdir -p "$kept" 2>/dev/null || true
  cp -r "$test_dir"/node-* "$kept"/ 2>/dev/null || true
  cp "$test_dir"/*.out "$test_dir"/*.log "$kept"/ 2>/dev/null || true
  log "suite 118 failed: the storage nodes' folders and logs are kept in $kept"
  rm -rf "$test_dir"
}
register_cleanup keep_node_state_on_failure
# Debug logs of the storage service: refusals of a read are logged at debug level, and a failed run needs them.
export RUST_LOG="info,agent_storage=debug"

log "building tenantctl and the mailbox"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"

failures=0
row_pass() { log "PASS row $1: $2"; }
row_fail() { log "FAIL row $1: $2"; failures=$((failures + 1)); }

# --- the tenant: an old key (the wallet) and a new key (a raw seed, read back by `keys rotate`) -----
old_seed="$test_dir/tenant-old.key"
new_seed="$test_dir/tenant-new.key"
(umask 077 && head -c 32 /dev/urandom >"$old_seed")
(umask 077 && head -c 32 /dev/urandom >"$new_seed")
account="$("$tenantctl" account --wallet "$old_seed" 2>/dev/null)" || fail "tenantctl account failed"
[[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no tenant account"
old_key="$("$tenantctl" object key --key "$old_seed" 2>/dev/null)"
old_grant="$("$tenantctl" object grant-key --key "$old_seed" 2>/dev/null)"
# The new key keeps the ML-DSA half of the key it replaces (ADR-068 Amendment 5, printGrantKeyID's --account form): the
# customer copies the .mldsa file across before any grant is made with the new key. The storage nodes list the account,
# which stays the replaced key's public key (the chain account is that key's Ed25519 public key); a grant signed by the new
# key is accepted under that account.
cp "$old_seed.mldsa" "$new_seed.mldsa"
chmod 600 "$new_seed.mldsa"
[[ "$old_key" =~ ^[0-9a-f]{64}$ ]] || fail "no storage public key for the tenant"
[[ "$old_grant" =~ ^[0-9a-f]{64}$ ]] || fail "no grant key id for the tenant"
"$tenantctl" secrets init --root "$test_dir/root.seed" >/dev/null
# The observation key: the Agent seals the logs to its public half, which goes into each grant at submit.
printf '%s\n%s\n' suite-118-passphrase suite-118-passphrase \
  | "$tenantctl" keystore observation -out "$test_dir/observation.key" >"$test_dir/observation.out" \
  || fail "no observation keystore"
sed -n 's/^observation public key.*: *\([0-9a-f]*\)$/\1/p' "$test_dir/observation.out" >"$test_dir/observation.pub"
[[ -s "$test_dir/observation.pub" ]] || fail "no observation public key"
FUND_AMOUNT="$FUND_AMOUNT_SUITE" SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "$account:suite118-tenant" >"$test_dir/fund.log" 2>&1 || fail "funding the tenant: $(cat "$test_dir/fund.log")"

# --- the mailbox the grants are put to, and the storage nodes read from ------------------------------
mailbox=http://127.0.0.1:50197
"$E2E_BIN_DIR/mailbox" --chain "$chain" --listen 127.0.0.1:50197 --storage-records --log-grants \
  --endpoint-warmup 0 >"$test_dir/mailbox.log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
export AGENT_ENDPOINT_MAILBOXES="$mailbox" AGENT_ALLOW_HTTP_MAILBOXES=true

# --- three storage nodes, each listing both of the tenant's keys (the same setup as suite 107) --------
nodes=()
for i in 1 2 3; do
  cat >"$test_dir/storage-$i.yaml" <<YAML
storage:
  enabled: true
  listen_address: 127.0.0.1:$((50280 + i))
  advertised_address: 127.0.0.1:$((50280 + i))
  allow_private_address: true
  write_grants: true
  quota_bytes: 1000000000
  tenants:
    - public_key: "$old_key"
      quota_bytes: 500000000
      grant_key_id: "$old_grant"
YAML
  provider_id="$(E2E_AGENT_CHAIN_MODE=verify start_provider_agent "$test_dir/node-$i" "$((50283 + i))" "$test_dir/storage-$i.yaml")" \
    || fail "storage node $i did not join: $provider_id"
  node_account="$(cd "$test_dir/node-$i" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
  [[ "$node_account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for node $i"
  nodes+=("$node_account@127.0.0.1:$((50280 + i))")
done
log "three storage nodes are ACTIVE: $(IFS=,; echo "${nodes[*]}")"

# The storage nodes must not take the customer's lease: pause their offers before the log Agent starts.
for i in 1 2 3; do
  (cd "$test_dir/node-$i" && timeout 240 "$E2E_BIN_DIR/agent-cli" pause) >/dev/null 2>&1 \
    || fail "storage node $i could not pause, so its offer could take the lease"
  register_cleanup "(cd '$test_dir/node-$i' && timeout 240 '$E2E_BIN_DIR/agent-cli' resume) >/dev/null 2>&1 || true"
done

# --- the log Agent: the Compose Agent steps aside, and the log Agent is the only candidate ----------
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$(blockchain_node_peer_id)" \
  || fail "chain spec export failed"
if ! pause_out="$("${compose[@]}" exec -T provider-agent openinfra-agent pause 2>&1)"; then
  echo "$pause_out" >&2
  fail "could not withdraw the Compose Agent's offer before stopping it"
fi
# `pause` returns before the offer leaves the chain (the Agent's reconciler withdraws it), so the offer is waited for:
# chainverify exits 4 when the account holds no offer. Until then the Compose Agent could still take the lease.
ensure_chainverify_tool
compose_account="$("${compose[@]}" exec -T provider-agent openinfra-agent account 2>/dev/null | tr -d '[:space:]')"
[[ "$compose_account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for the Compose Agent"
offer_absent() {
  local rc=0
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain" --account "$1" >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 4 ]]
}
wait_until 300 5 "the Compose Agent's offer to leave the chain" offer_absent "$compose_account" \
  || fail "the Compose Agent's offer is still on chain: the log Agent could lose the lease to it"
"${compose[@]}" stop provider-agent >/dev/null 2>&1 || fail "could not stop the Compose Agent"
register_cleanup "docker compose --env-file '$repo_root/.env' -f '$repo_root/deployments/docker-compose.yml' start provider-agent >/dev/null 2>&1 && docker compose --env-file '$repo_root/.env' -f '$repo_root/deployments/docker-compose.yml' exec -T provider-agent openinfra-agent resume >/dev/null 2>&1 || true"

log_dir="$test_dir/log-agent"
log_pid_file="$test_dir/log-agent.pid"
register_cleanup "kill \$(cat '$log_pid_file' 2>/dev/null) >/dev/null 2>&1 || true"

# The replaced-key period and the ingress pass are set for the log Agent only (not for the storage nodes, which start
# before this and keep their own environment). Exported here, at the top level, so each (re)start of the log Agent has them.
set_key_change_env() {
  export OPENINFRA_KEY_CHANGE_TEST_PERIOD_SECONDS="$TEST_PERIOD_SECONDS"
  export OPENINFRA_AGENT_INGRESS_PORT_RANGE="50400-50410"
  export OPENINFRA_AGENT_INGRESS_PUBLIC_IP="127.0.0.1"
  export OPENINFRA_AGENT_INGRESS_RELAY_SOCKET="$test_dir/relay.sock"
  export OPENINFRA_AGENT_INGRESS_RELAY_UID="65534"
  export OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR=false
}
set_key_change_env
log_provider="$(OPENINFRA_TENANT_LOGS_ENABLED=true AGENT_ALLOW_HTTP_MAILBOXES=true E2E_AGENT_ALLOW_LOOPBACK_LOCATORS=1 E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 \
  E2E_AGENT_ENROLL=1 start_chain_mode_agent "$log_dir" 50191 "$chain_spec_path" "$log_pid_file" "pull" "$mailbox")" \
  || fail "the log Agent did not join and start (see $log_dir/start.log)"
log "log Agent joined as $log_provider"
expected_provider="$(cd "$log_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"

stop_log_agent() {
  local pid
  pid="$(cat "$log_pid_file" 2>/dev/null)" || return 1
  kill "$pid" 2>/dev/null || true
  wait_until 60 1 "the log Agent to exit" bash -c "! kill -0 $pid 2>/dev/null" || return 1
}
launch_log_agent() {
  set_key_change_env
  OPENINFRA_TENANT_LOGS_ENABLED=true launch_agent "$log_dir" "$log_pid_file"
}

# The writer: "at <unix seconds> line <N>", a line every quarter second. A batch of 256 records goes out about every
# minute, and the time in each line says when it was written. Built on busybox 1.36, pushed to a throwaway registry on
# this runner's loopback, and referenced by digest (as suite 107 does).
writer_registry=e2e-118-line-registry
docker run -d --rm --name "$writer_registry" -p 127.0.0.1:5058:5000 registry:2 >/dev/null \
  || fail "suite 118: could not start the throwaway registry for the line writer"
register_cleanup "docker stop $writer_registry >/dev/null 2>&1 || true"
writer_dir="$test_dir/line-writer"
mkdir -p "$writer_dir"
cat >"$writer_dir/Dockerfile" <<'DOCKER'
FROM busybox:1.36
ENTRYPOINT ["/bin/sh","-c","i=0; while true; do i=$((i+1)); echo \"at $(date +%s) line $i\"; sleep 0.25 || sleep 1; done"]
DOCKER
docker build -q -t 127.0.0.1:5058/e2e-118-line-writer:local "$writer_dir" >/dev/null \
  || fail "suite 118: could not build the line writer image"
docker push -q 127.0.0.1:5058/e2e-118-line-writer:local >/dev/null \
  || fail "suite 118: could not push the line writer image"
image="$(docker inspect --format='{{index .RepoDigests 0}}' 127.0.0.1:5058/e2e-118-line-writer:local)"
[[ "$image" == *@sha256:* ]] || fail "suite 118: no digest for the line writer image"

# The statement of the log Agent's key, written once: the reads use it (the provider key does not change here).
write_statement() {
  local genesis
  genesis="$(curl -fsS -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[0]}' "$chain" \
    | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"][2:])')" || return 1
  (cd "$log_dir" && "$E2E_BIN_DIR/agent-cli" provider-key-statement --genesis-hex "$genesis" --out "$test_dir/statement.json") >/dev/null || return 1
  echo "$test_dir/statement.json" >"$test_dir/statement.path"
}
write_statement || fail "could not write the log Agent's key statement"

# --- orders ----------------------------------------------------------------------------------------
# submit_logged <wallet> <dir>: one order with logs, its log grant signed by <wallet>. Sets sub_lease and sub_provider.
submit_logged() {
  local wallet="$1" dir="$2" workload salt out copy
  mkdir -p "$dir"
  workload="$(cat /proc/sys/kernel/random/uuid)"
  salt="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
  out="$dir/submit.out"
  copy="$dir/logs-grant.json"
  (
    cd "$dir"
    OPENINFRA_TENANT_LOGS_ENABLED=true "$tenantctl" submit --wallet "$wallet" --chain "$chain" \
      --mailboxes "$mailbox" --image "$image" --workload-id "$workload" --salt-hex "$salt" \
      --cpu-millicores 100 --ram-mb 32 --storage-gb 1 --duration-blocks 20000 --wait-secs 120 \
      --logs --log-key "$wallet" --log-observation-key "$test_dir/observation.pub" \
      --log-day-bytes 5000000 --log-total-bytes 20000000 \
      --log-copy "$copy" --allow-http-mailboxes >"$out" 2>&1
  ) || { cat "$out" >&2; log "submit with logs exited non-zero"; return 1; }
  sub_lease="$(sed -n 's/^lease: *//p' "$out" | head -n 1)"
  sub_provider="$(sed -n 's/^provider: *//p' "$out" | head -n 1)"
  [[ "$sub_lease" =~ ^[0-9]+$ ]] || { cat "$out" >&2; log "no lease in the output"; return 1; }
  [[ "$sub_provider" == "$expected_provider" ]] || { cat "$out" >&2; log "the lease went to $sub_provider, not to the log Agent"; return 1; }
  [[ -s "$copy" ]] || { log "the grant copy was not saved at $copy"; return 1; }
  compgen -G "$test_dir/logs-lease-*-$sub_lease.json" >/dev/null || { log "the lease record was not saved"; return 1; }
}

# fund_lease <wallet> <lease> <provider> <out>: the escrow of one lease, paid by the wallet's key.
fund_lease() {
  "$tenantctl" escrow fund --wallet "$1" --chain "$chain" --lease "$2" --provider "$3" \
    --max-charge 1000 --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores 100 --ram-mb 32 --storage-gb 1 --network-mb-per-second 0 --yes >"$4" 2>&1 \
    || { cat "$4" >&2; log "the escrow of lease $2 could not be funded"; return 1; }
}

# wait_deployed <lease>: the Agent deploys the lease (its status reads Active).
wait_deployed() {
  wait_until 300 5 "lease $1 to be deployed" \
    bash -c "\"$tenantctl\" status --chain \"$chain\" --lease-id $1 2>/dev/null | grep -q '^state: *Active\$'"
}

# read_lease <lease> <wallet> <out>: one read of the lease's logs with the wallet's key. Its exit code is the result.
read_lease() {
  local lease="$1" wallet="$2" out="$3" record
  record="$(compgen -G "$test_dir/logs-lease-*-$lease.json" | head -n 1)" || return 1
  printf '%s\n' suite-118-passphrase | "$tenantctl" logs --lease "$lease" --record "$record" --chain "$chain" \
    --index "$test_dir/index-$lease.json" --root "$test_dir/root.seed" --key "$wallet" \
    --statement "$(cat "$test_dir/statement.path")" --pin "$test_dir/pin" --observation-keystore "$test_dir/observation.key" \
    >"$out" 2>&1
}

# The time each line was written, one per record of a read: "at <unix seconds> line <N>".
stamps() {
  awk -F'\t' 'NF > 1 && $1 ~ /^[0-9]+$/ { n = split($2, a, " "); if (n == 4 && a[1] == "at" && a[3] == "line") print a[2] }' "$1"
}
stamps_after() { stamps "$1" | awk -v e="$2" '$1 > e + 0'; }
stamps_between() { stamps "$1" | awk -v lo="$2" -v hi="$3" '$1 > lo + 0 && $1 <= hi + 0'; }
max_stamp() { stamps "$1" | sort -n | tail -n 1; }
record_count() { record_sequences "$1" | wc -l; }
# no_repeats <file>: no sequence is read twice.
no_repeats() { [[ -z "$(record_sequences "$1" | sort | uniq -d)" ]]; }
# missing_outside_gap <file> <from> <to>: every sequence between the first and the last read is read, except those from
# <from> through <to>. Prints the first one that is missing otherwise.
missing_outside_gap() {
  record_sequences "$1" | sort -n | awk -v a="$2" -v b="$3" '
    NR == 1 { expect = $1 }
    { while (expect < $1) { if (expect < a + 0 || expect > b + 0) { print "sequence " expect " is missing"; bad = 1; exit } expect++ }
      expect = $1 + 1 }
    END { exit bad }'
}
# declared_gap <file>: the "from to" of the declared gap in a read, when there is exactly one.
declared_gap() {
  [[ "$(grep -c '^declared gap' "$1")" == 1 ]] || return 1
  sed -nE 's/^declared gap: sequences ([0-9]+) through ([0-9]+).*/\1 \2/p' "$1"
}
log_epoch() { date -u -d "$(awk '{print $1}' <<<"$1" | sed 's/\.[0-9]*Z$/Z/')" +%s; }
# writer_state: the writer containers (id and start time), sorted. Two while both orders run.
writer_state() {
  local id
  docker ps -q --no-trunc | while read -r id; do
    if [[ "$(docker inspect --format '{{.Config.Image}}' "$id")" == *e2e-118-line-writer* ]]; then
      docker inspect --format '{{.Id}} {{.State.StartedAt}}' "$id"
    fi
  done | sort
}

# --- row a's order: the old key's grant, logging before the rotation --------------------------------
# (The first order is placed with the old key, so its grant is signed by the old key.)
submit_logged "$old_seed" "$test_dir/order-a" || fail "the order with the old key's log grant was not placed"
lease_a="$sub_lease"
provider_a="$sub_provider"
fund_lease "$old_seed" "$lease_a" "$provider_a" "$test_dir/escrow-a.out" || fail "the escrow of the old key's order"
wait_deployed "$lease_a" || fail "lease $lease_a (old key) was not deployed"
log "order with the old key's log grant: lease $lease_a"

# baseline: the old grant's first lines are read before the rotation (a batch of 256 is about a minute).
baseline_ok=0
for _ in $(seq 1 60); do
  if read_lease "$lease_a" "$old_seed" "$test_dir/a-base.out" && (( $(record_count "$test_dir/a-base.out") >= 256 )); then
    baseline_ok=1; break
  fi
  sleep 5
done
if (( baseline_ok == 1 )) && check_sequence "$test_dir/a-base.out" 256 >/dev/null; then
  log "baseline: lease $lease_a read $(record_count "$test_dir/a-base.out") lines before the rotation"
else
  log "baseline: lease $lease_a has no complete read before the rotation: $(tail -n 3 "$test_dir/a-base.out" 2>/dev/null)"
fi

# --- the rotation -------------------------------------------------------------------------------------
rotate_out="$test_dir/rotate.out"
if "$tenantctl" keys rotate --wallet "$old_seed" --new-keystore "$new_seed" --chain "$chain" --yes >"$rotate_out" 2>&1 \
  && grep -q '^rotated: the account' "$rotate_out"; then
  rot_epoch="$(date +%s)"
  log "the tenant's key is replaced at $rot_epoch"
else
  cat "$rotate_out" >&2 || true
  fail "keys rotate did not finish"
fi

# A new order, with its log grant signed by the new key (row d's grant).
submit_logged "$new_seed" "$test_dir/order-d" || fail "the order with the new key's log grant was not placed"
lease_d="$sub_lease"
fund_lease "$new_seed" "$lease_d" "$sub_provider" "$test_dir/escrow-d.out" || fail "the escrow of the new key's order"
wait_deployed "$lease_d" || fail "lease $lease_d (new key) was not deployed"
log "order with the new key's log grant: lease $lease_d"

# --- the period: its start is the first sighting of the change -----------------------------------------
wait_until 180 5 "the Agent to read the key change" grep -q 'key change period started' "$log_dir/start.log" \
  || fail "the Agent never logged the start of the key change period (see $log_dir/start.log)"
started_line="$(grep -m1 'key change period started' "$log_dir/start.log")"
started_epoch="$(log_epoch "$started_line")"
log "the period started at $started_epoch (the Agent's first sighting, $(( started_epoch - rot_epoch )) s after the rotation)"
period_end=$((started_epoch + TEST_PERIOD_SECONDS))
grep -q "is set: a replaced key keeps its deliveries for $TEST_PERIOD_SECONDS seconds" "$log_dir/start.log" \
  || log "note: the start line that says the test period is set is not in this start's log"

# --- row a: lines written after the period began are read under the old key's grant -----------------
row_a_ok=0
for _ in $(seq 1 60); do
  if read_lease "$lease_a" "$new_seed" "$test_dir/a-during.out" \
     && (( $(stamps_between "$test_dir/a-during.out" "$started_epoch" "$period_end" | wc -l) >= 256 )); then
    row_a_ok=1; break
  fi
  (( $(date +%s) < period_end )) || break
  sleep 5
done
if (( row_a_ok == 1 )); then
  row_pass a "lease $lease_a (old key) read $(stamps_between "$test_dir/a-during.out" "$started_epoch" "$period_end" | wc -l) lines written during the period, in sequence"
else
  row_fail a "the old key's grant read no lines written during the period (see $test_dir/a-during.out)"
fi

# --- row c: restart the Agent in the middle of the period --------------------------------------------
restart_at=$((started_epoch + 200))
while (( $(date +%s) < restart_at )); do sleep 5; done
if (( $(date +%s) >= period_end - 120 )); then
  fail "the suite is too slow for a restart in the middle of a $TEST_PERIOD_SECONDS s period"
fi
cp "$log_dir/start.log" "$test_dir/start-before-restart.log"
state_before="$(writer_state)"
stop_log_agent || fail "row c: the log Agent did not stop"
wait_until 60 3 "a read of lease $lease_a before the restart" read_lease "$lease_a" "$new_seed" "$test_dir/c-before-old.out" \
  || fail "row c: no read of lease $lease_a right after the stop"
wait_until 60 3 "a read of lease $lease_d before the restart" read_lease "$lease_d" "$new_seed" "$test_dir/c-before-new.out" \
  || fail "row c: no read of lease $lease_d right after the stop"
launch_log_agent || fail "row c: the log Agent did not restart (see $log_dir/start.log)"
restart_epoch="$(date +%s)"
log "the log Agent was restarted $(( restart_epoch - started_epoch )) s into the period"
wait_until 300 3 "the restarted Agent's heartbeat" bash -c "grep -q 'heartbeat accepted' '$log_dir/start.log'" \
  || fail "row c: the restarted Agent's heartbeat was not accepted"
wait_deployed "$lease_a" || row_fail c "lease $lease_a is not Active after the restart"
wait_deployed "$lease_d" || row_fail c "lease $lease_d is not Active after the restart"

# read_after_restart <lease> <wallet> <before> <after>: reads until the read after the restart holds exactly one declared gap
# (the Agent's gap for the restart), every line of the read before the stop again in the same place (check_prefix), and
# at least 256 lines written after the restart. The read before the stop can trail the restart's: the reader shows a
# batch once its signed head is seen, so that read may stop short of what the Agent had sent. So the gap is not required
# to start right after it; the caller checks that it starts after everything read before the stop.
read_after_restart() {
  local lease="$1" wallet="$2" before="$3" after="$4" deadline=$((SECONDS + 420))
  while true; do
    if read_lease "$lease" "$wallet" "$after.tmp"; then mv "$after.tmp" "$after"; fi
    if [[ -s "$after" ]] && [[ "$(grep -c '^declared gap' "$after")" == 1 ]] \
       && check_prefix "$before" "$after" >/dev/null \
       && (( $(stamps_after "$after" "$restart_epoch" | wc -l) >= 256 )); then
      return 0
    fi
    (( SECONDS < deadline )) || { echo "no complete read after the restart within 420 s" >&2; return 1; }
    sleep 5
  done
}
row_c_ok=1
for pair in "old:$lease_a:$new_seed" "new:$lease_d:$new_seed"; do
  IFS=: read -r which lease wallet <<<"$pair"
  before="$test_dir/c-before-$which.out"
  after="$test_dir/c-after-$which.out"
  if ! read_after_restart "$lease" "$wallet" "$before" "$after"; then
    row_c_ok=0
    row_fail c "lease $lease ($which key): the read after the restart does not place its gap (see $after)"
    continue
  fi
  read -r gap_from gap_to < <(declared_gap "$after")
  if [[ "$which" == new ]]; then gap_d_from="$gap_from"; gap_d_to="$gap_to"; fi
  before_max="$(record_sequences "$before" | sort -n | tail -n 1)"
  if (( gap_from <= ${before_max:-0} )); then
    row_c_ok=0; row_fail c "lease $lease ($which key): the gap $gap_from through $gap_to starts inside the lines read before the stop (up to $before_max)"
  fi
  if ! no_repeats "$after"; then row_c_ok=0; row_fail c "lease $lease: a sequence is read twice"; fi
  if ! missing_outside_gap "$after" "$gap_from" "$gap_to" >"$test_dir/c-missing-$which.out"; then
    row_c_ok=0; row_fail c "lease $lease: $(cat "$test_dir/c-missing-$which.out") outside the declared gap $gap_from through $gap_to"
  fi
  log "row c: lease $lease ($which key): the restart declares sequences $gap_from through $gap_to missing; $(record_count "$after") lines read after it"
done
state_after="$(writer_state)"
if [[ "$(wc -l <<<"$state_before")" != 2 ]]; then
  row_c_ok=0
  row_fail c "want 2 writer containers before the restart, found: [$state_before]"
fi
if [[ -z "$state_before" || "$state_before" != "$state_after" ]]; then
  row_c_ok=0
  row_fail c "the writer containers changed across the restart: before [$state_before] after [$state_after]"
fi
if grep -q 'key change period started' "$log_dir/start.log"; then
  row_c_ok=0
  row_fail c "the restarted Agent began a new key change period"
fi
if (( row_c_ok == 1 )); then
  row_pass c "a restart at $((restart_epoch - started_epoch)) s into the period: lines read before and after it, none repeated, only the declared gap missing; the containers keep their ids and start times; no new period"
fi

# --- rows b and d: the period ends once, and the old grant takes nothing more ------------------------
wait_until $((TEST_PERIOD_SECONDS + 300)) 5 "the key change period to end" \
  grep -q 'key change period ended' "$log_dir/start.log" \
  || { row_fail b "the key change period never ended in the Agent's log"; fail "$failures row(s) failed"; }
ended_epoch="$(log_epoch "$(grep -m1 'key change period ended' "$log_dir/start.log")")"
ends_logged="$(grep -c 'key change period ended' "$log_dir/start.log" || true)"
if (( ended_epoch - started_epoch < TEST_PERIOD_SECONDS || ended_epoch - started_epoch > TEST_PERIOD_SECONDS + 120 )) || [[ "$ends_logged" != 1 ]]; then
  row_fail b "the period ended $(( ended_epoch - started_epoch )) s after its start, logged $ends_logged times (want $TEST_PERIOD_SECONDS to $((TEST_PERIOD_SECONDS + 120)) s, once)"
fi
# read_old_clean <out>: a read of the old grant with the key in force that the reader does not alert on. Its
# exit code and its ALERT lines are both checked: a read that alerts is not a read of the stream.
read_old_clean() {
  # A read that names no line, or that says a node did not answer, is not a clean read of the old grant.
  read_lease "$lease_a" "$new_seed" "$1" || return 1
  grep -q '^ALERT' "$1" && return 1
  grep -q 'node did not answer' "$1" && return 1
  (( $(record_count "$1") > 0 ))
}
# Let the old session drain its queued lines, then read the old grant.
while (( $(date +%s) < ended_epoch + 40 )); do sleep 5; done
row_b_reads_ok=1
row_b_first_ok=0
if wait_until 60 5 "the old grant's read after the end" read_old_clean "$test_dir/b-first.out"; then
  b1_max="$(max_stamp "$test_dir/b-first.out" || true)"
  b1_count="$(record_count "$test_dir/b-first.out")"
  if [[ -n "$b1_max" ]] && (( b1_max <= ended_epoch + 3 && b1_max <= period_end + 3 )); then
    row_b_first_ok=1
  else
    row_fail b "the old grant read a line written at ${b1_max:-none}, after the ended line at $ended_epoch and the period end at $period_end"
  fi
else
  row_b_reads_ok=0
  row_fail b "no clean read of the old grant after the end (exit or ALERT): $(grep -h '^ALERT\|^incomplete' "$test_dir/b-first.out" 2>/dev/null | head -n 2 | cut -c1-220)"
fi
# While the new key's lines keep arriving, the old grant's read must not grow.
while (( $(date +%s) < ended_epoch + 200 )); do sleep 5; done
if wait_until 120 5 "the old grant's second read" read_old_clean "$test_dir/b-second.out"; then
  b2_max="$(max_stamp "$test_dir/b-second.out" || true)"
  b2_count="$(record_count "$test_dir/b-second.out")"
  if (( row_b_first_ok == 1 )) && [[ "$b2_count" == "${b1_count:-x}" && "$b2_max" == "${b1_max:-x}" ]]; then
    row_pass b "the period ended once, $(( ended_epoch - started_epoch )) s after its start; the old grant's read holds $b1_count lines, last written at $b1_max, and did not grow over the next $(( $(date +%s) - ended_epoch )) s"
  elif (( row_b_first_ok == 1 )); then
    row_fail b "the old grant's read grew after the end: $b1_count lines (last $b1_max) then $b2_count (last $b2_max)"
  fi
else
  row_b_reads_ok=0
  row_fail b "no clean second read of the old grant after the end (exit or ALERT): $(grep -h '^ALERT\|^incomplete' "$test_dir/b-second.out" 2>/dev/null | head -n 2 | cut -c1-220)"
fi

# row d: the new key's grant keeps its logs after the period ends. Its lines written after the end are read, in sequence.
row_d_ok=0
for _ in $(seq 1 60); do
  if read_lease "$lease_d" "$new_seed" "$test_dir/d-after.out" \
     && (( $(stamps_after "$test_dir/d-after.out" "$((ended_epoch + 3))" | wc -l) >= 256 )); then
    row_d_ok=1; break
  fi
  sleep 5
done
if (( row_d_ok == 1 )) && missing_outside_gap "$test_dir/d-after.out" "$gap_d_from" "$gap_d_to" >/dev/null; then
  row_pass d "lease $lease_d (new key) read $(stamps_after "$test_dir/d-after.out" "$((ended_epoch + 3))" | wc -l) lines written after the period ended, in sequence (its only gap is the restart's)"
else
  row_fail d "lease $lease_d (new key): no complete read of its lines after the period ended: $(grep -h '^ALERT\|^incomplete' "$test_dir/d-after.out" 2>/dev/null | head -n 2 | cut -c1-220) (reads kept in ${e2e_read_dir})"
fi

if (( failures > 0 )); then
  # The reads and the Agent's logs outlive the cleanup, for the next look at a failed row.
  mkdir -p "$e2e_read_dir" && cp "$test_dir"/*.out "$log_dir/start.log" "$test_dir/start-before-restart.log" "$e2e_read_dir/" 2>/dev/null || true
  log "the reads and the Agent logs of this run are kept in $e2e_read_dir"
  fail "$failures row(s) failed"
fi
touch "$test_dir/PASSED"
log "suite 118: all rows passed"
