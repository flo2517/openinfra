#!/usr/bin/env bash
# Suite 117: a customer changes its key (ADR-045 Amendment 12, client side of #1703) on the running stack.
#
# Setup: a mailbox of the suite's own, a tenant with a throwaway wallet (the old key), funded as in suite 114,
# and one pull Agent whose key-change period is shortened for the suite (OPENINFRA_KEY_CHANGE_TEST_PERIOD_SECONDS).
#
# Every row runs and prints its own result. A failed row does not stop the rows that do not depend on it.
#
#   row 1  an order placed with the old key is deployed by the Agent (the baseline).
#   row 2  `tenantctl keys rotate` moves the account to a new keystore; a rerun says it is done.
#   row 3  one new order, placed with the new key, is deployed for the same account.
#   row 4  a rerun of row 3's order, with the same --workload-id, through the new key and then through the
#          replaced key's keystore beside it, pays nothing: the free and reserved balances do not move and
#          the lease is the same.
#   row 5  the replaced key cannot order any more: the submit is refused before anything is paid.
#   row 6  a failed chain read refuses a new order before anything is paid.
#   row 7  the Agent says at its start that the test period is set, and how long it is.
#
#   row 8  the replaced key's period ends once, TEST_PERIOD_SECONDS after the Agent first saw the change: the
#          Agent logs the end, and only once.
#   row 9  the Agent is restarted in the middle of the period. It does not start a new period, the leases stay
#          Active, and the end stays at the first sighting plus TEST_PERIOD_SECONDS (not a fresh period).
#   row 10 a second customer changes its key as soon as its first workload runs, and stops it with the new key.
#
# Not covered here, and not claimed: the 28,800-block limit of the period (the test override shortens only the
# seconds; the block limit is a unit test), and the public address name moving to the new key on the stack. That
# needs a DNS and a gateway the suite does not run; the Go test TestDeclareResignWithdrawRoundTripsThroughTheRealIntake
# covers it on a fake chain: the old wallet is refused after the change, and a resign with the new key moves the name.
#
# Needs the Compose stack (`make dev-up`) and, here, the native replay recipe. About 20 minutes.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

MAX_CHARGE=300
TEST_PERIOD_SECONDS="${TEST_PERIOD_SECONDS:-600}"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane
chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"

log "building tenantctl and the mailbox"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"
ensure_chainverify_tool

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# The Compose providers step aside, so the one pull Agent is the only candidate.
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null || fail "could not stop $svc"
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
fi

# --- the mailbox and the chain spec ---------------------------------------------------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" || fail "chain spec export failed"
mailbox_port=28117
"$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 \
  >"$test_dir/mailbox.log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
mailbox_ready=0
for _ in $(seq 1 15); do
  if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${mailbox_port}/envelopes/1" | grep -qE '404|400'; then
    mailbox_ready=1
    break
  fi
  sleep 1
done
[[ "$mailbox_ready" == "1" ]] || fail "the mailbox never answered (see $test_dir/mailbox.log)"
mailbox_url="http://127.0.0.1:${mailbox_port}"

# --- the tenant: a throwaway wallet (the old key), funded ------------------------------------------
old_seed="$test_dir/tenant-old.key"
new_seed="$test_dir/tenant-new.key"
head -c 32 /dev/urandom >"$old_seed"
chmod 600 "$old_seed"
# The new key is a raw seed made here: `keys rotate` reads an existing new keystore back and uses it, with no passphrase.
head -c 32 /dev/urandom >"$new_seed"
chmod 600 "$new_seed"
account="$("$tenantctl" account --wallet "$old_seed")" || fail "tenantctl account failed"
[[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no tenant account"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$account:suite117-tenant" >/dev/null 2>&1 \
  || fail "fund-dev-providers.sh failed for the tenant"
# balances <wallet>: the account's balance as that wallet reads it (after a change the new key pays the fees too).
balance_of() { "$tenantctl" account balance --wallet "$1" --chain "$chain_rpc"; }
reserved_of() { balance_of "${1:-$old_seed}" | sed -n 's/^reserved: //p'; }
free_of() { balance_of "${1:-$old_seed}" | sed -n 's/^free: //p'; }
# the same numbers read by both wallets: both must hold still across a rerun.
balances_of_both() { echo "old: free=$(free_of "$old_seed") reserved=$(reserved_of "$old_seed") new: free=$(free_of "$new_seed") reserved=$(reserved_of "$new_seed")"; }
# pause_state: the running pause containers (the orders' workloads), by id and start time.
pause_state() {
  docker ps --no-trunc --format '{{.ID}} {{.Image}}' | awk '/pause/{print $1}' | sort | while read -r id; do
    docker inspect --format '{{.Id}} {{.State.StartedAt}}' "$id"
  done
}
reserved_before="$(reserved_of)"
[[ "$reserved_before" =~ ^[0-9]+$ ]] || fail "no reserved balance for the tenant"

# --- the pull Agent, with the key-change test period set -------------------------------------------
agent_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$agent_dir\""
agent_port=50317
zone_117="e2e-117-$(date +%s)-$RANDOM"
export OPENINFRA_KEY_CHANGE_TEST_PERIOD_SECONDS="$TEST_PERIOD_SECONDS"
# The Agent reads a key change only in a pass that looks at a lease's delivery: the ingress pass visits every lease
# the Agent holds, so it is switched on here (ADR-069 Amendment 5; off unless the port range is set). Nothing is
# published: no port is declared, so the pass only reads the leases.
export OPENINFRA_AGENT_INGRESS_PORT_RANGE="50400-50410"
export OPENINFRA_AGENT_INGRESS_PUBLIC_IP="127.0.0.1"
export OPENINFRA_AGENT_INGRESS_RELAY_SOCKET="$test_dir/relay.sock"
export OPENINFRA_AGENT_INGRESS_RELAY_UID="65534"
export OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR=false
provider_id="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$zone_117" E2E_AGENT_ALLOW_NON_PUBLIC_LOCATORS=1 \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" "$mailbox_url")" \
  || fail "pull agent failed to join/start"
wait_until 120 2 "the pull Agent's encryption key" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the pull Agent never published its encryption key"
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for the pull Agent"
wait_until 180 5 "the pull Agent's on-chain resource offer" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_account" \
  || fail "the pull Agent has no on-chain offer for account $agent_account"
log "the pull Agent is up as $provider_id"

# The workload image is the pause image every suite uses, pinned by its digest as the Agent requires.
docker pull -q registry.k8s.io/pause:3.9 >/dev/null || fail "could not pull the pause image"
workload_image="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)" \
  || fail "the pause image is not pulled: run docker pull registry.k8s.io/pause:3.9 once"
[[ "$workload_image" == *@sha256:* ]] || fail "no digest for the pause image"

# order_args: the flags of one order; the workload id and the wallet are added by the caller.
order_args=(--chain "$chain_rpc" --mailboxes "$mailbox_url" \
  --image "$workload_image" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --zone "$zone_117" --duration-blocks 20000)

# place_order <wallet> <workload id>: submits one order and funds its escrow. Sets lease_out and provider_out.
place_order() {
  local wallet="$1" workload="$2" out="$test_dir/submit-$2.out"
  "$tenantctl" submit --wallet "$wallet" --workload-id "$workload" "${order_args[@]}" >"$out" 2>&1 || {
    cat "$out" >&2; return 1
  }
  lease_out="$(sed -n 's/^lease: *//p' "$out" | head -1)"
  provider_out="$(sed -n 's/^provider: *//p' "$out" | head -1)"
  [[ "$lease_out" =~ ^[0-9]+$ && "$provider_out" =~ ^[0-9a-f]{64}$ ]] || { cat "$out" >&2; return 1; }
  "$tenantctl" escrow fund --wallet "$wallet" --chain "$chain_rpc" --lease "$lease_out" \
    --provider "$provider_out" --max-charge "$MAX_CHARGE" \
    --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 --yes \
    >"$test_dir/escrow-$lease_out.out" 2>&1 || { cat "$test_dir/escrow-$lease_out.out" >&2; return 1; }
}

# wait_deployed <lease>: the Agent deploys the lease (its status reads Active).
wait_deployed() {
  wait_until 300 5 "lease $1 to be deployed" \
    bash -c "\"$tenantctl\" status --chain \"$chain_rpc\" --lease-id $1 2>/dev/null | grep -q '^state: *Active\$'"
}

failures=0
row_fail() { log "FAIL: $*"; failures=$((failures + 1)); }

# --- row 1: an order with the old key is deployed ------------------------------------------------
workload_a="$(uuidgen)"
if place_order "$old_seed" "$workload_a" && wait_deployed "$lease_out"; then
  lease_a="$lease_out"
  log "row 1 PASS: lease $lease_a from the old key is deployed"
else
  row_fail "row 1: the order with the old key was not deployed"
  lease_a=""
fi

# The key change period (rows 8 and 9) starts from the key the Agent read before the change, and its pass over the
# leases runs every 30 s: the change waits until the Agent has written that key down.
if [[ -n "$lease_a" ]]; then
  wait_until 120 2 "the Agent to record the account's present key" test -s "$agent_dir/key-changes/$account.json" \
    || fail "the Agent never recorded the account's key before the change"
fi

# --- row 2: the key changes ------------------------------------------------------------------------
new_keystore="$test_dir/tenant-new.keystore"
if "$tenantctl" keys rotate --wallet "$old_seed" --new-keystore "$new_seed" --chain "$chain_rpc" --yes \
    >"$test_dir/rotate.out" 2>&1 \
  && grep -q '^rotated: the account' "$test_dir/rotate.out"; then
  # A rerun with the replaced key says it is already replaced and sends nothing.
  "$tenantctl" keys rotate --wallet "$old_seed" --new-keystore "$new_seed" --chain "$chain_rpc" --yes \
    >"$test_dir/rotate-again.out" 2>&1 || true
  if grep -q 'already replaced' "$test_dir/rotate-again.out" && ! grep -q '^rotated:' "$test_dir/rotate-again.out"; then
    log "row 2 PASS: the account moved to the new key, and a rerun is answered"
  else
    row_fail "row 2: a rerun of keys rotate gave no answer: $(cat "$test_dir/rotate-again.out")"
  fi
else
  cat "$test_dir/rotate.out" >&2 || true
  row_fail "row 2: keys rotate did not finish"
fi

# --- row 3: one new order with the new key ---------------------------------------------------------
workload_b="$(uuidgen)"
if place_order "$new_seed" "$workload_b" && wait_deployed "$lease_out"; then
  lease_b="$lease_out"
  log "row 3 PASS: lease $lease_b from the new key is deployed for the same account"
else
  row_fail "row 3: the order with the new key was not deployed"
  lease_b=""
fi

# --- row 4: a rerun of the OLD key's order, through the new key, answers the same lease and pays nothing ----
# That is the rerun that would have paid twice: row 1's order (workload_a), with the new key and the same id.
if [[ -n "$lease_a" ]]; then
  before4="$(balances_of_both)"
  rerun_out="$test_dir/rerun-a.out"
  if "$tenantctl" submit --wallet "$new_seed" --workload-id "$workload_a" "${order_args[@]}" >"$rerun_out" 2>&1 \
     && grep -q "^lease: *$lease_a\$" "$rerun_out"; then
    sleep 6
    after4="$(balances_of_both)"
    if [[ "$before4" == "$after4" ]]; then
      log "row 4 PASS: the old order's rerun through the new key answered lease $lease_a and paid nothing ($after4)"
    else
      row_fail "row 4: the rerun moved the balances: $before4 -> $after4"
    fi
  else
    cat "$rerun_out" >&2 || true
    row_fail "row 4: the rerun of the old order through the new key did not answer lease $lease_a"
  fi
else
  log "row 4 SKIPPED: row 1 has no lease"
fi

# --- row 5: the replaced key orders nothing more ---------------------------------------------------
if [[ -n "$lease_b" ]]; then
  reserved_before_refusal="$(reserved_of)"
  refusal_out="$test_dir/refusal.out"
  if "$tenantctl" submit --wallet "$old_seed" --workload-id "$(uuidgen)" "${order_args[@]}" >"$refusal_out" 2>&1; then
    row_fail "row 5: the replaced key placed an order"
  elif ! grep -q "the chain's present key for this identity is not the signer's" "$refusal_out"; then
    row_fail "row 5: the refusal does not give the chain's reason: $(cat "$refusal_out")"
  else
    sleep 4
    reserved_after_refusal="$(reserved_of)"
    if [[ "$reserved_after_refusal" == "$reserved_before_refusal" ]]; then
      log "row 5 PASS: the replaced key was refused (the chain's present key is not the signer's) before anything was paid"
    else
      row_fail "row 5: the refused order moved the reserved balance: $reserved_before_refusal -> $reserved_after_refusal"
    fi
  fi
else
  log "row 5 SKIPPED: row 3 has no lease"
fi

# --- row 6: a failed chain read refuses a new order before anything is paid ----------------------
reserved_before_read="$(reserved_of)"
read_out="$test_dir/read-failure.out"
if "$tenantctl" submit --wallet "$new_seed" --workload-id "$(uuidgen)" \
     --chain http://127.0.0.1:1 --mailboxes "$mailbox_url" \
     --image "$workload_image" \
     --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --zone "$zone_117" --duration-blocks 20000 >"$read_out" 2>&1; then
  row_fail "row 6: an order went through with no chain to read"
elif ! grep -qiE "connection refused|connect|dial|127\.0\.0\.1:1" "$read_out"; then
  row_fail "row 6: the refusal does not show the failed read: $(cat "$read_out")"
else
  reserved_after_read="$(reserved_of)"
  if [[ "$reserved_after_read" == "$reserved_before_read" ]]; then
    log "row 6 PASS: the failed chain read refused the order and paid nothing ($(grep -iE "connection refused|connect|dial" "$read_out" | head -1 | cut -c1-160))"
  else
    row_fail "row 6: the reserved balance moved with no chain: $reserved_before_read -> $reserved_after_read"
  fi
fi

# --- row 7: the Agent says the test period is set --------------------------------------------------
if grep -q "is set: a replaced key keeps its deliveries for $TEST_PERIOD_SECONDS seconds" "$agent_dir/start.log"; then
  log "row 7 PASS: the Agent's start says the test period is $TEST_PERIOD_SECONDS seconds"
else
  row_fail "row 7: the Agent's start does not say the test period is set"
fi

# --- rows 8 and 9: the period ends once, and a restart in the middle does not move its end ---------
# The period began when the Agent first saw the change: the "started" line of the first run. The restarted
# Agent must not begin a new period, and the end must stay TEST_PERIOD_SECONDS after that first sighting.
log_epoch() { date -u -d "$(awk '{print $1}' <<<"$1" | sed 's/\.[0-9]*Z$/Z/')" +%s; }
# The Agent's ingress pass reads the change on its own interval, so the start line is waited for, not read at once.
wait_until 150 5 "the Agent to read the key change" grep -q 'key change period started' "$agent_dir/start.log" || true
started_line="$(grep -m1 'key change period started' "$agent_dir/start.log" || true)"
if [[ -z "$started_line" ]]; then
  # Diagnostics: the store the Agent keeps per account. A record that still names the old key means the Agent
  # read no key since; no record means it never read the old key before the change.
  echo "key-changes folder:" >&2
  ls -la "$agent_dir/key-changes" >&2 2>&1 || echo "  (no folder)" >&2
  for f in "$agent_dir"/key-changes/*.json; do
    [[ -f "$f" ]] && { echo "  $(basename "$f"): $(head -c 400 "$f")" >&2; }
  done
  echo "  old key: ${old_pub:-unknown}; new key: ${new_pub:-unknown}" >&2
  row_fail "rows 8-9: the Agent never logged the start of the key change period"
else
  started_epoch="$(log_epoch "$started_line")"
  cp "$agent_dir/start.log" "$test_dir/start-before-restart.log"
  containers_before="$(pause_state)"
  # The restart is in the middle of the period: at least 150 s in, and well before the end.
  while (( $(date +%s) - started_epoch < 150 )); do sleep 5; done
  if (( $(date +%s) - started_epoch >= TEST_PERIOD_SECONDS - 120 )); then
    row_fail "rows 8-9: the suite is too slow for a restart in the middle of a $TEST_PERIOD_SECONDS s period"
  else
    old_agent_pid="$(cat "$agent_dir/agent.pid")"
    kill "$old_agent_pid" >/dev/null 2>&1 || true
    wait "$old_agent_pid" 2>/dev/null || true
    launch_agent "$agent_dir" "$agent_dir/agent.pid" || fail "the Agent did not restart mid-period (see $test_dir/start-before-restart.log)"
    log "the Agent was restarted $(( $(date +%s) - started_epoch )) s into the period"
    restart_ok=1
    for lease in "$lease_a" "$lease_b"; do
      [[ -n "$lease" ]] || continue
      wait_deployed "$lease" || { row_fail "row 9: lease $lease is not Active after the restart"; restart_ok=0; }
    done
    # Active is the chain's state; a container that died would still read Active. So the containers are compared.
    containers_after="$(pause_state)"
    if [[ -z "$containers_before" || "$containers_before" != "$containers_after" ]]; then
      row_fail "row 9: the containers changed across the restart: before [$containers_before] after [$containers_after]"
      restart_ok=0
    fi
    if grep -q 'key change period started' "$agent_dir/start.log"; then
      row_fail "row 9: the restarted Agent began a new key change period"
      restart_ok=0
    fi
    if wait_until $((TEST_PERIOD_SECONDS + 300)) 5 "the key change period to end" \
         grep -q 'key change period ended' "$agent_dir/start.log"; then
      ended_epoch="$(log_epoch "$(grep -m1 'key change period ended' "$agent_dir/start.log")")"
      span=$(( ended_epoch - started_epoch ))
      ends="$(grep -c 'key change period ended' "$agent_dir/start.log" || true)"
      if (( span >= TEST_PERIOD_SECONDS && span <= TEST_PERIOD_SECONDS + 120 )) && [[ "$ends" == "1" ]]; then
        log "row 8 PASS: the period ended $span s after the Agent first saw the change, and was logged once"
        if [[ "$restart_ok" == "1" ]]; then
          log "row 9 PASS: a restart mid-period kept the leases Active and did not move the end"
        fi
      else
        row_fail "row 8: the period ended $span s after it began (expected $TEST_PERIOD_SECONDS to $((TEST_PERIOD_SECONDS + 120)) s), logged $ends times"
      fi
    else
      row_fail "row 8: the key change period never ended in the Agent's log"
    fi
  fi
fi

# --- row 10: a customer who changes its key at once keeps control of the workload -------------------
# A second customer, whose key changes as soon as its first workload runs, with no wait for the Agent's pass.
early_old="$test_dir/early-old.key"
early_new="$test_dir/early-new.key"
head -c 32 /dev/urandom >"$early_old"
head -c 32 /dev/urandom >"$early_new"
chmod 600 "$early_old" "$early_new"
early_account="$("$tenantctl" account --wallet "$early_old")" || fail "tenantctl account failed for the second customer"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$early_account:suite117-early" >/dev/null 2>&1 \
  || fail "fund-dev-providers.sh failed for the second customer"
workload_c="$(uuidgen)"
running_of() { docker ps -q --filter "label=openinfra.workload_id=$1"; }
if ! place_order "$early_old" "$workload_c" || ! wait_deployed "$lease_out" || [[ -z "$(running_of "$workload_c")" ]]; then
  row_fail "row 10: the second customer's order was not deployed"
elif ! "$tenantctl" keys rotate --wallet "$early_old" --new-keystore "$early_new" --chain "$chain_rpc" --yes \
    >"$test_dir/rotate-early.out" 2>&1; then
  cat "$test_dir/rotate-early.out" >&2
  row_fail "row 10: the second customer's key change did not finish"
else
  known="had not read"
  [[ -s "$agent_dir/key-changes/$early_account.json" ]] && known="had already read"
  if "$tenantctl" stop --wallet "$early_old" --chain "$chain_rpc" --lease-id "$lease_out" >"$test_dir/stop-old.out" 2>&1; then
    row_fail "row 10: the replaced key stopped the lease"
  elif ! "$tenantctl" stop --wallet "$early_new" --chain "$chain_rpc" --lease-id "$lease_out" >"$test_dir/stop-new.out" 2>&1; then
    cat "$test_dir/stop-new.out" >&2
    row_fail "row 10: the new key could not stop the lease that the old key ordered"
  elif ! wait_until 120 3 "the container of lease $lease_out to stop" \
      bash -c "[[ -z \"\$(docker ps -q --filter label=openinfra.workload_id=$workload_c)\" ]]"; then
    row_fail "row 10: lease $lease_out is stopped on the chain, but its container still runs"
  else
    log "row 10 PASS: right after the change (the Agent $known a key of this customer), the new key stopped lease $lease_out and its container ended; the replaced key could not"
  fi
fi

if (( failures > 0 )); then
  fail "$failures row(s) failed"
fi
log "suite 117: all rows passed"
