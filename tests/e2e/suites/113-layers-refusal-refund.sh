#!/usr/bin/env bash
# Suite 113: a lease the Agent refuses (image layers off) stays pending, and the customer gets it
# back by the stop that status printed (ADR-077; step (c) of the layers customer path).
#
# One pull Agent starts with the image layers explicitly off, so it refuses a workload that names a
# layer. The tenant submits that workload and funds its escrow. Then:
#   1. the lease is not deployed (no "pull-path deploy succeeded" in the Agent's log) and its state is Created;
#   2. `tenantctl status` prints the advice: the stop command and the block it is free from;
#   3. the finalized head reaches that block;
#   4. the stop command, copied exactly from status, runs and cancels the lease;
#   5. the tenant's free balance is back above the funded balance by the escrow, less fees.
#
# Fee budget: the balance check allows FEE_BUDGET_UNITS for the submit, fund and stop calls.
# Needs the Compose stack (`make dev-up`) and the native replay recipe; not in CI.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

FEE_BUDGET_UNITS="${FEE_BUDGET_UNITS:-10000000}"
MAX_CHARGE=300

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log "building tenantctl and the mailbox"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"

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

# The finalized head, as a decimal block number.
finalized_block() {
  local hash number
  hash="$(curl -s -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}' "$chain_rpc" \
    | sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p')"
  number="$(curl -s -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"chain_getHeader\",\"params\":[\"$hash\"]}" "$chain_rpc" \
    | sed -n 's/.*"number":"0x\([0-9a-f]*\)".*/\1/p')"
  [[ -n "$number" ]] || return 1
  printf '%d\n' "0x$number"
}

# The free balance, from `tenantctl account balance`.
free_balance() {
  "$tenantctl" account balance --wallet "$tenant_seed" --chain "$chain_rpc" | sed -n 's/^free: //p'
}

# --- the mailbox and the chain spec -------------------------------------------------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" || fail "chain spec export failed"
mailbox_port=28113
"$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 --image-layers \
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

# --- the tenant: a throwaway wallet, funded -----------------------------------------------------
tenant_seed="$test_dir/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"
tenant_account="$("$tenantctl" account --wallet "$tenant_seed")" || fail "tenantctl account failed"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "no tenant account"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite113-tenant" >/dev/null 2>&1 \
  || fail "fund-dev-providers.sh failed for the tenant"
before_balance="$(free_balance)"
[[ "$before_balance" =~ ^[0-9]+$ ]] || fail "no free balance for the tenant"

# --- the pull Agent, with the image layers explicitly off ---------------------------------------
agent_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$agent_dir\""
agent_port=50300
zone_113="e2e-113-$(date +%s)-$RANDOM"
export OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR=false
provider_id="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$zone_113" E2E_AGENT_ALLOW_NON_PUBLIC_LOCATORS=1 \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" \
  "http://127.0.0.1:${mailbox_port}")" || fail "pull agent failed to join/start"
wait_until 120 2 "the pull Agent's encryption key" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the pull Agent never published its encryption key"
wait_until 180 5 "the pull Agent's on-chain resource offer" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')" \
  || fail "the pull Agent has no on-chain offer"
log "the pull Agent is up as $provider_id with the layers off"

# --- 1. the workload names a layer; the Agent refuses it, so the lease stays pending ------------
manifest_digest="sha256:$(printf 'suite113 dummy manifest' | sha256sum | cut -d' ' -f1)"
submit_out="$test_dir/submit.out"
set +e
"$tenantctl" submit --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --image "registry.example/suite113/app@$manifest_digest" --image-layers "$manifest_digest" \
  --workload-id "$(uuidgen)" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --zone "$zone_113" --duration-blocks 20000 >"$submit_out" 2>&1
set -e
lease="$(sed -n 's/^lease: *//p' "$submit_out" | head -1)"
[[ "$lease" =~ ^[0-9]+$ ]] || { cat "$submit_out" >&2; fail "submit reported no lease"; }
provider_on_lease="$(sed -n 's/^provider: *//p' "$submit_out" | head -1)"
[[ "$provider_on_lease" =~ ^[0-9a-f]{64}$ ]] || fail "submit reported no provider"

"$tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$lease" \
  --provider "$provider_on_lease" --max-charge "$MAX_CHARGE" \
  --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 --yes \
  >"$test_dir/escrow.out" 2>&1 || { cat "$test_dir/escrow.out" >&2; fail "escrow fund failed"; }
funded_balance="$(free_balance)"
sleep 30
if grep -q "pull-path deploy succeeded" "$agent_dir/start.log"; then
  fail "the Agent deployed lease $lease although its image layers are off"
fi
status_out="$("$tenantctl" status --chain "$chain_rpc" --lease-id "$lease")" || fail "tenantctl status failed"
printf '%s\n' "$status_out" | grep -q '^state: *Created$' || { printf '%s\n' "$status_out" >&2; fail "lease $lease is not pending (Created)"; }
log "1. lease $lease stays pending: the Agent refused the layers and deployed nothing"

# --- 2. status prints the advice, and the stop command to run ------------------------------------
stop_cmd="$(printf '%s\n' "$status_out" | sed -n 's/.*`tenantctl stop \(.*\)`.*/\1/p' | head -1)"
free_block="$(printf '%s\n' "$status_out" | sed -n 's/.*from block \([0-9]*\) run `tenantctl stop.*/\1/p' | head -1)"
[[ -n "$stop_cmd" && "$free_block" =~ ^[0-9]+$ ]] || { printf '%s\n' "$status_out" >&2; fail "status printed no stop command and block"; }
log "2. status advice: the stop is free from block $free_block: tenantctl stop $stop_cmd"

# --- 3. wait for the finalized head to reach that block -----------------------------------------
export -f finalized_block
export chain_rpc
wait_until 900 15 "the finalized head to reach block $free_block" \
  bash -c "[[ \$(finalized_block) -ge $free_block ]]" || fail "the chain did not reach block $free_block"

# --- 4. run the stop exactly as status printed it -------------------------------------------------
read -r -a stop_words <<< "${stop_cmd//<seed>/$tenant_seed}"
stop_out="$test_dir/stop.out"
"$tenantctl" stop "${stop_words[@]}" >"$stop_out" 2>&1 || { cat "$stop_out" >&2; fail "the advised stop failed"; }
grep -q "cancelled before it started" "$stop_out" || { cat "$stop_out" >&2; fail "the stop did not cancel lease $lease"; }
log "3. the advised stop cancelled lease $lease"

# --- 5. the balance: the escrow is back, and only fees are gone ----------------------------------
after_balance="$(free_balance)"
if (( after_balance + FEE_BUDGET_UNITS < before_balance )); then
  fail "the tenant lost more than the fee budget: before $before_balance, after $after_balance"
fi
if (( after_balance < funded_balance + MAX_CHARGE - FEE_BUDGET_UNITS )); then
  fail "the escrow did not come back: funded $funded_balance, after $after_balance"
fi
log "4. balance before $before_balance, funded $funded_balance, after the stop $after_balance (fees within $FEE_BUDGET_UNITS)"
log "suite 113 passed"
