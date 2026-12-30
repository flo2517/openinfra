#!/usr/bin/env bash
# Suite 104 (issue #796): a tenant is told of a planned stop before it happens.
# The Agent signs a NOTICE entry in its own event log (ADR-039 Amendment 5) for
# the two stops it knows in advance. Each row reads the exported log through
# `observe` while the container still runs, then watches the container stop.
#
#   row 1  LEASE_END: a short lease runs to the end of its term. The notice names
#          the lease's own end block; it is read before that block is finalized,
#          and the container stops only after it. The signed STOPPED entry
#          (LEASE_ENDED, ADR-039 Amendment 7) comes after the NOTICE, and
#          observe verifies it against the lease's own end.
#   row 2  ESCROW_EXHAUSTED: a lease whose small escrow is used up. The notice names
#          a time; it is read before that time, the container stops only after it,
#          and the signed STOPPED entry (PROVIDER_STATEMENT) comes after the NOTICE.
#
# Each row prints how long before the stop the notice was readable.
#
# `observe` answers "not-verified" on a log that still runs and on row 2's, as it
# should: it has no check for that end, and no tenant asked for the stop. The rows
# use what it does check: the hash chain, and that the lease's provider signed every
# entry.
#
# Needs the full stack (make dev-up) with on-chain scheduling on, like suite 70.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy
ensure_shared_binaries
ensure_chainverify_tool
chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}"

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""
for tool in mailbox tenantctl k9export observe controlplane-admin; do
  (cd "$repo_root/control-plane" && go build -o "$test_dir/$tool" "./cmd/$tool") || fail "$tool does not build"
done

bridge_account="$(tr -d '[:space:]' <"$repo_root/deployments/local/certs/bridge-public.hex")" \
  || fail "the dev bridge public key is missing; run deployments/scripts/generate-dev-certs.sh"

rpc_result() {
  curl -fsS -H 'Content-Type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[$2]}" "$chain_rpc" | jq -er '.result'
}
finalized_block() {
  local hash number
  hash="$(rpc_result chain_getFinalizedHead "")" || return 1
  number="$(rpc_result chain_getHeader "\"$hash\"" | jq -er '.number')" || return 1
  echo $((number))
}
genesis="$(rpc_result chain_getBlockHash 0)" || fail "could not read the chain's genesis hash"

# --- mailbox, Agent and tenant ------------------------------------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$peer_id" \
  || fail "chain spec export failed"

mailbox_url="http://127.0.0.1:$((28084 + ${OPENINFRA_PORT_OFFSET:-0}))"
"$test_dir/mailbox" --chain "$chain_rpc" --listen "${mailbox_url#http://}" --max-leases 64 --sweep-secs 10 \
  >"$test_dir/mailbox.log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
mailbox_answers() {
  curl -s -o /dev/null -w '%{http_code}' "$mailbox_url/envelopes/1" | grep -qE '404|400'
}
wait_until 15 1 "the mailbox" mailbox_answers || fail "the mailbox never answered: $(cat "$test_dir/mailbox.log")"

# The attestation switch is on for this Agent only. Its entries are accepted only
# under a certificate in its own name, so it enrolls at join, as a real provider
# does. The zone keeps the chain's choice on this Agent.
escrow_wait_secs=90
agent_dir="$(mktemp -d)"
zone="e2e-104-$(unique_suffix)"
provider_id="$(OPENINFRA_AGENT_ATTESTATION_ENABLED=true E2E_AGENT_ENROLL=1 E2E_AGENT_ZONE="$zone" \
  E2E_AGENT_EXHAUSTED_STOP_SECS="$escrow_wait_secs" \
  start_chain_mode_agent "$agent_dir" "$((50132 + ${OPENINFRA_PORT_OFFSET:-0}))" "$chain_spec_path" \
  "$agent_dir/agent.pid" pull "$mailbox_url")" || fail "the pull Agent did not start"
agent_log="$agent_dir/start.log"
provider="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
[[ "$provider" =~ ^[0-9a-f]{64}$ ]] || fail "agent-cli account did not print 64 hex"
wait_until 120 2 "the Agent's encryption key on chain" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_log" \
  || fail "the Agent never published its encryption key: $(tail -n 20 "$agent_log")"
wait_until_reporting 180 5 "the Agent's on-chain offer" --fatal 3 -- \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$provider" \
  || fail "the Agent's offer never reached the chain"
# The zone is declared by a second call: both must be in before a submission names it.
wait_until 120 2 "the Agent's whole offer" \
  grep -q "the finalized offer matches this Agent's inventory" "$agent_log" \
  || fail "the Agent never finished publishing its offer: $(tail -n 20 "$agent_log")"

tenant_seed="$test_dir/tenant.key"
(umask 077 && head -c 32 /dev/urandom >"$tenant_seed")
tenant="$("$test_dir/tenantctl" account --wallet "$tenant_seed")" || fail "tenantctl account failed"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant:suite104-tenant" \
  >"$test_dir/fund.out" 2>&1 || fail "could not fund the tenant: $(cat "$test_dir/fund.out")"
docker pull -q registry.k8s.io/pause:3.9 >/dev/null
image="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"

# --- helpers ------------------------------------------------------------------
# submit <workload> <blocks>: a lease signed by the tenant, on this Agent. Prints its id.
submit() {
  local out="$test_dir/submit-$1.out" lease
  "$test_dir/tenantctl" submit --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "$mailbox_url" \
    --image "$image" --workload-id "$1" --cpu-millicores 100 --ram-mb 32 --storage-gb 1 \
    --zone "$zone" --duration-blocks "$2" --wait-secs 120 >"$out" 2>&1 || { cat "$out" >&2; return 1; }
  grep -qE "^provider: *$provider\$" "$out" && grep -q "delivery:.*HTTP 200" "$out" || { cat "$out" >&2; return 1; }
  lease="$(sed -n 's/^lease: *//p' "$out" | head -n 1)"
  [[ "$lease" =~ ^[0-9]+$ ]] || { cat "$out" >&2; return 1; }
  echo "$lease"
}

running() {
  local ids
  ids="$(docker ps --filter "name=openinfra-$1" --format '{{.ID}}')" || fail "docker ps failed"
  [[ -n "$ids" ]]
}
stopped() { ! running "$1"; }

# observe_log <workload> <lease>: exports the Agent's signed log and reads it with
# observe, into $test_dir/observe-<workload>.json. Exit 3 is observe's "not
# verified", with its result printed (see the header).
observe_log() {
  local workload="$1" lease="$2" log_file="$test_dir/log-$1.json" export_file="$test_dir/export-$1.json" anchor rc=0
  "$test_dir/controlplane-admin" export-attested-log "$provider_id" "$workload" "$log_file" || return 1
  # The export is read at the entry observe reports: the first STOPPED after the
  # last RUNNING, or the last entry.
  anchor="$(jq -er '.entries
    | (map(.event_type) | rindex("RUNNING") // -1) as $running
    | (.[$running + 1:] | map(select(.event_type == "STOPPED")) | first) // last
    | .chain_anchor.block_hash | ascii_downcase | ltrimstr("0x")' "$log_file")" || return 1
  "$test_dir/k9export" -rpc "$chain_rpc" -lease "$lease" -anchor "0x$anchor" -bridge "$bridge_account" >"$export_file" || return 1
  "$test_dir/observe" -log "$log_file" -export "$export_file" -provider "$provider" -genesis "$genesis" \
    -subject "$provider_id:$workload" >"$test_dir/observe-$workload.json" || rc=$?
  [[ $rc -eq 0 || $rc -eq 3 ]]
}
# observed <workload> <jq filter>: a value from observe's last result.
observed() { jq -er "$2" "$test_dir/observe-$1.json"; }

# notice_read <workload> <lease> <cause>: observe shows a notice with that cause.
notice_read() {
  observe_log "$1" "$2" >"$test_dir/observe.err" 2>&1 \
    && observed "$1" ".notices // [] | any(.cause == \"$3\")" >/dev/null
}
stop_read() {
  observe_log "$1" "$2" >"$test_dir/observe.err" 2>&1 \
    && observed "$1" '.signers | any(.event_type == "STOPPED")' >/dev/null
}
explain() {
  log "last read of the log: $(cat "$test_dir/observe.err" 2>/dev/null || true)"
  log "observe's last result: $(cat "$test_dir/observe-$1.json" 2>/dev/null || true)"
  grep -iE "escrow|attestation|provider event|lease|refused" "$agent_log" | tail -n 30 >&2 || true
}
# The notices of a cause, and the first STOPPED, by their place in the signed log.
notice_filter() { echo "[.notices[] | select(.cause == \"$1\")]"; }
first_stop='([.signers[] | select(.event_type == "STOPPED") | .sequence] | min)'

# --- row 1: the lease's term ends ---------------------------------------------
row1_workload="$(uuidgen)"
register_cleanup "docker ps -aq --filter name=openinfra-$row1_workload | xargs -r docker rm -f >/dev/null 2>&1 || true"
row1_lease="$(submit "$row1_workload" 100)" || fail "row 1: the submission failed"
log "row 1: lease $row1_lease, a term of 100 blocks"
wait_until 180 3 "row 1: the container" running "$row1_workload" \
  || { explain "$row1_workload"; fail "row 1: the Agent never started the workload"; }
wait_until 180 3 "row 1: the LEASE_END notice" notice_read "$row1_workload" "$row1_lease" LEASE_END \
  || { explain "$row1_workload"; fail "row 1: no signed LEASE_END notice in the log"; }
row1_read_at="$(date +%s)"
row1_read_block="$(finalized_block)" || fail "row 1: could not read the finalized head"
running "$row1_workload" || fail "row 1: the container was already stopped when the notice was read"
observed "$row1_workload" '.signers | all(.event_type != "STOPPED")' >/dev/null \
  || fail "row 1: the log already holds a STOPPED entry"

row1_end="$("$test_dir/tenantctl" status --chain "$chain_rpc" --lease-id "$row1_lease" | sed -n 's/^end_block: *//p')"
[[ "$row1_end" =~ ^[0-9]+$ ]] || fail "row 1: could not read the lease's end block"
row1_planned="$(observed "$row1_workload" "$(notice_filter LEASE_END) | if length == 1 then .[0].planned_stop_block else error(\"not one notice\") end")" \
  || fail "row 1: the log does not hold exactly one LEASE_END notice"
[[ "$row1_planned" == "$row1_end" ]] || fail "row 1: the notice names block $row1_planned, the lease ends at block $row1_end"
((row1_read_block < row1_end)) || fail "row 1: the notice was read at block $row1_read_block, not before the end block $row1_end"
log "row 1: notice read at block $row1_read_block, planned stop at block $row1_planned, container running"

# The Agent stops the container once the term's estimated end time is two minutes past.
wait_until 900 2 "row 1: the container to stop" stopped "$row1_workload" \
  || { explain "$row1_workload"; fail "row 1: the container never stopped after the lease's term"; }
row1_stop_at="$(date +%s)"
row1_stop_block="$(finalized_block)" || fail "row 1: could not read the finalized head"
((row1_stop_block >= row1_end)) || fail "row 1: the container stopped at block $row1_stop_block, before the announced block $row1_end"
wait_until 180 3 "row 1: the STOPPED entry" stop_read "$row1_workload" "$row1_lease" \
  || { explain "$row1_workload"; fail "row 1: no signed STOPPED entry in the log"; }
observed "$row1_workload" '.stop_reason == "LEASE_ENDED" and .verdict == "verified"' >/dev/null \
  || { explain "$row1_workload"; fail "row 1: observe does not verify the end of the term"; }
observed "$row1_workload" "($(notice_filter LEASE_END) | .[0].sequence) < $first_stop" >/dev/null \
  || fail "row 1: the STOPPED entry does not come after the notice"
echo "row 1  LEASE_END notice before the stop: PASS (lease $row1_lease: read at block $row1_read_block, planned block $row1_planned, container stopped by block $row1_stop_block, $((row1_stop_at - row1_read_at)) s after the notice was read; NOTICE at $(observed "$row1_workload" "$(notice_filter LEASE_END) | .[0].sequence"), STOPPED LEASE_ENDED at $(observed "$row1_workload" "$first_stop"), verified by observe)"

# --- row 2: the lease's escrow runs out ---------------------------------------
row2_workload="$(uuidgen)"
register_cleanup "docker ps -aq --filter name=openinfra-$row2_workload | xargs -r docker rm -f >/dev/null 2>&1 || true"
row2_lease="$(submit "$row2_workload" 20000)" || fail "row 2: the submission failed"
# The workload is idle, so memory carries the price: high enough that the small
# amount held is used up in a few minutes at most.
"$test_dir/tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" \
  --lease "$row2_lease" --provider "$provider" --max-charge 1000 \
  --price-cpu 1 --price-ram 100 --price-storage 0 --price-network 0 --schema 1 \
  --cpu-millicores 100 --ram-mb 32 --storage-gb 1 --network-mb-per-second 0 \
  --yes >"$test_dir/escrow.out" 2>&1 || fail "row 2: tenantctl escrow fund failed: $(cat "$test_dir/escrow.out")"
log "row 2: lease $row2_lease, escrow of 1000 funded by the tenant"
wait_until 180 3 "row 2: the container" running "$row2_workload" \
  || { explain "$row2_workload"; fail "row 2: the Agent never started the workload"; }
wait_until 600 3 "row 2: the ESCROW_EXHAUSTED notice" notice_read "$row2_workload" "$row2_lease" ESCROW_EXHAUSTED \
  || { explain "$row2_workload"; fail "row 2: no signed ESCROW_EXHAUSTED notice in the log"; }
row2_read_at="$(date +%s)"
running "$row2_workload" || fail "row 2: the container was already stopped when the notice was read"
observed "$row2_workload" '.signers | all(.event_type != "STOPPED")' >/dev/null \
  || fail "row 2: the log already holds a STOPPED entry"
row2_planned="$(observed "$row2_workload" "$(notice_filter ESCROW_EXHAUSTED) | if length == 1 then .[0].planned_stop_unix else error(\"not one notice\") end")" \
  || fail "row 2: the log does not hold exactly one ESCROW_EXHAUSTED notice"
((row2_read_at < row2_planned)) || fail "row 2: the notice was read at $row2_read_at, not before the planned stop $row2_planned"
((row2_planned <= row2_read_at + escrow_wait_secs)) || fail "row 2: the planned stop $row2_planned is more than $escrow_wait_secs s ahead"
log "row 2: notice read $((row2_planned - row2_read_at)) s before the planned stop, container running"

wait_until 300 2 "row 2: the container to stop" stopped "$row2_workload" \
  || { explain "$row2_workload"; fail "row 2: the container never stopped after its escrow ran out"; }
row2_stop_at="$(date +%s)"
((row2_stop_at >= row2_planned)) || fail "row 2: the container stopped at $row2_stop_at, before the announced time $row2_planned"
wait_until 180 3 "row 2: the STOPPED entry" stop_read "$row2_workload" "$row2_lease" \
  || { explain "$row2_workload"; fail "row 2: no signed STOPPED entry in the log"; }
[[ "$(observed "$row2_workload" .stop_reason)" == PROVIDER_STATEMENT ]] \
  || fail "row 2: the stop reason is $(observed "$row2_workload" .stop_reason), not PROVIDER_STATEMENT"
observed "$row2_workload" "($(notice_filter ESCROW_EXHAUSTED) | .[0].sequence) < $first_stop" >/dev/null \
  || fail "row 2: the STOPPED entry does not come after the notice"
echo "row 2  ESCROW_EXHAUSTED notice before the stop: PASS (lease $row2_lease: read $((row2_planned - row2_read_at)) s before the planned time, container stopped $((row2_stop_at - row2_read_at)) s after the notice was read; NOTICE at $(observed "$row2_workload" "$(notice_filter ESCROW_EXHAUSTED) | .[0].sequence"), STOPPED PROVIDER_STATEMENT at $(observed "$row2_workload" "$first_stop"))"
