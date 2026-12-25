#!/usr/bin/env bash
# Suite 86: the web console's live check against the dev stack (ADR-063 stage C0,
# issue #347). The console reads the resource market through the unmodified
# smoldot light client, over the dev node's WebSocket listener (port 30335, see
# deployments/docker-compose.yml). This suite:
#
#   1. starts a disposable verify-mode Agent (suite 60's helpers) and waits for
#      its on-chain resource offer (chainverify offer). The Compose provider-agent
#      runs chain_mode: off and never announces one;
#   3. runs console/scripts/live-check.sh: a headless browser in the Playwright
#      image pinned by digest, on the host network, reads at least one offer
#      through the light client;
#   4. on failure, keeps the check's own output plus the node's listen and peer
#      lines, so the cause is in the log.
#
# Read-only: nothing is signed or written on chain. The live check's container
# image is left in place (its cleanup is an offer on a terminal, never forced).
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane
ensure_shared_binaries
ensure_chainverify_tool

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log_dir="${E2E_LOG_DIR:-$(mktemp -d)}"
mkdir -p "$log_dir"
log_file="$log_dir/86-console-live-check.log"

# --- a disposable verify-mode Agent that announces an on-chain offer -------
# The Compose provider-agent runs chain_mode: off, so it never announces an
# offer (the first run of this suite failed on exactly that). Like suite 60's
# verify Agent, this one joins through the Control Plane, runs on the host and
# announces its own offer once Active (ADR-049 section 2). The offer is read under
# the Agent's chain account, as `agent-cli account` reports it (suite 70 does the
# same), which is not necessarily the id the join prints.
test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export for openinfra-dev failed"
agent_dir="$(mktemp -d)"
agent_port=50186
# The helper logs to stdout too, so the provider id is its last line only.
provider_id="$(start_chain_verify_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" | tail -n 1)" \
  || fail "the verify Agent failed to join/start"
[[ "$provider_id" =~ ^[0-9a-f]{64}$ ]] || fail "the verify Agent's provider id is not 64-hex: '$provider_id'"
log "verify Agent joined as $provider_id (chain_mode: verify, light_client, port $agent_port)"
agent_chain_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)" \
  || fail "could not derive the verify Agent's chain account (agent-cli account in $agent_dir)"
[[ "$agent_chain_account" =~ ^[0-9a-f]{64}$ ]] || fail "the verify Agent's chain account is not 64-hex: '$agent_chain_account'"
log "chain account from agent-cli account: $agent_chain_account (join id: $provider_id)"
offer_log="${E2E_LOG_DIR:-$(mktemp -d)}/86-agent-offer.log"
mkdir -p "$(dirname "$offer_log")"
if ! wait_until 180 5 "the verify Agent's on-chain resource offer (account $agent_chain_account)" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_chain_account"; then
  # The Agent's work dir is removed at cleanup, so keep its start log's offer and
  # chain lines for the report (the Agent's log carries no key material).
  {
    echo "--- verify Agent start.log: offer, chain, error and status lines (last 200) ---"
    grep -iE 'offer|announce|chain|error|warn|active|bond' "$agent_dir/start.log" 2>/dev/null | tail -n 200 || true
    echo "--- chainverify offer output ---"
    "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_chain_account" 2>&1 || true
    echo "--- node heads (best and finalized) ---"
    for m in system_health chain_getHeader chain_getFinalizedHead; do
      curl -s --max-time 10 -H 'content-type: application/json' \
        --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$m\",\"params\":[]}" "$chain_rpc" || echo "$m: no reply"
      echo
    done
  } > "$offer_log"
  # Printed here too: the job log is the report when the artifact cannot be read.
  cat "$offer_log"
  fail "the verify Agent's on-chain resource offer never landed within 180s (account $agent_chain_account); its log lines are in $offer_log"
fi
log "the verify Agent's on-chain offer is present"

# --- a queue on this suite's dev chain, for the queue page check ----------------
# The page reads a real record: this suite creates one with tenantctl (a raw-seed wallet,
# funded like the other dev accounts, one composite producer key from tenantctl image-key),
# then the browser check reads it back through the queue page and compares the values.
# Bucket and private network checks are not made here: their records need suites 95 and 99.
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl || fail "building tenantctl"
tenantctl="$E2E_BIN_DIR/tenantctl"
(umask 077 && head -c 32 /dev/urandom >"$test_dir/queue-wallet.key")
queue_owner="$("$tenantctl" account --wallet "$test_dir/queue-wallet.key" 2>/dev/null)"
[[ "$queue_owner" =~ ^[0-9a-f]{64}$ ]] || fail "no queue wallet account"
# A plain transfer from the dev funder (fund-dev-providers would also bond the account as a
# provider, and its bond extrinsics share the wallet's nonce sequence with the register call).
SUBSTRATE_SIGNER_KEY_FILE="$repo_root/deployments/local/certs/funder-key.pem" SUBSTRATE_RPC_URL="$chain_rpc" \
  "$E2E_BIN_DIR/controlplane-admin" fund-account "$queue_owner" 20000 >"$test_dir/queue-fund.log" 2>&1 \
  || fail "funding the queue wallet: $(cat "$test_dir/queue-fund.log")"
producer="$("$tenantctl" image-key new --out "$test_dir/queue-producer.key" 2>/dev/null | awk '/^publisher_public_key:/{print $2}')"
[[ "$producer" =~ ^[0-9a-f]{3968}$ ]] || fail "tenantctl image-key new gave no composite public key"
# The queue id is derived from the owner and a random nonce (ADR-073 Amendment 3):
# create prints the id it derived, which the page check then uses.
queue_nonce="$(od -An -vtx1 -N32 /dev/urandom | tr -d ' \n')"
replicas="$(od -An -vtx1 -N32 /dev/urandom | tr -d ' \n')"
printf '%s\n' "$replicas" >"$test_dir/queue-replicas.txt"
printf 'owner=%s\nproducer=%s\nconsumer=%s\nreplication_factor=1\nwrite_quorum=1\nretention_days=7\nmax_receives=3\nmax_bytes=1048576\n' \
  "$queue_owner" "$producer" "$queue_owner" >"$test_dir/queue-policy.txt"
create_log="$test_dir/queue-create.log"
# The transfer is visible to the register call only once it is in a block, so a refused
# submit (error 1010, the wallet's balance not yet visible) is retried a few times.
created=0
for attempt in 1 2 3 4 5 6; do
  if "$tenantctl" queue create --wallet "$test_dir/queue-wallet.key" --chain "$chain_rpc" \
      --replicas-file "$test_dir/queue-replicas.txt" --policy-file "$test_dir/queue-policy.txt" \
      --nonce-hex "$queue_nonce" --trust-rpc >"$create_log" 2>&1; then
    created=1
    break
  fi
  sleep 10
done
[[ "$created" -eq 1 ]] || fail "tenantctl queue create: $(cat "$create_log")"
queue_id="$(sed -n 's/^queue_id: //p' "$create_log")"
[[ ${#queue_id} -eq 64 ]] || fail "tenantctl queue create printed no queue id: $(cat "$create_log")"
queue_commitment="$(awk '/^commitment:/{print $2}' "$create_log")"
[[ "$queue_commitment" =~ ^[0-9a-f]{64}$ ]] || fail "tenantctl queue create printed no commitment"
records="$test_dir/console-records.json"
printf '{"queue":{"owner":"%s","id":"%s","commitment":"%s","version":1,"retired":false}}\n' \
  "$queue_owner" "$queue_id" "$queue_commitment" >"$records"
log "queue $queue_id (owner $queue_owner) created on the dev chain (commitment $queue_commitment) for the page check"

# --- the console live check ---------------------------------------------------
set +e
bash "$repo_root/console/scripts/live-check.sh" --records "$records" 2>&1 | tee "$log_file"
check_status=${PIPESTATUS[0]}
set -e

if [[ "$check_status" -ne 0 ]]; then
  {
    echo "--- blockchain-node: listen, identity, peer and error lines (last 2000 lines) ---"
    "${compose[@]}" logs --no-color --tail=2000 blockchain-node 2>&1 \
      | grep -iE 'listen|identity|peer|error|warn' | tail -n 80 || true
  } >> "$log_file"
  fail "the console live check exited $check_status (log: $log_file)"
fi
log "the console live check passed (log: $log_file)"
