#!/usr/bin/env bash
# Suite 86: the web console's live check against the dev stack (ADR-063 stage C0,
# issue #347). The console reads the resource market through the unmodified
# smoldot light client, over the dev node's WebSocket listener (port 30335, see
# deployments/docker-compose.yml). This suite:
#
#   1. requires the stack, and the always-on provider-agent, to be up;
#   2. waits for that Agent's on-chain resource offer (chainverify offer, the
#      same read suite 70 uses). The offer account is the Agent's identity key,
#      which is its provider_id in Postgres (ADR-044 section 1.2);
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

require_stack_up postgres redis blockchain-node control-plane provider-agent
ensure_chainverify_tool

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log_dir="${E2E_LOG_DIR:-$(mktemp -d)}"
mkdir -p "$log_dir"
log_file="$log_dir/86-console-live-check.log"

# --- the always-on Agent's on-chain offer -----------------------------------
provider_id="$(psql_exec "SELECT provider_id FROM providers WHERE agent_endpoint='https://provider-agent:50052' ORDER BY registered_at DESC LIMIT 1;" | tr -d '[:space:]' || true)"
[[ "$provider_id" =~ ^[0-9a-f]{64}$ ]] || fail "no registered provider-agent in Postgres (provider_id='$provider_id'); the live check needs one announcing an offer"
wait_until 180 5 "the provider-agent's on-chain resource offer (account $provider_id)" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$provider_id" \
  || fail "the provider-agent's on-chain resource offer never landed within 180s (account $provider_id); the console has nothing to show"
log "the provider-agent's on-chain offer is present"

# --- the console live check ---------------------------------------------------
set +e
bash "$repo_root/console/scripts/live-check.sh" 2>&1 | tee "$log_file"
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
