#!/usr/bin/env bash
# Live check of the console against the dev Compose stack (ADR-063 C0).
# Serves a COPY of the console, so the repo's config and generated files stay
# untouched; writes the dev node's chain spec and bootnode into that copy; opens it
# in a headless browser; and requires at least one real provider offer.
#
# Preconditions (checked below): the dev stack is up (`make dev-up`), its node
# answers system_health, its log shows the node identity, and a provider with an
# announced offer exists on chain. Provider setup is the job of the E2E suites;
# this script only reads.
#
# Usage: console/scripts/live-check.sh [--node-bin PATH | --node-image IMAGE]
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
console_dir="$(cd "$here/.." && pwd)"
repo_dir="$(cd "$console_dir/.." && pwd)"
compose_file="$repo_dir/deployments/docker-compose.yml"
rpc="http://127.0.0.1:9944"
ws_port="${OPENINFRA_LIVE_WS_PORT:-30335}"
serve_port="${OPENINFRA_LIVE_SERVE_PORT:-8781}"
export_args=("$@")

fail() { echo "live-check: $*" >&2; exit 1; }

health="$(curl -sS -m 5 -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"system_health","params":[]}' "$rpc" || true)"
grep -q '"result"' <<<"$health" || fail "the dev node does not answer system_health at $rpc (is the stack up?)"

identity="$(docker compose -f "$compose_file" logs blockchain-node 2>&1 \
  | grep -o 'Local node identity is: [1-9A-HJ-NP-Za-km-z]*' | tail -1 | awk '{print $NF}')"
[[ -n "$identity" ]] || fail "no 'Local node identity' line in the blockchain-node log"

work="$(mktemp -d)"
server_pid=""
cleanup() {
  [[ -n "$server_pid" ]] && kill "$server_pid" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# A copy of the console, without node_modules.
mkdir -p "$work/console"
tar -C "$console_dir" --exclude=node_modules -cf - . | tar -C "$work/console" -xf -

# The chain spec with the dev node as its boot node. The export script validates the
# boot node against ADR-048 and writes the Agent-format spec, which the browser reads too.
"$repo_dir/deployments/scripts/export-agent-chain-spec.sh" \
  --chain openinfra-dev \
  --boot-node "/ip4/127.0.0.1/tcp/$ws_port/ws/p2p/$identity" \
  --rpc-endpoint "$rpc" \
  --out "$work/console/chain-spec.json" \
  "${export_args[@]}"

# The one bootnode the page may dial is the loopback ws listener.
printf '["ws://127.0.0.1:%s"]\n' "$ws_port" > "$work/console/config/bootnodes.json"
node "$work/console/scripts/sync-network.mjs"

(cd "$work/console" && python3 -m http.server "$serve_port" --bind 127.0.0.1 >"$work/http.log" 2>&1) &
server_pid=$!
sleep 1

node "$here/live-check.mjs" "http://127.0.0.1:$serve_port/index.html"
