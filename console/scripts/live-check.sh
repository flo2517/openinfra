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
# The browser runs in a throwaway container from the official Playwright image,
# pinned by digest. The host needs Docker and nothing else: no Node, no Playwright,
# no Chromium. The container shares the host's network (loopback), so it reaches the
# console server and the dev node's ws listener.
#
# Required: OPENINFRA_PLAYWRIGHT_IMAGE, pinned by digest. The current pin is
#   mcr.microsoft.com/playwright:v1.63.0-jammy@sha256:167d0506cfbe3c294fb214b2d11737326eeee028aa611fa1ba538e5057675847
# It must match the playwright-core version in scripts/live-check/package.json (1.63.0).
# To pin another tag: docker buildx imagetools inspect mcr.microsoft.com/playwright:<tag>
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

image="${OPENINFRA_PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v1.63.0-jammy@sha256:167d0506cfbe3c294fb214b2d11737326eeee028aa611fa1ba538e5057675847}"
[[ "$image" =~ @sha256:[0-9a-f]{64}$ ]] || fail "set OPENINFRA_PLAYWRIGHT_IMAGE to a Playwright image pinned by digest (name@sha256:<64 hex>)"
command -v docker >/dev/null || fail "docker is required"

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

# The browser check runs inside the pinned Playwright image on the host network.
# The check's package (playwright-core, exact version, lockfile) is installed inside
# the container with npm ci, so nothing is installed on the host. Mounts are read-only.
set +e
docker run --rm --network host --ipc=host \
  -v "$work/console:/site:ro" \
  -v "$here/live-check:/pkg:ro" \
  "$image" \
  sh -c 'cp -r /pkg /tmp/check && cd /tmp/check && npm ci --ignore-scripts --no-audit --no-fund >/tmp/npm.log 2>&1 || { cat /tmp/npm.log; exit 3; }; exec node live-check.mjs "$1"' _ \
  "http://127.0.0.1:$serve_port/index.html"
check_status=$?
set -e

# The check's own exit status decides the result; the image cleanup is only an offer.
if [[ -t 0 ]]; then
  read -r -p "Remove the Playwright image $image from this machine to free disk? [y/N] " answer
  if [[ "$answer" =~ ^[Yy]$ ]]; then
    docker image rm "$image" >/dev/null && echo "live-check: image removed"
  fi
else
  echo "live-check: to free disk, run: docker image rm $image"
fi
exit "$check_status"
