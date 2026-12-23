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
# Usage: console/scripts/live-check.sh [--records FILE]   (FILE: the JSON that run.mjs describes)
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

identity="$(docker compose -f "$compose_file" logs blockchain-node 2>&1 \
  | grep -o 'Local node identity is: [1-9A-HJ-NP-Za-km-z]*' | tail -1 | awk '{print $NF}')"
[[ -n "$identity" ]] || fail "no 'Local node identity' line in the blockchain-node log (is the stack up?)"

# Optional records file (JSON, see run.mjs): the page checks compare the queue, bucket and
# private network pages with records the caller read from the chain.
records_file=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --records) [[ $# -ge 2 ]] || fail "--records needs a file"; records_file="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[[ -z "$records_file" || -f "$records_file" ]] || fail "records file not found: $records_file"

work="$(mktemp -d)"
cleanup() { rm -rf "$work" 2>/dev/null || true; }
trap cleanup EXIT

# A copy of the console (without node_modules), and the node's raw chain spec. Both
# come from the dev stack's own binary, through docker only. Everything else runs in
# the container.
mkdir -p "$work/console"
records_arg=""
if [[ -n "$records_file" ]]; then
  cp "$records_file" "$work/records.json"
  records_arg="/work/records.json"
fi
tar -C "$console_dir" --exclude=node_modules -cf - . | tar -C "$work/console" -xf -
docker compose -f "$compose_file" exec -T blockchain-node \
  openinfra-node export-chain-spec --chain openinfra-dev --raw > "$work/chain-spec-raw.json" \
  || fail "could not export the dev chain spec from the blockchain-node container"
[[ -s "$work/chain-spec-raw.json" ]] || fail "the exported chain spec is empty"

# The browser check runs in the pinned Playwright image on the host network. The
# check's package (playwright-core, exact version, lockfile) is installed inside the
# container with npm ci. The container also does the boot-node injection, the network
# sync, the static server and the browser check. The work dir is mounted read-write
# only so the copy can be rewritten; the check script is read-only.
set +e
docker run --rm --network host --ipc=host \
  --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$work:/work" \
  -v "$here/live-check:/pkg:ro" \
  "$image" \
  sh -c 'cp -r /pkg /tmp/check && cd /tmp/check && npm ci --ignore-scripts --no-audit --no-fund >/tmp/npm.log 2>&1 || { cat /tmp/npm.log; exit 3; }; exec node run.mjs /work "$1" "$2" "$3" "$4"' _ \
  "$serve_port" "$ws_port" "$identity" "$records_arg"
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
