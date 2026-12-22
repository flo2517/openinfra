#!/usr/bin/env bash
# Fails when the built openinfra-node reports a runtime version different
# from the one the source declares (blockchain/runtime/src/lib.rs). A stale
# cargo artifact can make a node built from branch A carry branch B's
# runtime; this catches that at image build time.
#
# Usage: check-runtime-version.sh <node-binary>
#
# Reads the runtime source from the blockchain tree this script sits in
# (../runtime/src/lib.rs). Works in the repo (blockchain/docker/) and inside
# the image, where the build context is blockchain/ and is copied to /src, so
# the script is /src/docker/ and the runtime is /src/runtime/.
set -euo pipefail

node_bin=${1:?usage: check-runtime-version.sh <node-binary>}
blockchain_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
lib="$blockchain_root/runtime/src/lib.rs"

source_spec=$(grep -oE '^[[:space:]]*spec_version: [0-9]+' "$lib" | grep -oE '[0-9]+$' | head -n 1)
source_tx=$(grep -oE '^[[:space:]]*transaction_version: [0-9]+' "$lib" | grep -oE '[0-9]+$' | head -n 1)
if [[ -z "$source_spec" || -z "$source_tx" ]]; then
  echo "check-runtime-version: could not read spec_version/transaction_version from $lib" >&2
  exit 1
fi

port=${CHECK_RUNTIME_RPC_PORT:-19944}
# The dev chain spec needs a sudo public key file (chain_spec.rs). The runtime
# version does not depend on the key, so a fixed all-zero stand-in is enough
# when the caller has not set one. Same stand-in as the benchmark job in ci.yml:
# deterministic, and no secret is involved.
if [[ -z "${OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE:-}" ]]; then
  export OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE="/tmp/check-runtime-version-sudo-pub.hex"
  printf '0000000000000000000000000000000000000000000000000000000000000000' > "$OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE"
fi
"$node_bin" --dev --tmp --rpc-port "$port" --port 30399 --no-prometheus --no-telemetry \
  >/tmp/check-runtime-version-node.log 2>&1 &
node_pid=$!
# Only stop the process started here.
trap 'kill "$node_pid" 2>/dev/null || true; wait "$node_pid" 2>/dev/null || true' EXIT

reported=""
for _ in $(seq 1 60); do
  if ! kill -0 "$node_pid" 2>/dev/null; then
    echo "check-runtime-version: node exited before answering RPC; log:" >&2
    cat /tmp/check-runtime-version-node.log >&2
    exit 1
  fi
  reported=$(curl --silent --max-time 2 -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"state_getRuntimeVersion","params":[]}' \
    "http://127.0.0.1:$port/" 2>/dev/null || true)
  if grep -q '"specVersion"' <<<"$reported"; then
    break
  fi
  sleep 1
done
if ! grep -q '"specVersion"' <<<"$reported"; then
  echo "check-runtime-version: node did not answer state_getRuntimeVersion within 60 s" >&2
  exit 1
fi

built_spec=$(grep -oE '"specVersion": *[0-9]+' <<<"$reported" | grep -oE '[0-9]+$' || true)
built_tx=$(grep -oE '"transactionVersion": *[0-9]+' <<<"$reported" | grep -oE '[0-9]+$' || true)
if [[ "$built_spec" != "$source_spec" || "$built_tx" != "$source_tx" ]]; then
  echo "check-runtime-version: built node reports spec=$built_spec tx=$built_tx but source declares spec=$source_spec tx=$source_tx" >&2
  echo "check-runtime-version: a stale build artifact is the likely cause; clear the blockchain target cache and rebuild" >&2
  exit 1
fi
echo "check-runtime-version: built node matches source (spec=$source_spec tx=$source_tx)"
