#!/usr/bin/env bash
# Exports the Compose dev stack's Agent chain spec to deployments/local/chain/chain-spec-agent.json
# (mounted read-only at /run/openinfra-chain in the provider-agent container). A join reads
# the Agent's own chain in every chain mode, so this runs in every mode, from make dev-up, before
# the Agent's first config is written. enable-agent-chain-verify.sh calls it too, so both paths
# export the same spec.
#
# The stack's blockchain-node must be running: the p2p peer id comes from its startup log and the
# spec from its own image, so the embedded runtime WASM matches the running chain.
#
#   deployments/scripts/export-dev-agent-chain-spec.sh
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
compose=(docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml")
spec_out="$repo_root/deployments/local/chain/chain-spec-agent.json"

test -f "$repo_root/.env" || {
  echo "export-dev-agent-chain-spec: $repo_root/.env is missing -- run 'cp .env.example .env' first" >&2
  exit 1
}

# 1. The stack must be up: the peer id comes from the running node's logs and the spec from the
#    running node's image.
"${compose[@]}" ps --status running --services | grep -qx blockchain-node \
  || { echo "export-dev-agent-chain-spec: blockchain-node is not running -- run 'make dev-up' first" >&2; exit 1; }

# 2. Peer id from the node's own startup log (see the helper's comment in tests/e2e/lib/common.sh
#    for why discovery, not pinning).
peer_id="$("${compose[@]}" logs blockchain-node 2>/dev/null \
  | sed -n 's/.*Local node identity is: //p' \
  | sed 's/[[:space:]]*$//' \
  | tail -1)"
[[ "$peer_id" =~ ^1[A-HJ-NP-Za-km-z1-9]{44,53}$ ]] \
  || { echo "export-dev-agent-chain-spec: blockchain-node's p2p peer id was not found in its logs" >&2; exit 1; }
boot_node="/dns4/blockchain-node/tcp/30333/p2p/$peer_id"

# 3. Export the spec from the running stack's own node image, so the spec's embedded runtime WASM
#    matches the chain exactly. RAW genesis export (no --rpc-endpoint): smoldot computes the state
#    root from genesis.raw itself -- the mode slice 1's live integration ran on. The #274 checkpoint
#    question is closed: smoldot's lightSyncState format is BABE-only (no node can produce one for
#    this Aura chain) and unnecessary -- smoldot warp-syncs from the boot peers' GRANDPA proofs on
#    its own (see provider-agent/crates/agent-chain/tests/light_sync_state_checkpoint.rs).
node_image="$(docker inspect --format '{{.Config.Image}}' "$("${compose[@]}" ps -q blockchain-node)")"
mkdir -p "$(dirname "$spec_out")"
"$repo_root/deployments/scripts/export-agent-chain-spec.sh" \
  --chain openinfra-dev \
  --node-image "$node_image" \
  --boot-node "$boot_node" \
  --out "$spec_out"

echo "export-dev-agent-chain-spec: wrote $spec_out"
