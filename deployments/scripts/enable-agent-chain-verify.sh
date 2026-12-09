#!/usr/bin/env bash
# Opts the Compose dev stack's Provider Agent into Phase A chain verification
# (issue #228 Phase A slice 3, ADR-044 §8's rollout posture: `chain_mode`
# ships `off` by default; `verify` is an explicit opt-in, rollback is a config
# change back to `off`).
#
# What it does, in order:
#   1. requires the dev stack running (blockchain-node healthy, the agent
#      service's state directory present);
#   2. discovers the chain node's p2p peer id from its startup log (the node
#      service does not pin --node-key, so its identity lives in the
#      substrate-data volume -- sc-network logs "Local node identity is:
#      <peer-id>" at info level);
#   3. exports the Agent's chain spec for the dev stack's chain
#      (openinfra-dev -- the chain the Compose control-plane writes its
#      leases to) from the running stack's own node image, with the node's
#      in-network multiaddr as the boot node (the reachability trust anchor,
#      ADR-044 §1 / design §6);
#   4. flips deployments/local/agent/config.yaml to `chain_mode: verify`
#      against that spec (appending the chain section for configs written by
#      the container entrypoint, which predates the field; `source` stays the
#      `light_client` default -- OQ5: the dev stack uses the light client
#      against the chain's peers, and there is no separate submit endpoint:
#      the confirmation rides the same smoldot p2p channel as the reads);
#   5. prints the restart + verification steps (it never restarts anything
#      itself -- the operator owns the restart window).
#
# The default stack is untouched until this script runs: without it, the
# Agent's config keeps `chain_mode: off` (or no chain section at all, which
# loads as `off` -- agent-core's #[serde(default)]), and every suite in
# tests/e2e/ runs the pre-Phase-A behaviour exactly.
#
# Usage:
#   deployments/scripts/enable-agent-chain-verify.sh
#
# Rollback: set `chain_mode: off` back in deployments/local/agent/config.yaml
# (the script prints the exact line) and restart the service. No runtime
# authority is re-granted either way (ADR-044 §8).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
compose=(docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml")
state_dir="$repo_root/deployments/local/agent"
config_file="$state_dir/config.yaml"
spec_out="$repo_root/deployments/local/chain/chain-spec-agent.json"
container_spec_path="/run/openinfra-chain/chain-spec-agent.json"

test -f "$repo_root/.env" || {
  echo "enable-agent-chain-verify: $repo_root/.env is missing -- run 'cp .env.example .env' first" >&2
  exit 1
}

# 1. The stack must be up: the peer id comes from the running node's logs and
#    the spec from the running node's image.
"${compose[@]}" ps --status running --services | grep -qx blockchain-node \
  || { echo "enable-agent-chain-verify: blockchain-node is not running -- run 'make dev-up' first" >&2; exit 1; }
[[ -s "$config_file" ]] \
  || { echo "enable-agent-chain-verify: $config_file does not exist yet -- start the stack once (the entrypoint writes it on first start), then re-run" >&2; exit 1; }

# The compose wiring this script's container-side path depends on must be in
# the rendered Compose config (deployments/docker-compose.yml mounts
# ./local/chain read-only at /run/openinfra-chain for the agent service).
# Parsed as JSON rather than grepped: blockchain-node mounts the same target,
# so a textual match cannot tell the two services apart.
"${compose[@]}" config --format json | python3 -c '
import json, sys
doc = json.load(sys.stdin)
volumes = doc["services"].get("provider-agent", {}).get("volumes", [])
if not any(v.get("target") == "/run/openinfra-chain" for v in volumes):
    sys.exit("the agent service does not mount /run/openinfra-chain")
' || { echo "enable-agent-chain-verify: is deployments/docker-compose.yml's slice-3 wiring present?" >&2; exit 1; }

# 2. Peer id from the node's own startup log (see the helper's comment in
#    tests/e2e/lib/common.sh for why discovery, not pinning).
peer_id="$("${compose[@]}" logs blockchain-node 2>/dev/null \
  | sed -n 's/.*Local node identity is: //p' \
  | sed 's/[[:space:]]*$//' \
  | tail -1)"
[[ "$peer_id" =~ ^1[A-HJ-NP-Za-km-z1-9]{44,53}$ ]] \
  || { echo "enable-agent-chain-verify: blockchain-node's p2p peer id was not found in its logs" >&2; exit 1; }
boot_node="/dns4/blockchain-node/tcp/30333/p2p/$peer_id"

# 3. Export the spec from the running stack's own node image, so the spec's
#    embedded runtime WASM matches the chain exactly. RAW genesis export (no
#    --rpc-endpoint): smoldot computes the state root from genesis.raw itself
#    -- the mode slice 1's live integration ran on. The #274 checkpoint
#    question is closed: smoldot's lightSyncState format is BABE-only (no
#    node can produce one for this Aura chain) and unnecessary -- smoldot
#    warp-syncs from the boot peers' GRANDPA proofs on its own (see
#    provider-agent/crates/agent-chain/tests/light_sync_state_checkpoint.rs).
node_image="$(docker inspect --format '{{.Config.Image}}' "$("${compose[@]}" ps -q blockchain-node)")"
mkdir -p "$(dirname "$spec_out")"
"$repo_root/deployments/scripts/export-agent-chain-spec.sh" \
  --chain openinfra-dev \
  --node-image "$node_image" \
  --boot-node "$boot_node" \
  --out "$spec_out"

# 4. Flip the config. Two shapes exist in the wild: the container entrypoint's
#    template (no chain section at all -- it predates the field) and an
#    agent-cli-init'd config (a full chain section with defaults). Both are
#    handled; anything else is refused, never guessed.
if grep -q '^chain:' "$config_file"; then
  # A chain section exists: flip chain_mode and chain_spec_path in place.
  if grep -q '^  chain_mode: off$' "$config_file"; then
    sed -i 's/^  chain_mode: off$/  chain_mode: verify/' "$config_file"
  elif ! grep -q '^  chain_mode: verify$' "$config_file"; then
    echo "enable-agent-chain-verify: $config_file has an unexpected chain_mode line -- edit it manually" >&2
    exit 1
  fi
  if grep -q "^  chain_spec_path: ''$" "$config_file"; then
    sed -i "s|^  chain_spec_path: ''$|  chain_spec_path: $container_spec_path|" "$config_file"
  elif ! grep -q "^  chain_spec_path: $container_spec_path\$" "$config_file"; then
    echo "enable-agent-chain-verify: $config_file points chain_spec_path somewhere else -- edit it manually (this script will not overwrite a custom path)" >&2
    exit 1
  fi
else
  # The entrypoint's template: append the section (every field but these
  # three takes its agent-core default -- lag gate 20 blocks / 60 s,
  # verification timeout 10 s; the expected runtime versions are NOT config
  # fields -- they are build constants in agent-chain, issue #276 item 1).
  cat >>"$config_file" <<EOF
chain:
  chain_mode: verify
  source: light_client
  chain_spec_path: $container_spec_path
EOF
fi
grep -q '^  chain_mode: verify$' "$config_file" \
  || { echo "enable-agent-chain-verify: the config flip did not take -- inspect $config_file" >&2; exit 1; }

echo
echo "chain_mode: verify is configured for the dev stack's Provider Agent."
echo "Next steps (this script never restarts anything itself):"
echo "  ${compose[*]} restart provider-agent"
echo "  ${compose[*]} logs -f provider-agent   # watch the verifier sync from the boot peer"
echo
echo "Rollback: set 'chain_mode: verify' back to 'chain_mode: off' in"
echo "  $config_file"
echo "and restart the service (ADR-044 §8: rollback is a config change, never"
echo "a runtime authority re-grant)."
