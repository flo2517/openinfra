#!/usr/bin/env bash
# Opts the Compose dev stack's Provider Agent into chain verification
# (`--mode verify`, the default: issue #228 Phase A slice 3, ADR-044 §8) or into
# pull dispatch (`--mode pull`: Phase B, ADR-044 Amendment 2). `chain_mode` ships
# `off`; verify and pull are explicit opt-ins, rollback is a config change back
# to `off`. An install already in `off`, `verify` or `pull` can be moved to any
# of the three by re-running this script; a custom `chain_spec_path` is never
# overwritten.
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
#   4. flips deployments/local/agent/config.yaml to `chain_mode: <mode>`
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
#   deployments/scripts/enable-agent-chain-verify.sh [--mode verify|pull]
#   deployments/scripts/enable-agent-chain-verify.sh --self-test
#
# `make dev-up AGENT_CHAIN_MODE=pull` runs this script for you, between the
# Agent's one-shot bond/activate steps and the restart that applies it.
#
# Rollback: set `chain_mode: off` back in deployments/local/agent/config.yaml
# (the script prints the exact line) and restart the service. No runtime
# authority is re-granted either way (ADR-044 §8).
set -euo pipefail

# Rewrites one Agent config file in place to `chain_mode: <mode>` against the
# container-side chain spec path. Two shapes exist in the wild: the container
# entrypoint's template (no chain section at all -- it predates the field) and
# an agent-cli-init'd config (a full chain section with defaults). Both are
# handled; the mode line may currently read off, verify or pull (an upgrade or a
# rollback is the same edit); anything else is refused, never guessed.
flip_config() {
  local config_file="$1" mode="$2" spec_path="$3"
  if grep -q '^chain:' "$config_file"; then
    if grep -Eq '^  chain_mode: (off|verify|pull)$' "$config_file"; then
      sed -Ei "s/^  chain_mode: (off|verify|pull)$/  chain_mode: ${mode}/" "$config_file"
    else
      echo "enable-agent-chain-verify: $config_file has an unexpected chain_mode line -- edit it manually" >&2
      return 1
    fi
    if grep -q "^  chain_spec_path: ''$" "$config_file"; then
      sed -i "s|^  chain_spec_path: ''$|  chain_spec_path: ${spec_path}|" "$config_file"
    elif ! grep -q "^  chain_spec_path: ${spec_path}\$" "$config_file"; then
      echo "enable-agent-chain-verify: $config_file points chain_spec_path somewhere else -- edit it manually (this script will not overwrite a custom path)" >&2
      return 1
    fi
  else
    # stop_other_chain_workloads: `make dev-clean` starts a new chain and keeps
    # the Agent's state, so this stack does not ask before it stops what ran on
    # the old one. A real provider leaves it out.
    # Every other field takes its agent-core default (lag gate 20
    # blocks / 60 s, verification timeout 10 s; the expected runtime versions
    # are NOT config fields -- they are build constants in agent-chain, issue
    # #276 item 1).
    cat >>"$config_file" <<EOF
chain:
  chain_mode: ${mode}
  source: light_client
  chain_spec_path: ${spec_path}
  stop_other_chain_workloads: true
EOF
  fi
  grep -q "^  chain_mode: ${mode}\$" "$config_file" \
    || { echo "enable-agent-chain-verify: the config flip did not take -- inspect $config_file" >&2; return 1; }
}

# The contract of flip_config, proven on fixtures: every shape moves between
# the three modes, a re-run is a no-op, a custom path or an unknown mode line is
# refused, and nothing outside the chain section changes.
self_test() {
  local dir spec="/run/openinfra-chain/chain-spec-agent.json" failures=0 empty="''"
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' RETURN
  check() { # check <name> <expected rc> <command...>
    local name="$1" want="$2"; shift 2
    local rc=0; "$@" >/dev/null 2>&1 || rc=$?
    if [[ "$rc" -ne "$want" ]]; then echo "self-test FAIL: $name (rc $rc, want $want)" >&2; failures=$((failures + 1)); else echo "self-test ok: $name"; fi
  }
  printf 'agent:\n  id: null\n' >"$dir/entrypoint.yaml"
  check "entrypoint template gets a pull section" 0 flip_config "$dir/entrypoint.yaml" pull "$spec"
  check "  ... and it reads pull" 0 grep -q '^  chain_mode: pull$' "$dir/entrypoint.yaml"
  check "  ... a re-run is a no-op" 0 flip_config "$dir/entrypoint.yaml" pull "$spec"
  [[ "$(grep -c '^chain:' "$dir/entrypoint.yaml")" == 1 ]] || { echo "self-test FAIL: the section was appended twice" >&2; failures=$((failures + 1)); }
  local from to
  for from in off verify pull; do
    for to in off verify pull; do
      printf 'agent:\n  id: null\nchain:\n  chain_mode: %s\n  source: light_client\n  chain_spec_path: %s\nother: kept\n' "$from" "$empty" >"$dir/init.yaml"
      check "$from -> $to" 0 flip_config "$dir/init.yaml" "$to" "$spec"
      check "  ... reads $to" 0 grep -q "^  chain_mode: ${to}\$" "$dir/init.yaml"
      check "  ... path set" 0 grep -q "^  chain_spec_path: ${spec}\$" "$dir/init.yaml"
      check "  ... other lines kept" 0 grep -q '^other: kept$' "$dir/init.yaml"
    done
  done
  printf 'chain:\n  chain_mode: verify\n  chain_spec_path: /elsewhere.json\n' >"$dir/custom.yaml"
  check "a custom chain_spec_path is refused" 1 flip_config "$dir/custom.yaml" pull "$spec"
  printf 'chain:\n  chain_mode: banana\n  chain_spec_path: %s\n' "$empty" >"$dir/odd.yaml"
  check "an unknown chain_mode line is refused" 1 flip_config "$dir/odd.yaml" pull "$spec"
  [[ "$failures" -eq 0 ]] || { echo "enable-agent-chain-verify --self-test: $failures failure(s)" >&2; return 1; }
  echo "enable-agent-chain-verify --self-test: all checks passed"
}

mode=verify
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) [[ $# -ge 2 ]] || { echo "enable-agent-chain-verify: --mode needs a value" >&2; exit 1; }; mode="$2"; shift 2 ;;
    --self-test) self_test; exit $? ;;
    *) echo "enable-agent-chain-verify: unknown argument '$1' (usage: [--mode verify|pull] | --self-test)" >&2; exit 1 ;;
  esac
done
case "$mode" in
  verify|pull) ;;
  *) echo "enable-agent-chain-verify: --mode must be verify or pull (rollback to off is a config edit, see below), got '$mode'" >&2; exit 1 ;;
esac

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
compose=(docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml")
state_dir="$repo_root/deployments/local/agent${OPENINFRA_AGENT_STATE_SUFFIX:-}"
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

# 4. Flip the config (flip_config above).
flip_config "$config_file" "$mode" "$container_spec_path"

echo
echo "chain_mode: $mode is configured for the dev stack's Provider Agent."
echo "Next steps (this script never restarts anything itself):"
echo "  ${compose[*]} restart provider-agent"
echo "  ${compose[*]} logs -f provider-agent   # watch the verifier sync from the boot peer"
echo
echo "Rollback: set 'chain_mode: $mode' back to 'chain_mode: off' in"
echo "  $config_file"
echo "and restart the service (ADR-044 §8: rollback is a config change, never"
echo "a runtime authority re-grant)."
