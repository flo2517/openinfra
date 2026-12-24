#!/usr/bin/env bash
# Suite 84: a fresh full node and a light client join a chain that is already
# well past block 512, the case that #736 (node: no periodic GRANDPA
# justifications) changes. v3.0 test: the chain must be built by this build.
#
# The rows, reported at the end:
#
#   row 1  the authority's chain is past the target height, and block 512
#          stores no justification (the changed node is the one running).
#   row 2  a FULL node with an empty database joins the chain through the
#          boot node and its finalized head reaches the target height within
#          the time limit. It must agree with the authority on a block hash
#          (same chain, no fork).
#   row 3  a LIGHT client (a pull-mode Agent: smoldot inside the Agent, through
#          the Control Plane join) joins the same chain. Its registration
#          needs the light client to sync past the target height, which is
#          the path the bug broke.
#   row 4  authority-set change: NOT EXERCISED. Nothing on this chain can
#          change its finality validators today (no session pallet; the only
#          path is #720's emergency runtime). Proof of that path belongs to the
#          #720 rehearsal, not here. Logged as a gap, not as a pass.
#
# Env: E2E_CHAIN_TARGET (default 540), E2E_FULL_NODE_TIMEOUT_S (default 1500).

set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane
# Row 3 runs the Provider Agent (agent-cli) from $E2E_BIN_DIR. run.sh pre-builds
# that directory only when a suite has this exact line (its grep), and the helpers
# under set -u fail without it: run 51294947851 died at common.sh:809 with
# "E2E_BIN_DIR: unbound variable".
ensure_shared_binaries

target="${E2E_CHAIN_TARGET:-540}"
full_timeout="${E2E_FULL_NODE_TIMEOUT_S:-1500}"
auth_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"

# rpc_call <url> <json> -- one JSON-RPC call, raw response on stdout.
rpc_call() {
  curl -s --max-time 10 -H 'content-type: application/json' --data "$2" "$1" 2>/dev/null || true
}

# finalized_number <url> -- the node's finalized block number (decimal), or
# nothing when the node does not answer.
finalized_number() {
  local hash hex
  hash="$(rpc_call "$1" '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}' | grep -oE '0x[0-9a-f]{64}' | head -n 1)"
  [[ -n "$hash" ]] || return 0
  hex="$(rpc_call "$1" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"chain_getHeader\",\"params\":[\"$hash\"]}" | grep -oE '"number":"0x[0-9a-f]+"' | grep -oE '0x[0-9a-f]+' || true)"
  [[ -n "$hex" ]] || return 0
  echo $(( hex ))
}

# finalized_at_least <url> <n> -- exits 0 when the node's finalized number is >= n.
finalized_at_least() {
  local n
  n="$(finalized_number "$1")"
  [[ -n "$n" ]] && (( n >= $2 ))
}

# block_hash <url> <n> -- the node's block hash at height n, or nothing.
block_hash() {
  rpc_call "$1" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"chain_getBlockHash\",\"params\":[$2]}" \
    | grep -oE '0x[0-9a-f]{64}' | head -n 1
}

# --- row 1: the authority's chain is past the target, built by this build ----
wait_until 2400 15 "the authority's finalized head reaches block $target" \
  finalized_at_least "$auth_rpc" "$target" \
  || fail "the authority's finalized head did not reach block $target in time"
log "row 1: the authority's finalized head is past block $target"

hash512="$(block_hash "$auth_rpc" 512)"
[[ -n "$hash512" ]] || fail "row 1: the authority returned no hash for block 512"
block512="$(rpc_call "$auth_rpc" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"chain_getBlock\",\"params\":[\"$hash512\"]}")"
if ! grep -q '"justifications":null' <<<"$block512"; then
  fail "row 1: block 512 stores a justification. The running node is not the changed build, or periodic justifications are still stored."
fi
log "row 1: block 512 ($hash512) stores no justification (the changed build is running)"

# --- row 2: a full node with an empty database joins through the boot node ---
peer_id="$(blockchain_node_peer_id)" || fail "row 2: cannot discover blockchain-node's p2p peer id"
node_container="$("${compose[@]}" ps -q blockchain-node)"
[[ -n "$node_container" ]] || fail "row 2: blockchain-node container not found"
node_image="$(docker inspect --format '{{.Image}}' "$node_container")"
node_net="$(docker inspect --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$node_container" | awk '{print $1}')"
[[ -n "$node_net" ]] || fail "row 2: cannot determine the compose network of blockchain-node"

fresh_name="e2e-84-fresh-$RANDOM$RANDOM"
register_cleanup "docker rm -f $fresh_name >/dev/null 2>&1 || true"
register_cleanup "docker logs --tail 300 $fresh_name >&2 2>&1 || true"
# The genesis of openinfra-dev is built from four dev key files (sudo, bridge,
# funder, governance members), and the node refuses to start without them (its chain
# spec reads them from OPENINFRA_DEV_*_FILE). The full node must build the same
# genesis as the authority, so it gets the same files, mounted and named the
# way export-agent-chain-spec.sh mounts them. Run 51285943474 showed the node
# exiting at start with "OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE is required".
chain_key_dir="$repo_root/deployments/local/chain"
sudo_key_file="${OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE:-$chain_key_dir/sudo-public.hex}"
bridge_key_file="${OPENINFRA_DEV_BRIDGE_PUBLIC_KEY_FILE:-$chain_key_dir/bridge-public.hex}"
funder_key_file="${OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE:-$chain_key_dir/funder-public.hex}"
members_file="${OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE:-$chain_key_dir/governance-members.hex}"
for key_file in "$sudo_key_file" "$bridge_key_file" "$funder_key_file" "$members_file"; do
  [[ -f "$key_file" ]] || fail "row 2: genesis key file not found: $key_file (the authority's genesis needs it)"
done
# The image's entrypoint is the authority script (it needs a seed), so the
# full node runs the binary directly. The node key is generated once, because a
# persistent base path does not create it on its own in this build. The image
# runs as a non-root user, so the base path is under /tmp (/data is not writable).
docker run -d --name "$fresh_name" --network "$node_net" -p 127.0.0.1::9944 \
  -e OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE=/run/sudo-key.hex \
  -e OPENINFRA_DEV_BRIDGE_PUBLIC_KEY_FILE=/run/bridge-key.hex \
  -e OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE=/run/funder-key.hex \
  -e OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE=/run/governance-members.hex \
  -v "$sudo_key_file:/run/sudo-key.hex:ro" \
  -v "$bridge_key_file:/run/bridge-key.hex:ro" \
  -v "$funder_key_file:/run/funder-key.hex:ro" \
  -v "$members_file:/run/governance-members.hex:ro" \
  -e BOOT="/dns4/blockchain-node/tcp/30333/p2p/$peer_id" \
  --entrypoint /bin/sh "$node_image" -c '
    set -e
    f=/tmp/openinfra-node/chains/openinfra-dev/network/secret_ed25519
    mkdir -p "$(dirname "$f")"
    [ -f "$f" ] || openinfra-node key generate-node-key --file "$f"
    exec openinfra-node --chain=openinfra-dev --base-path=/tmp/openinfra-node \
      --bootnodes="$BOOT" --port=30333 --rpc-external --rpc-port=9944 \
      --rpc-methods=safe --rpc-cors=all
  ' >/dev/null
fresh_state="$(docker inspect --format 'status={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}}' "$fresh_name" 2>/dev/null || true)"
fresh_port="$(docker port "$fresh_name" 9944/tcp 2>/dev/null | sed -n 's/.*:\([0-9]*\)$/\1/p' | head -n 1 || true)"
if [[ -z "$fresh_port" ]]; then
  log "row 2: the full node's container is not running and has no published RPC port: $fresh_state"
  docker logs --tail 300 "$fresh_name" 2>&1 | sed 's/^/row 2 full node: /' >&2 || true
  fail "row 2: the full node exited before serving RPC (its log is above)"
fi
fresh_rpc="http://127.0.0.1:$fresh_port"
log "row 2: full node $fresh_name started on network $node_net, boot /dns4/blockchain-node/tcp/30333/p2p/$peer_id"

wait_until "$full_timeout" 20 "the full node's finalized head reaches block $target" \
  finalized_at_least "$fresh_rpc" "$target" \
  || fail "row 2: the full node did not reach finalized block $target within ${full_timeout}s (the bug or the build; see its logs below)"

check_n=$(( target - 10 ))
auth_hash="$(block_hash "$auth_rpc" "$check_n")"
fresh_hash="$(block_hash "$fresh_rpc" "$check_n")"
[[ -n "$auth_hash" && "$auth_hash" == "$fresh_hash" ]] \
  || fail "row 2: the full node and the authority disagree at block $check_n ($fresh_hash vs $auth_hash): a fork"
log "row 2: the full node is finalized past block $target and agrees with the authority at block $check_n ($auth_hash)"

# --- row 3: a light client joins the same chain -----------------------------
test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""
chain_spec_path="$test_dir/chain-spec.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "row 3: the chain spec could not be exported"

agent_dir="$(mktemp -d)"
agent_port=50141
zone_84="e2e-84-$(date +%s)-$RANDOM"
provider_id="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_ZONE="$zone_84" start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull")" \
  || fail "row 3: the light client (pull Agent) did not join the chain past block $target (see its start.log in the job log)"
log "row 3: the light client joined as $provider_id (registration needs its sync past block $target)"

# --- row 4: not exercised ----------------------------------------------------
log "row 4: NOT EXERCISED: no finality-validator change can be made on this chain today (no session pallet; #720's emergency runtime is the only path). Its justification storage is unchanged by #736 (environment.rs) and is proved only by the #720 rehearsal."

log "all rows that ran passed: row 1 (block 512 unjustified), row 2 (full node joined, same chain), row 3 (light client joined); row 4 is a gap, not a pass"
