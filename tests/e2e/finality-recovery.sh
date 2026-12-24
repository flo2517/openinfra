#!/usr/bin/env bash
# tests/e2e/finality-recovery.sh -- rehearses docs/blockchain/finality-recovery.md
# on a throwaway chain: three block authors that are also the three finality
# voters, two of the three voter keys destroyed, then the guide's steps in order.
# On top of the guide it follows three nodes that hold no key: one that was
# running all along, one that joins while finality is stalled, and one that joins
# after the recovery.
#
# It is not a suite of run.sh: it uses no Compose stack, only processes and a
# temporary directory of its own, and it needs a node built with the short
# governance windows:
#
#   (cd blockchain && cargo build --release --locked -p openinfra-node --features fast-governance)
#   tests/e2e/finality-recovery.sh blockchain/target/release/openinfra-node
#
# Docker (BuildKit) builds the emergency runtime, with `make runtime-recovery`,
# from this checkout: the node has to come from the same commit. About 20
# minutes with that build. Needs go, openssl, python3 and curl.
#
# Env: E2E_FR_DIR (work directory, kept; default: a temporary one, removed),
# E2E_FR_PORT (first of 12 ports, default 19950).
#
# Not covered: the release governance windows, several machines, light clients
# (they do not follow a forced change: step 9 of the guide), new block authors.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ $# -eq 1 && -x "$1" ]] || { echo "usage: $0 <openinfra-node built with fast-governance>" >&2; exit 2; }
node_bin="$(realpath "$1")"
port="${E2E_FR_PORT:-19950}"

if [[ -n "${E2E_FR_DIR:-}" ]]; then
  work="$E2E_FR_DIR"
  mkdir -p "$work"
  [[ -z "$(ls -A "$work")" ]] || { echo "$work is not empty" >&2; exit 2; }
else
  work="$(mktemp -d)"
fi
declare -A index=([a]=1 [b]=2 [c]=3 [running]=4 [stalled]=5 [late]=6) pids=()

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
fail() { log "FAIL: $*"; exit 1; }

cleanup() {
  local status=$? name
  if ((status != 0)); then
    for name in "${!pids[@]}"; do
      log "last lines of node $name:"
      tail -n 15 "$work/$name.log" >&2 || true
    done
  fi
  for name in "${!pids[@]}"; do kill "${pids[$name]}" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ -z "${E2E_FR_DIR:-}" ]]; then rm -rf "$work"; fi
  return "$status"
}
trap cleanup EXIT

# -- chain reads --------------------------------------------------------------

# rpc <node> <method> [params]: the result as JSON, or a failure.
rpc() {
  curl -sf --max-time 10 -H 'content-type: application/json' "http://127.0.0.1:$((port + index[$1]))" \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":${3:-[]}}" \
    | python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin)["result"]))'
}
# A block's number, by hash; the best block's without one.
number() {
  rpc "$1" chain_getHeader "[${2:-}]" | python3 -c 'import json, sys; print(int(json.load(sys.stdin)["number"], 16))'
}
best() { number "$1"; }
finalized() {
  local hash
  hash="$(rpc "$1" chain_getFinalizedHead)" && number "$1" "$hash"
}
hash_at() { rpc "$1" chain_getBlockHash "[$2]" | tr -d '"'; }
spec_version() { rpc "$1" state_getRuntimeVersion | python3 -c 'import json, sys; print(json.load(sys.stdin)["specVersion"])'; }
storage() { rpc "$1" state_getStorage "[\"$2\"]" | tr -d '"'; }

best_at_least() { (($(best "$1") >= $2)); }
finalized_at_least() { (($(finalized "$1") >= $2)); }
answers() { rpc "$1" system_health >/dev/null; }

# wait_for <seconds> <what> <command...>
wait_for() {
  local deadline=$((SECONDS + $1)) what="$2"
  shift 2
  until "$@" 2>/dev/null; do
    ((SECONDS < deadline)) || fail "timed out waiting for $what"
    sleep 3
  done
}

# Fails unless every node named holds the same block at this height.
same_block() {
  local height="$1" name expected="" got
  shift
  for name in "$@"; do
    got="$(hash_at "$name" "$height")"
    [[ "$got" =~ ^0x[0-9a-f]{64}$ ]] || fail "node $name has no block $height"
    [[ -z "$expected" || "$got" == "$expected" ]] || fail "node $name is on another fork at block $height: $got, expected $expected"
    expected="$got"
  done
  log "block $height is $expected on: $*"
}

heads() {
  local name
  for name in "$@"; do log "node $name: best $(best "$name"), finalized $(finalized "$name")"; done
}

# -- nodes --------------------------------------------------------------------

node_key() { printf '%064d' "${index[$1]}"; }
keystore() { echo "$work/$1/chains/openinfra-dev/keystore"; }

# start_node <name> [more arguments]: `authority` nodes are a, b and c.
start_node() {
  local name="$1" i="${index[$1]}" args=()
  shift
  [[ "$name" =~ ^[abc]$ ]] && args+=(--validator --force-authoring)
  "$node_bin" --chain "$work/spec-raw.json" --base-path "$work/$name" --node-key "$(node_key "$name")" \
    --rpc-port $((port + i)) --port $((port + 6 + i)) --bootnodes "${bootnodes[@]}" \
    --no-prometheus --no-telemetry --no-mdns --discover-local "${args[@]}" "$@" >>"$work/$name.log" 2>&1 &
  pids[$name]=$!
  wait_for 60 "node $name to answer" answers "$name"
}
stop_node() {
  kill "${pids[$1]}"
  wait "${pids[$1]}" 2>/dev/null || true
  unset "pids[$1]"
}
json_field() { python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }

# -- the chain ----------------------------------------------------------------

log "work directory: $work"
(cd "$repo_root/control-plane" && go build -o "$work/networkvalidator" ./cmd/networkvalidator \
  && go build -o "$work/controlplane-admin" ./cmd/controlplane-admin) || fail "could not build the tools"

public_hex() { openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'; }
umask 077
for key in sudo v1 v2 v3; do openssl genpkey -algorithm ed25519 -out "$work/$key.pem"; done
public_hex "$work/sudo.pem" >"$work/sudo.hex"
for key in v1 v2 v3; do echo "$(public_hex "$work/$key.pem")"; done >"$work/members.hex"

OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE="$work/sudo.hex" OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE="$work/members.hex" \
  "$node_bin" export-chain-spec --chain openinfra-dev >"$work/one-author.json" 2>/dev/null \
  || fail "could not export the dev chain spec"
declare -A suri=([a]=//Alice [b]=//Bob [c]=//Charlie)
authors=() voters=() bootnodes=()
for name in a b c; do
  authors+=("$("$node_bin" key inspect --scheme sr25519 --output-type json "${suri[$name]}" | json_field ss58Address)")
  voters+=("$("$node_bin" key inspect --scheme ed25519 --output-type json "${suri[$name]}" | json_field ss58Address)")
  node_key "$name" >"$work/$name.node-key"
  bootnodes+=("/ip4/127.0.0.1/tcp/$((port + 6 + index[$name]))/p2p/$("$node_bin" key inspect-node-key --file "$work/$name.node-key")")
done
python3 - "$work/one-author.json" "$work/spec.json" "${authors[@]}" "${voters[@]}" <<'PY'
import json, sys
spec = json.load(open(sys.argv[1]))
patch = spec["genesis"]["runtimeGenesis"]["patch"]
patch["aura"]["authorities"] = sys.argv[3:6]
patch["grandpa"]["authorities"] = [[voter, 1] for voter in sys.argv[6:9]]
json.dump(spec, open(sys.argv[2], "w"))
PY
"$node_bin" export-chain-spec --chain "$work/spec.json" --raw >"$work/spec-raw.json" 2>/dev/null \
  || fail "could not make the raw chain spec"
for name in a b c; do
  for key in aura:sr25519 gran:ed25519; do
    "$node_bin" key insert --base-path "$work/$name" --chain "$work/spec-raw.json" \
      --key-type "${key%:*}" --scheme "${key#*:}" --suri "${suri[$name]}" || fail "could not insert a key"
  done
done
for name in a b c running; do start_node "$name"; done
wait_for 120 "the chain to finalize" finalized_at_least a 5
old_version="$(spec_version a)"
log "the chain runs spec_version $old_version and finalizes"

export SUBSTRATE_RPC_URL="http://127.0.0.1:$((port + 1))" SUBSTRATE_SIGNER_KEY_FILE="$work/sudo.pem"
# tool <key> <arguments>: networkvalidator with that validator's key.
tool() {
  local key="$1"
  shift
  log "\$ networkvalidator $*"
  VALIDATOR_SIGNER_KEY_FILE="$work/$key.pem" timeout 200 "$work/networkvalidator" "$@" 2>&1 | tee -a "$work/tools.log" >&2
}
# fund <controlplane-admin> <key>
fund() { "$1" fund-account "$(public_hex "$work/$2.pem")" 100000 >&2; }
for key in v1 v2 v3; do
  # Both retried: the transfer returns before it is in a block, and the next
  # one reads its nonce in finalized state.
  wait_for 90 "the transfer to $key" fund "$work/controlplane-admin" "$key"
  wait_for 90 "$key to register" tool "$key" register 1000
done
validator_active() { VALIDATOR_SIGNER_KEY_FILE="$work/$1.pem" "$work/networkvalidator" status 2>&1 | grep -x 'status: ACTIVE' >/dev/null; }
for key in v1 v2 v3; do wait_for 120 "$key to be an active validator" validator_active "$key"; done

# -- the failure --------------------------------------------------------------

log "destroying the finality keys of nodes b and c"
for name in b c; do
  stop_node "$name"
  rm "$(keystore "$name")"/6772616e*
  start_node "$name"
done
finality_stalled() {
  local before
  before="$(finalized a)"
  sleep 30
  [[ "$(finalized a)" == "$before" ]]
}
wait_for 120 "finality to stop" finality_stalled

# -- step 1: diagnose ----------------------------------------------------------

stalled_at=0
for name in a b c running; do
  head="$(finalized "$name")"
  ((head > stalled_at)) && stalled_at="$head"
done
log "step 1: finality stopped, F = $stalled_at"
wait_for 400 "a stall longer than a signed call lives" best_at_least a $((stalled_at + 70))
heads a b c running
same_block "$stalled_at" a b c running

# -- step 2: pause the escrows -------------------------------------------------

"$work/controlplane-admin" set-escrow-pause --pause --finality-stalled >&2 || fail "step 2: could not pause the escrows"
log "step 2: escrows paused"

log "a new full node joins while finality is stalled"
start_node stalled
wait_for 300 "the new node to reach the head" best_at_least stalled "$(best a)"
heads a stalled
same_block "$stalled_at" a stalled
same_block $(($(best a) - 5)) a b c running stalled

# -- step 4: retire the surviving old key ---------------------------------------

old_key="$(basename "$(keystore a)"/6772616e*)"
old_key="${old_key#6772616e}"
stop_node a
mv "$(keystore a)/6772616e$old_key" "$work/retired-key"
start_node a
[[ "$(rpc a author_hasKey "[\"0x$old_key\",\"gran\"]")" == false ]] || fail "step 4: node a still holds its old finality key"
log "step 4: node a no longer holds its old finality key"

# -- step 5: new keys -----------------------------------------------------------

new_keys=""
for name in a b c; do
  "$node_bin" key generate --scheme ed25519 --output-type json >"$work/$name.new-voter.json"
  key="$(json_field publicKey <"$work/$name.new-voter.json")"
  new_keys+="${new_keys:+,}${key#0x}"
done
new_version=$((old_version + 1))

# -- step 6: the emergency runtime -----------------------------------------------

log "step 6: building the emergency runtime, spec_version $new_version, finalized $stalled_at"
make -C "$repo_root" runtime-recovery SPEC_VERSION="$new_version" FINALIZED="$stalled_at" GRANDPA_KEYS="$new_keys" \
  RUNTIME_RECOVERY_OUT="$work/runtime-recovery" >"$work/runtime-build.log" 2>&1 \
  || { tail -n 40 "$work/runtime-build.log" >&2; fail "step 6: the emergency runtime did not build"; }
grep -qx "spec_version $new_version" "$work/runtime-recovery/openinfra_runtime.hashes" || fail "step 6: wrong spec_version"
cat "$work/runtime-recovery/openinfra_runtime.hashes" >&2
runtime="$work/runtime-recovery/openinfra_runtime.compact.compressed.wasm"

# -- step 7: governance -----------------------------------------------------------

tool v1 propose-upgrade "$runtime" --finality-stalled || fail "step 7: could not propose"
proposal="$(sed -n 's/^proposal \([0-9]*\) opened$/\1/p' "$work/tools.log" | tail -n 1)"
[[ -n "$proposal" ]] || fail "step 7: no proposal number"
wait_for 90 "8 blocks on the proposal" best_at_least a $(($(best a) + 9))
tool v1 approve-upgrade "$proposal" "$runtime" --finality-stalled || fail "step 7: v1 could not approve"
tool v2 approve-upgrade "$proposal" "$runtime" --finality-stalled || fail "step 7: v2 could not approve"
wait_for 600 "the timelock" tool v3 execute-upgrade "$proposal" "$runtime" --finality-stalled

log "step 7: checks before the apply"
heads a b c running stalled
for name in a b c running; do
  (($(finalized "$name") <= stalled_at)) || fail "step 7: node $name finalized past F: the guide says stop"
done
same_block $(($(best a) - 5)) a b c running stalled
tool v3 apply-upgrade "$runtime" --finality-stalled || fail "step 7: could not apply"

pending_key=0x5f9cc45b7a00c5899361e1c6099678dc2ff65991b1c915dd6cc8d4825eacfcb4
voters_key=0x5f9cc45b7a00c5899361e1c6099678dc5e0621c4869aa60c02be9adcc98a0d1d
[[ "$(storage a "$pending_key")" == 0x* ]] || log "WARNING: no change in storage after the apply (it may already be applied)"
voters_expected=0x0c
for key in ${new_keys//,/ }; do voters_expected+="${key}0100000000000000"; done
voters_replaced() { [[ "$(storage a "$voters_key")" == "$voters_expected" ]]; }
wait_for 120 "the new voters in storage" voters_replaced
[[ "$(spec_version a)" == "$new_version" ]] || fail "step 7: spec_version is $(spec_version a), expected $new_version"
log "step 7: spec_version $new_version, the voters are the three new keys"

# -- step 8: start the new voters --------------------------------------------------

for name in a b c; do
  stop_node "$name"
  "$node_bin" key insert --base-path "$work/$name" --chain "$work/spec-raw.json" --key-type gran --scheme ed25519 \
    --suri "$(json_field secretPhrase <"$work/$name.new-voter.json")" || fail "step 8: could not insert a new key"
  start_node "$name"
done
resumed="$(best a)"
for name in a b c running stalled; do
  wait_for 300 "node $name to finalize block $resumed" finalized_at_least "$name" "$resumed"
done
log "step 8: finality is back on every node, and caught up past block $resumed"
heads a b c running stalled

# -- step 9 and 10: new nodes follow, and the chain goes on --------------------------

log "a new full node joins after the recovery"
sync_started="$(date +%s)"
start_node late
wait_for 300 "node late to finalize block $resumed" finalized_at_least late "$resumed"
synced_in=$(($(date +%s) - sync_started))
later=$((resumed + 30))
for name in a b c running stalled late; do
  wait_for 300 "node $name to finalize block $later" finalized_at_least "$name" "$later"
done
same_block "$stalled_at" a b c running stalled late
same_block "$later" a b c running stalled late
# The operator's own full node (docs/blockchain/finality-recovery.md, section 9): it must hold the block the
# voters applied the change in, and the time it took to finalize the block after it is recorded.
[[ "$(hash_at late "$resumed")" == "$(hash_at a "$resumed")" ]] \
  || fail "step 9: the operator's full node has another block $resumed than the voters"
log "step 9: the operator's full node finalized block $resumed $synced_in s after it started"

log "a restart of the nodes that hold no key"
for name in running stalled late; do
  stop_node "$name"
  start_node "$name"
done
last=$((later + 30))
for name in a b c running stalled late; do
  wait_for 300 "node $name to finalize block $last" finalized_at_least "$name" "$last"
done
same_block "$last" a b c running stalled late
heads a b c running stalled late

# The tools released for the new spec_version: the same sources, one number higher.
cp -r "$repo_root/control-plane" "$repo_root/protocol" "$work/"
sed -i -E "s/^(\tsupportedSpecVersion += )$old_version\$/\1$new_version/" "$work/control-plane/internal/blockchainbridge/registrar.go"
(cd "$work/control-plane" && go build -buildvcs=false -o "$work/controlplane-admin-new" ./cmd/controlplane-admin) \
  || fail "step 10: could not build the tools for the new version"
if "$work/controlplane-admin" set-escrow-pause --resume >&2; then fail "step 10: a tool of the old version signed a call"; fi
fund "$work/controlplane-admin-new" v1 || fail "step 10: a transfer was refused"
"$work/controlplane-admin-new" set-escrow-pause --resume >&2 || fail "step 10: could not lift the pause"
log "step 10: calls are finalized again and the pause is lifted"
log "PASS: finality stopped at block $stalled_at, came back with new voters, and six nodes hold one chain at block $last"
