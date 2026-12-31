# shellcheck shell=bash
# tests/e2e/lib/native-chain.sh -- a throwaway chain of native nodes, for the
# rehearsals that use no Compose stack (finality-recovery.sh, authority-keys.sh).
# The caller sets repo_root, node_bin, port (the first of 20), work (an empty
# directory), keep_work (not empty: leave it), reader_bin (the Agent's reader, or
# empty) and index, which gives each node name a number from 1 to 9.
# shellcheck disable=SC2154
declare -A pids=()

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
  if [[ -z "$keep_work" ]]; then rm -rf "$work"; fi
  return "$status"
}
trap cleanup EXIT
log "work directory: $work"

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

# start_node <name> [more arguments]: nodes a to d are the chain's first authorities.
start_node() {
  local name="$1" i="${index[$1]}" args=()
  shift
  [[ "$name" =~ ^[abcd]$ ]] && args+=(--validator --force-authoring)
  "$node_bin" --chain "$work/spec-raw.json" --base-path "$work/$name" --node-key "$(node_key "$name")" \
    --rpc-port $((port + i)) --port $((port + 9 + i)) --bootnodes "${bootnodes[@]}" \
    --no-prometheus --no-telemetry --no-mdns --discover-local "${args[@]}" "$@" >>"$work/$name.log" 2>&1 &
  pids[$name]=$!
  wait_for 60 "node $name to answer" answers "$name"
}
stop_node() {
  kill "${pids[$1]}"
  wait "${pids[$1]}" 2>/dev/null || true
  unset "pids[$1]"
}
# start_reader <name>: the Agent's reader, if one was given, with the chain spec an Agent gets (its boot peers in it).
start_reader() {
  [[ -n "$reader_bin" ]] || return 0
  "$reader_bin" "$work/reader-spec.json" "http://127.0.0.1:$((port + index[running]))" >"$work/$1.log" 2>"$work/$1.err" &
  pids[$1]=$!
}
# reads <name> <light|node>: the finalized block it last saw there.
reads() { tail -n 1 "$work/$1.log" | sed -n "s/.*$2 \([0-9][0-9]*\).*/\1/p"; }
reads_at_least() { (($(reads "$1" "$2") >= $3)); }
json_field() { python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }

public_hex() { openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'; }

# -- the chain ----------------------------------------------------------------

# make_chain: the tools, the chain spec and the keys. Nodes a to d are its four authors and its four voters.
make_chain() {
  local key name authors=() voters=()
  (cd "$repo_root/control-plane" && go build -o "$work/networkvalidator" ./cmd/networkvalidator \
    && go build -o "$work/controlplane-admin" ./cmd/controlplane-admin) || fail "could not build the tools"

  umask 077
  for key in sudo v1 v2 v3; do openssl genpkey -algorithm ed25519 -out "$work/$key.pem"; done
  public_hex "$work/sudo.pem" >"$work/sudo.hex"
  for key in v1 v2 v3; do echo "$(public_hex "$work/$key.pem")"; done >"$work/members.hex"

  OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE="$work/sudo.hex" OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE="$work/members.hex" \
    "$node_bin" export-chain-spec --chain openinfra-dev >"$work/one-author.json" 2>/dev/null \
    || fail "could not export the dev chain spec"
  declare -gA suri=([a]=//Alice [b]=//Bob [c]=//Charlie [d]=//Dave)
  bootnodes=()
  for name in a b c d; do
    authors+=("$("$node_bin" key inspect --scheme sr25519 --output-type json "${suri[$name]}" | json_field ss58Address)")
    voters+=("$("$node_bin" key inspect --scheme ed25519 --output-type json "${suri[$name]}" | json_field ss58Address)")
    node_key "$name" >"$work/$name.node-key"
    bootnodes+=("/ip4/127.0.0.1/tcp/$((port + 9 + index[$name]))/p2p/$("$node_bin" key inspect-node-key --file "$work/$name.node-key")")
  done
  python3 - "$work/one-author.json" "$work/spec.json" "${authors[@]}" "${voters[@]}" <<'PY'
import json, sys
spec = json.load(open(sys.argv[1]))
patch = spec["genesis"]["runtimeGenesis"]["patch"]
patch["aura"]["authorities"] = sys.argv[3:7]
patch["grandpa"]["authorities"] = [[voter, 1] for voter in sys.argv[7:11]]
json.dump(spec, open(sys.argv[2], "w"))
PY
  "$node_bin" export-chain-spec --chain "$work/spec.json" --raw >"$work/spec-raw.json" 2>/dev/null \
    || fail "could not make the raw chain spec"
  for name in a b c d; do
    for key in aura:sr25519 gran:ed25519; do
      "$node_bin" key insert --base-path "$work/$name" --chain "$work/spec-raw.json" \
        --key-type "${key%:*}" --scheme "${key#*:}" --suri "${suri[$name]}" || fail "could not insert a key"
    done
  done
}

# start_chain: the four authorities, the node `running` that holds no key, and the reader.
start_chain() {
  local name
  for name in a b c d running; do start_node "$name"; done
  wait_for 120 "the chain to finalize" finalized_at_least a 5
  python3 - "$work/spec-raw.json" "$work/reader-spec.json" "${bootnodes[@]}" <<'PY'
import json, sys
spec = json.load(open(sys.argv[1]))
spec["bootNodes"] = sys.argv[3:]
json.dump(spec, open(sys.argv[2], "w"))
PY
  start_reader reader
}

# The tools talk to node a.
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
validator_active() { VALIDATOR_SIGNER_KEY_FILE="$work/$1.pem" "$work/networkvalidator" status 2>&1 | grep -x 'status: ACTIVE' >/dev/null; }
# start_validators: funds and registers the three governance members, v1 to v3.
start_validators() {
  local key
  for key in v1 v2 v3; do
    # Both retried: the transfer returns before it is in a block, and the next
    # one reads its nonce in finalized state.
    wait_for 90 "the transfer to $key" fund "$work/controlplane-admin" "$key"
    wait_for 90 "$key to register" tool "$key" register 1000
  done
  for key in v1 v2 v3; do wait_for 120 "$key to be an active validator" validator_active "$key"; done
}
