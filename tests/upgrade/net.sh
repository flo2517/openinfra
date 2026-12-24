#!/usr/bin/env bash
# A private chain of four validators, at $WORK, used by run.sh. The keys are made on the spot, for tests only.
#   net.sh start <node> | net.sh swap <0-3> <node> | net.sh fresh <node> | net.sh stop
set -euo pipefail
umask 077
work="${WORK:?}"
rpc="${RPC:-19950}"
p2p=$((rpc + 11450))
authorities=(Alice Bob Charlie Dave)
# p1b and t2b replace the keys of p1 and t2.
accounts=(sudo g1 g2 g3 g4 p1 p1b p2 p3 t1 t2 t2b gw any)

public_key() { openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'; }

# A final newline in this file makes the node stop at its start.
node_key() { openssl rand -hex 32 | tr -d '\n' >"$work/n$1.key"; }

run() { # run <index> <node binary> [arguments]
  local i=$1 bin=$2
  shift 2
  nohup "$bin" --chain "$work/spec.json" --base-path "$work/n$i" --name "node$i" --node-key-file "$work/n$i.key" \
    --rpc-port $((rpc + i)) --rpc-cors all --rpc-methods unsafe --listen-addr "/ip4/127.0.0.1/tcp/$((p2p + i))" \
    --no-prometheus --no-telemetry --no-mdns --state-pruning archive --blocks-pruning archive "$@" >>"$work/n$i.log" 2>&1 &
  echo $! >"$work/n$i.pid"
}

start() {
  local node="$work/node-start"
  mkdir -p "$work/keys"
  install -m 700 "$1" "$node"
  for k in "${accounts[@]}"; do
    openssl genpkey -algorithm ed25519 -out "$work/keys/$k.pem"
    public_key "$work/keys/$k.pem" >"$work/keys/$k.hex"
  done
  for k in g1 g2 g3 g4; do
    cat "$work/keys/$k.hex"
    echo
  done >"$work/members.hex"
  export OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE="$work/keys/sudo.hex" OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE="$work/members.hex"
  "$node" export-chain-spec --chain openinfra-local >"$work/plain.json" 2>"$work/spec.log"
  for i in 0 1 2 3; do
    node_key "$i"
    for scheme in sr25519 ed25519; do
      "$node" key inspect --scheme $scheme --output-type json "//${authorities[i]}" >"$work/a$i.$scheme.json"
    done
  done
  python3 - "$work" "/ip4/127.0.0.1/tcp/$p2p/p2p/$("$node" key inspect-node-key --file "$work/n0.key")" <<'PY'
import json, sys

work, boot = sys.argv[1:]
spec = json.load(open(f"{work}/plain.json"))
address = lambda i, scheme: json.load(open(f"{work}/a{i}.{scheme}.json"))["ss58Address"]
patch = spec["genesis"]["runtimeGenesis"]["patch"]
patch["aura"]["authorities"] = [address(i, "sr25519") for i in range(4)]
patch["grandpa"]["authorities"] = [[address(i, "ed25519"), 1] for i in range(4)]
spec["bootNodes"] = [boot]
json.dump(spec, open(f"{work}/plain4.json", "w"))
PY
  "$node" export-chain-spec --chain "$work/plain4.json" --raw >"$work/spec.json" 2>>"$work/spec.log"
  for i in 0 1 2 3; do
    for key in aura:sr25519 gran:ed25519; do
      "$node" key insert --base-path "$work/n$i" --chain "$work/spec.json" --key-type "${key%:*}" \
        --scheme "${key#*:}" --suri "//${authorities[i]}"
    done
    run "$i" "$node" --validator
  done
}

stop_node() { # stop_node <index>, and wait for it
  local pid
  pid="$(cat "$work/n$1.pid")"
  kill "$pid" 2>/dev/null || return 0
  while kill -0 "$pid" 2>/dev/null; do sleep 1; done
}

case "${1:-}" in
start) start "$2" ;;
swap)
  stop_node "$2"
  install -m 700 "$3" "$work/node-swap$2"
  run "$2" "$work/node-swap$2" --validator
  ;;
fresh)
  install -m 700 "$2" "$work/node-fresh"
  node_key 9
  run 9 "$work/node-fresh"
  ;;
stop) for i in 0 1 2 3 9; do [ ! -e "$work/n$i.pid" ] || stop_node "$i"; done ;;
*)
  sed -n '3p' "$0" >&2
  exit 1
  ;;
esac
