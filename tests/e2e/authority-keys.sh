#!/usr/bin/env bash
# tests/e2e/authority-keys.sh -- rehearses docs/blockchain/chain-authorities.md
# (ADR-085) on a throwaway chain of four authorities: governance names the
# operators, two of them replace their keys on a running node, one machine is
# lost, a fifth authority joins, votes twice and loses its place. Nodes without
# a key follow all of it. With E2E_AK_READER so do the Agent's two chain sources,
# one client that ran all along and one that starts after two changes.
#
# It is not a suite of run.sh: it uses no Compose stack, only processes and a
# temporary directory of its own, and it needs a node built with the short
# governance windows:
#
#   (cd blockchain && cargo build --release --locked -p openinfra-node --features fast-governance)
#   tests/e2e/authority-keys.sh blockchain/target/release/openinfra-node
#
# About 20 minutes. Needs go, openssl, python3 and curl.
#
# Env: E2E_AK_DIR (work directory, kept; default: a temporary one, removed),
# E2E_AK_PORT (first of 20 ports, default 19950).
# E2E_AK_READER: the Agent's reader, built by
#   (cd provider-agent && cargo build -p agent-chain --example finalized_heads)
#
# Not covered: the release governance windows, several machines, a recovery
# (finality-recovery.sh).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ $# -eq 1 && -x "$1" ]] || { echo "usage: $0 <openinfra-node built with fast-governance>" >&2; exit 2; }
node_bin="$(realpath "$1")"
port="${E2E_AK_PORT:-19950}"
if [[ -n "${E2E_AK_DIR:-}" ]]; then
  work="$E2E_AK_DIR"
  mkdir -p "$work"
  [[ -z "$(ls -A "$work")" ]] || { echo "$work is not empty" >&2; exit 2; }
else
  work="$(mktemp -d)"
fi
[[ -z "${E2E_AK_READER:-}" || -x "$E2E_AK_READER" ]] || { echo "E2E_AK_READER is no program" >&2; exit 2; }
keep_work="${E2E_AK_DIR:-}" reader_bin="${E2E_AK_READER:-}"
declare -A index=([a]=1 [b]=2 [c]=3 [d]=4 [running]=5 [e]=6 [twin]=7 [late]=8)
# shellcheck source=tests/e2e/lib/native-chain.sh
source "$repo_root/tests/e2e/lib/native-chain.sh"

make_chain
start_chain
start_validators
genesis="$(hash_at a 0)"
# The operators' keys: files of their own, in no node's directory.
for name in a b c d e; do
  openssl genpkey -algorithm ed25519 -out "$work/op-$name.pem"
  wait_for 90 "the transfer to operator $name" fund "$work/controlplane-admin" "op-$name"
done
operator() { public_hex "$work/op-$1.pem"; }

# The number of the list of voters, as a node counts it and as the chain does.
node_list() { rpc "$1" grandpa_roundState | json_field setId; }
set_id_key=0x5f9cc45b7a00c5899361e1c6099678dc8a2d09463effcc78a22d75b9cb87dffc
chain_list() { storage a "$set_id_key" | python3 -c 'import sys; print(int.from_bytes(bytes.fromhex(sys.stdin.read().strip()[2:]), "little"))'; }
is_list() { [[ "$(node_list "$1")" == "$2" && "$(chain_list)" == "$2" ]]; }
places() { "$work/networkvalidator" authority show | grep -c '^operator '; }

# decide <proposal arguments>: v1 proposes, v1 and v2 approve, v3 executes.
decide() {
  local id
  tool v1 governance "$@" --expect-genesis "$genesis" || fail "could not propose $1"
  id="$(sed -n 's/^proposal \([0-9]*\) opened.*/\1/p' "$work/tools.log" | tail -n 1)"
  [[ -n "$id" ]] || fail "no proposal number"
  wait_for 90 "8 blocks on the proposal" best_at_least a $(($(best a) + 9))
  tool v1 governance vote "$id" approve --expect-genesis "$genesis" || fail "v1 could not approve $1"
  tool v2 governance vote "$id" approve --expect-genesis "$genesis" || fail "v2 could not approve $1"
  wait_for 600 "the timelock" tool v3 governance execute "$id" --expect-genesis "$genesis"
}

# new_keys <node>: that node makes keys for its operator; prints them with their proofs.
new_keys() {
  SUBSTRATE_RPC_URL="http://127.0.0.1:$((port + index[$1]))" \
    "$work/networkvalidator" authority new-keys "$(operator "$1")" | tail -n 1
}
# keep_keys <node> <keys>: erases every other key of its keystore, while it runs.
keep_keys() {
  local file name
  for file in "$(keystore "$1")"/*; do
    name="$(basename "$file")"
    [[ "$name" == "61757261${2:2:64}" || "$name" == "6772616e${2:66:64}" ]] || rm "$file"
  done
  [[ "$(ls "$(keystore "$1")" | wc -l)" == 2 ]] || fail "node $1 does not hold its two new keys"
}
authored() { grep -c 'Pre-sealed block for proposal' "$work/$1.log" || true; }
authored_more() { (($(authored "$1") > $2)); }

# replace <node> <list number after it>: the guide's steps, the node never restarted.
replace() {
  local name="$1" keys before
  keys="$(new_keys "$name")"
  tool "op-$name" authority replace-keys "$keys" --expect-genesis "$genesis" || fail "operator $name could not replace its keys"
  for node in a b c d running; do wait_for 120 "list $2 on node $node" is_list "$node" "$2"; done
  keep_keys "$name" "$keys"
  before="$(authored "$name")"
  wait_for 120 "a block of node $name's new key" authored_more "$name" "$before"
  log "node $name produces blocks with its new key, list $2"
}
# all_finalize <blocks> <node...>: each finalizes that many blocks from here.
all_finalize() {
  local target name
  target=$(($(best a) + $1))
  shift
  for name in "$@"; do wait_for 300 "node $name to finalize block $target" finalized_at_least "$name" "$target"; done
  same_block "$target" "$@"
}

# -- the operators ---------------------------------------------------------------

[[ "$(node_list a)" == 0 ]] || fail "a new chain starts at list 0"
if tool op-a authority replace-keys "$(new_keys a)" --expect-genesis "$genesis"; then
  fail "a key was replaced before governance named the operators"
fi
decide propose-adopt-authorities "$(operator a)" "$(operator b)" "$(operator c)" "$(operator d)"
[[ "$(places)" == 4 ]] || fail "the four operators are not on the chain"
log "governance named the four operators"

# -- two replacements, and a lost machine -------------------------------------------

replace a 1
stop_node b
all_finalize 10 a c d running
log "with node b lost, finality needs node a's new key, and has it"
start_node b
all_finalize 5 a b c d running
replace c 2
stop_node d
all_finalize 10 a b c running
start_node d
if tool op-c authority replace-keys "$(new_keys c)" --expect-genesis "$genesis"; then
  fail "operator c replaced its keys twice within the hour"
fi

if [[ -n "$reader_bin" ]]; then
  # One client that ran all along, and one that starts now with the network's chain spec.
  start_reader late-reader
  target="$(finalized a)"
  for name in reader late-reader; do
    wait_for 300 "the light client of $name to pass both changes" reads_at_least "$name" light "$target"
    log "$name: the light client is at block $(reads "$name" light), its node source at $(reads "$name" node)"
  done
fi
start_node late
all_finalize 5 a b c d running late

# -- a fifth authority, and its double vote ---------------------------------------------

start_node e --validator --force-authoring
keys="$(new_keys e)"
decide propose-admit-authority "$(operator e)" "$keys"
wait_for 120 "list 3" is_list e 3
[[ "$(places)" == 5 ]] || fail "the fifth authority has no place"
wait_for 120 "a block of the fifth authority" authored_more e 0
log "a fifth authority joined"

# Its machine is copied and both run, each cut from the other's news for a few seconds at a time.
log "the fifth authority runs on two machines"
mkdir -p "$(keystore twin)"
cp "$(keystore e)"/* "$(keystore twin)/"
start_node twin --validator --force-authoring
proof() { sed -n 's/.*double finality vote, proof to report: \(0x\)\{0,1\}\([0-9a-f]*\).*/\2/p' "$work"/[abcd].log | tail -n 1; }
deadline=$((SECONDS + 900))
until [[ -n "$(proof)" ]]; do
  ((SECONDS < deadline)) || fail "no node saw a double vote"
  kill -STOP "${pids[twin]}"
  sleep 7
  kill -CONT "${pids[twin]}"
  sleep 5
done
stop_node twin
tool v1 authority report-double-vote "$(proof)" --expect-genesis "$genesis" || fail "the proof was refused"
wait_for 120 "list 4" is_list a 4
[[ "$(places)" == 4 ]] || fail "the authority that voted twice kept its place"
if tool v2 authority report-double-vote "$(proof)" --expect-genesis "$genesis"; then fail "one double vote was taken twice"; fi
log "the double vote took the fifth authority off the list"
all_finalize 10 a b c d running late
if [[ -n "$reader_bin" ]]; then
  target="$(finalized a)"
  for name in reader late-reader; do
    wait_for 300 "the light client of $name to follow to the end" reads_at_least "$name" light "$target"
  done
fi
log "PASS: four changes of the list, every node and light client at block $(finalized a) or later"
