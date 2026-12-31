#!/usr/bin/env bash
# Suite 119: a queue after its owner changed the account's key (ADR-073, ADR-045 Amendment 12), on the running chain.
#
# Setup: a tenant wallet (the old key), funded; a queue created and set up at version 1 with that wallet; three queue
# nodes admit it from the finalized chain (as suite 83 does). Then the owner rotates its key (keys rotate), and:
#
#   row 1  the queue is admitted by the nodes after the change: node 1 is restarted and admits the version-1 file the
#          old key signed (the chain holds that version, so the file is checked against the chain's record).
#   row 2  a new node, installed after the change with the same file, admits the queue.
#   row 3  the owner's rerun of keys rotate says it is already replaced (no second change).
#
# Needs the Compose stack's chain (blockchain-node) and the queue registry pallet. Skips cleanly without the pallet.
# Not covered: sends and receives after the change (they need a lease and a pull Agent, as suite 83 does), and
# a version 2 signed by the new key (a readers change is needed for it; the unit tests cover the file check).
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
rpc() {
  curl -fsS -m 20 -H 'content-type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$chain" \
    | python3 -c 'import sys,json;print(json.load(sys.stdin)["result"])'
}
pallet_hex="$(printf QueueRegistry | xxd -p)"
metadata="$(rpc state_getMetadata '[]')" || fail "no chain answers at $chain"
if ! grep -qi "$pallet_hex" <<<"$metadata"; then
  log "SKIPPED: the runtime at $chain has no QueueRegistry pallet"
  exit 0
fi

ensure_shared_binaries
require_stack_up blockchain-node
log "building tenantctl and queuenode"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/queuenode" ./cmd/queuenode
tenantctl="$E2E_BIN_DIR/tenantctl"
queuenode="$E2E_BIN_DIR/queuenode"

work="$(mktemp -d)"
declare -a pids=()
declare -a node_args=()
cleanup_queue_nodes() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  rm -rf "$work"
}
register_cleanup cleanup_queue_nodes

# --- the tenant: the old key, funded, and its public values -------------------------------
old_seed="$work/tenant-old.key"
new_seed="$work/tenant-new.key"
head -c 32 /dev/urandom >"$old_seed"
chmod 600 "$old_seed"
# The new key is a raw seed made here: keys rotate reads an existing new keystore back, with no passphrase.
head -c 32 /dev/urandom >"$new_seed"
chmod 600 "$new_seed"
account="$("$tenantctl" account --wallet "$old_seed" 2>/dev/null)" || fail "tenantctl account failed"
[[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for the tenant wallet"
fund_output="$(SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$account:suite119-tenant" 2>&1)" \
  || fail "fund-dev-providers.sh failed for the tenant: $fund_output"
pk_out="$("$tenantctl" account public-key --wallet "$old_seed" 2>/dev/null)" || fail "tenantctl account public-key failed"
producer_hex="$(sed -n 's/^composite_public_key: *//p' <<<"$pk_out")"
[[ "$producer_hex" =~ ^[0-9a-f]{3968}$ ]] || fail "could not read the tenant's composite public key"
genesis="$("$tenantctl" queue genesis --chain "$chain" 2>/dev/null)" || fail "tenantctl queue genesis failed"
[[ "$genesis" =~ ^[0-9a-f]{64}$ ]] || fail "queue genesis printed '$genesis'"

# --- the queue: three replicas, version 1 signed by the old key ---------------------------
replicas="$work/replicas.txt"
: >"$replicas"
for i in 1 2 3; do
  head -c 32 /dev/urandom >"$work/prov$i.key"
  chmod 600 "$work/prov$i.key"
  "$tenantctl" account --wallet "$work/prov$i.key" 2>/dev/null >>"$replicas"
done
policy="$work/policy.txt"
printf 'owner=%s\nreplication_factor=3\nwrite_quorum=2\nretention_days=7\nmax_receives=3\nmax_bytes=2097152\nproducer=%s\nconsumer=%s\n' \
  "$account" "$producer_hex" "$account" >"$policy"
nonce="$(head -c 32 /dev/urandom | xxd -p -c 64)"
"$tenantctl" queue create --wallet "$old_seed" --chain "$chain" --nonce-hex "$nonce" \
  --replicas-file "$replicas" --policy-file "$policy" >"$work/create.out" 2>&1 \
  || fail "queue create failed: $(cat "$work/create.out")"
queue_id="$(sed -n 's/^queue_id: //p' "$work/create.out")"
[[ ${#queue_id} -eq 64 ]] || fail "queue create printed no queue id: $(cat "$work/create.out")"
wait_until 120 5 "the queue registration is on chain" \
  "$tenantctl" queue version --chain "$chain" --owner-hex "$account" --queue-id-hex "$queue_id" \
  || fail "queue registration never confirmed on chain"
"$tenantctl" queue setup --wallet "$old_seed" --chain "$chain" --nonce-hex "$nonce" \
  --replicas-file "$replicas" --policy-file "$policy" --version 1 \
  --out "$work/bundle.bin" >"$work/setup.out" 2>&1 || fail "queue setup failed: $(cat "$work/setup.out")"
log "the queue $queue_id is at version 1, signed by the old key"

# --- the three nodes, as suite 83 starts them ----------------------------------------------
port=7501
start_node() { # start_node <index>: starts node i (index 1 to 3) with its own store; keeps its pid in pids[i-1]
  local i="$1" provider
  provider="$(sed -n "${i}p" "$replicas")"
  mkdir -p "$work/n$i/store" "$work/n$i/replay"
  "$queuenode" --enable --chain-rpc "$chain" --listen "127.0.0.1:$((port + i - 1))" \
    --store-dir "$work/n$i/store" --replay-dir "$work/n$i/replay" \
    --genesis-hex "$genesis" --provider-hex "$provider" \
    --bundle "$work/bundle.bin" >"$work/n$i.log" 2>&1 &
  pids[$((i - 1))]=$!
}
for i in 1 2 3; do
  start_node "$i"
done
for i in 1 2 3; do
  wait_until 60 1 "queue node $i admits the queue" grep -q "admitted queue $queue_id" "$work/n$i.log" \
    || fail "queue node $i did not admit the queue before the change: $(tail -3 "$work/n$i.log")"
done
log "before the change: all three nodes admit the queue"

# --- the owner changes its key ----------------------------------------------------------
failures=0
"$tenantctl" keys rotate --wallet "$old_seed" --new-keystore "$new_seed" --chain "$chain" --yes \
  >"$work/rotate.out" 2>&1 || fail "keys rotate did not finish: $(cat "$work/rotate.out")"
grep -q '^rotated: the account' "$work/rotate.out" || fail "keys rotate printed no rotation: $(cat "$work/rotate.out")"
"$tenantctl" keys rotate --wallet "$old_seed" --new-keystore "$new_seed" --chain "$chain" --yes \
  >"$work/rotate-again.out" 2>&1 || true
if grep -q 'already replaced' "$work/rotate-again.out" && ! grep -q '^rotated:' "$work/rotate-again.out"; then
  log "row 3 PASS: a rerun of keys rotate is answered: the account is already replaced"
else
  failures=$((failures + 1))
  log "row 3 FAIL: a rerun of keys rotate gave no answer: $(cat "$work/rotate-again.out")"
fi
log "the owner's key changed on chain"

# --- row 1: node 1 restarted after the change admits the old-key file ------------------------
kill "${pids[0]}" 2>/dev/null || true
wait "${pids[0]}" 2>/dev/null || true
# The restarted node writes a new log: the line the check waits for must come from this start, not the old one.
mv "$work/n1.log" "$work/n1-before-restart.log" 2>/dev/null || true
start_node 1
if wait_until 60 1 "queue node 1 admits the queue after the restart" grep -q "admitted queue $queue_id" "$work/n1.log"; then
  log "row 1 PASS: node 1, restarted after the change, admits the version-1 file signed by the old key"
else
  failures=$((failures + 1))
  log "row 1 FAIL: node 1 did not admit the queue after the restart: $(tail -4 "$work/n1.log")"
fi

# --- row 4: the replaced key cannot change the queue: a new queue signed by the old key is refused ---------------
# The chain holds the account's present key, which is the new one: a transaction signed by the old key is refused
# on chain, before the queue is registered. The queue's version does not move.
version_before="$("$tenantctl" queue version --chain "$chain" --owner-hex "$account" --queue-id-hex "$queue_id" 2>/dev/null || true)"
refused_nonce="$(head -c 32 /dev/urandom | xxd -p -c 64)"
refused_out="$work/refused-create.out"
if "$tenantctl" queue create --wallet "$old_seed" --chain "$chain" --nonce-hex "$refused_nonce" \
     --replicas-file "$replicas" --policy-file "$policy" >"$refused_out" 2>&1; then
  failures=$((failures + 1))
  log "row 4 FAIL: a queue created with the replaced key was accepted: $(cat "$refused_out")"
elif grep -q "the chain's present key for this identity is not the signer's" "$refused_out"; then
  sleep 6
  version_after="$("$tenantctl" queue version --chain "$chain" --owner-hex "$account" --queue-id-hex "$queue_id" 2>/dev/null || true)"
  if [[ "$version_before" == "$version_after" ]]; then
    log "row 4 PASS: the replaced key was refused on chain (the chain's present key is not the signer's); the queue's version did not move"
  else
    failures=$((failures + 1))
    log "row 4 FAIL: the queue's version moved after the refusal: $version_before -> $version_after"
  fi
else
  failures=$((failures + 1))
  log "row 4 FAIL: the refusal does not give the chain's reason: $(cat "$refused_out")"
fi

# --- row 2: a new node installed after the change admits the same file -----------------------
# Node 2 keeps running; node 3 is replaced by a new node with an empty store (a new install).
kill "${pids[2]}" 2>/dev/null || true
wait "${pids[2]}" 2>/dev/null || true
rm -rf "$work/n3"
mv "$work/n3.log" "$work/n3-before-install.log" 2>/dev/null || true
start_node 3
if wait_until 60 1 "the new queue node admits the queue" grep -q "admitted queue $queue_id" "$work/n3.log"; then
  log "row 2 PASS: a new node installed after the change admits the version-1 file"
else
  failures=$((failures + 1))
  log "row 2 FAIL: the new node did not admit the queue: $(tail -4 "$work/n3.log")"
fi

if (( failures > 0 )); then
  fail "suite 119: $failures row(s) failed"
fi
log "suite 119: all rows passed"
