#!/usr/bin/env bash
# Suite 94: ADR-060 queues against a real chain (issue #351, queue registry ADR-073).
#
# UNVERIFIED on the full stack: written on a machine without Docker. The steps
# below were run by hand on a spec 36 chain with leases written into genesis
# (see the PR); the lease path here (a pull Agent, an offer, `tenantctl submit`)
# has not run yet. Its first real run is on GitHub, once the queue registry
# pallet is on main.
#
# Skips cleanly (exit 0, a SKIPPED line) when the chain's runtime has no
# QueueRegistry pallet. When the pallet is there, the suite:
#   1. registers a queue (the owner's policy names the producer and consumer),
#      signs the owner's setup bundle, and starts three queue nodes;
#   2. gets a lease through `tenantctl submit` with a pull Agent (suite 70's path);
#   3. sends, receives and acks a message;
#   4. receives a message without acking, then receives it again (a crash
#      before the ack must redeliver it);
#   5. receives a message without acking until its receives run out, and
#      checks it is dead-lettered;
#   6. refuses a receive on a lease the caller does not hold.
#
# Needs a chain node at SUBSTRATE_RPC_URL (default http://127.0.0.1:9944), the
# Compose stack for the pull Agent, and the dev funder for the tenant.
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

# The pallet name is in the SCALE-encoded metadata as hex.
pallet_hex="$(printf QueueRegistry | xxd -p)"
metadata="$(rpc state_getMetadata '[]')" || fail "no chain answers at $chain"
if ! grep -qi "$pallet_hex" <<<"$metadata"; then
  log "SKIPPED: the runtime at $chain has no QueueRegistry pallet (queue registry PR not merged)"
  exit 0
fi

ensure_shared_binaries
ensure_chainverify_tool
log "building tenantctl and queuenode"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/queuenode" ./cmd/queuenode
tenantctl="$E2E_BIN_DIR/tenantctl"
queuenode="$E2E_BIN_DIR/queuenode"

work="$(mktemp -d)"
pids=()
cleanup_queue_nodes() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  rm -rf "$work"
}
register_cleanup cleanup_queue_nodes

# --- the tenant and its keys (public halves from tenantctl) ----------------
tenant_seed="$work/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"
tenant_account="$("$tenantctl" account --wallet "$tenant_seed" 2>/dev/null)" \
  || fail "tenantctl account failed for the tenant wallet"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "tenantctl account printed '$tenant_account'"

fund_output="$(SUBSTRATE_RPC_URL="$chain" \
  "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite94-tenant" 2>&1)" \
  || fail "fund-dev-providers.sh failed for the tenant: $fund_output"

pk_out="$("$tenantctl" account public-key --wallet "$tenant_seed" 2>/dev/null)" \
  || fail "tenantctl account public-key failed"
producer_hex="$(sed -n 's/^composite_public_key: *//p' <<<"$pk_out")"
producer_id="$(sed -n 's/^producer_id: *//p' <<<"$pk_out")"
[[ "$producer_hex" =~ ^[0-9a-f]{3968}$ ]] || fail "could not read the tenant's composite public key"
[[ "$producer_id" =~ ^[0-9a-f]{64}$ ]] || fail "could not read the producer id"
printf '%s' "$producer_hex" >"$work/producer.hex"

"$tenantctl" queue consumer-key --out "$work/consumer.priv" >"$work/consumer.pub" 2>/dev/null \
  || fail "tenantctl queue consumer-key failed"
[[ -s "$work/consumer.pub" ]] || fail "consumer-key printed no public key"

genesis="$("$tenantctl" queue genesis --chain "$chain" 2>/dev/null)" \
  || fail "tenantctl queue genesis failed"
[[ "$genesis" =~ ^[0-9a-f]{64}$ ]] || fail "queue genesis printed '$genesis'"

# --- the pull Agent: its provider is the lease's provider (suite 70's path) -
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$work/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export for openinfra-dev failed"

mailbox_port=28094
( "$E2E_BIN_DIR/mailbox" --chain "$chain" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 ) \
  >"$work/mailbox.log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"

agent_dir="$(mktemp -d)"
agent_port=50194
provider_id="$(start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" "http://127.0.0.1:${mailbox_port}")" \
  || fail "pull agent failed to join/start"
agent_chain_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)" \
  || fail "could not derive the pull agent's chain account"
wait_until 180 5 "the pull agent's on-chain resource offer" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain" --account "$agent_chain_account" \
  || fail "the pull agent's on-chain resource offer never landed within 180s"

# --- the queue: three providers, one of them the pull Agent ------------------
replicas="$work/replicas.txt"
{
  echo "$provider_id"
  for i in 2 3; do
    head -c 32 /dev/urandom >"$work/prov$i.key"
    chmod 600 "$work/prov$i.key"
    "$tenantctl" account --wallet "$work/prov$i.key" 2>/dev/null
  done
} >"$replicas"

policy="$work/policy.txt"
printf 'owner=%s\nreplication_factor=3\nwrite_quorum=2\nretention_days=7\nmax_receives=3\nproducer=%s\nconsumer=%s\n' \
  "$tenant_account" "$producer_hex" "$tenant_account" >"$policy"
queue_id="$(head -c 32 /dev/urandom | xxd -p -c 64)"

"$tenantctl" queue create --wallet "$tenant_seed" --chain "$chain" --queue-id-hex "$queue_id" \
  --replicas-file "$replicas" --policy-file "$policy" >"$work/create.out" 2>&1 \
  || fail "queue create failed: $(cat "$work/create.out")"
wait_until 120 5 "the queue registration is final" \
  bash -c "grep -q 'submitted register' '$work/create.out'" \
  || fail "queue registration never confirmed"
"$tenantctl" queue setup --wallet "$tenant_seed" --queue-id-hex "$queue_id" \
  --replicas-file "$replicas" --policy-file "$policy" --version 1 \
  --out "$work/bundle.bin" >"$work/setup.out" 2>&1 || fail "queue setup failed: $(cat "$work/setup.out")"

port=7401
for i in 1 2 3; do
  mkdir -p "$work/n$i/store" "$work/n$i/replay"
  provider="$(sed -n "${i}p" "$replicas")"
  "$queuenode" --enable --chain-rpc "$chain" --listen "127.0.0.1:$((port + i - 1))" \
    --store-dir "$work/n$i/store" --replay-dir "$work/n$i/replay" \
    --genesis-hex "$genesis" --provider-hex "$provider" \
    --bundle "$work/bundle.bin" >"$work/n$i.log" 2>&1 &
  pids+=("$!")
done
queue_agent="127.0.0.1:$port"
for i in 1 2 3; do
  wait_until 60 1 "queue node $i admits the queue" grep -q "admitted queue $queue_id" "$work/n$i.log" \
    || fail "queue node $i did not admit the queue: $(tail -3 "$work/n$i.log")"
done
log "the queue is registered and admitted by all three nodes"

# --- the lease: suite 70's path (tenantctl submit, the pull Agent deploys) ----
workload_id="$(uuidgen)"
"$tenantctl" submit --wallet "$tenant_seed" --chain "$chain" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" --image "docker.io/library/busybox:1.36" \
  --workload-id "$workload_id" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --duration-blocks 20000 --wait-secs 120 >"$work/submit.out" 2>&1 \
  || fail "tenantctl submit failed: $(cat "$work/submit.out")"
lease="$(sed -n 's/^lease: *//p' "$work/submit.out" | head -1)"
[[ "$lease" =~ ^[0-9]+$ ]] || fail "tenantctl did not report a lease id"
log "lease $lease on the pull Agent"

# --- the messages --------------------------------------------------------------
common=(--wallet "$tenant_seed" --agent "$queue_agent" --genesis-hex "$genesis"
  --provider-hex "$provider_id" --lease-id "$lease" --queue-id-hex "$queue_id")
recv=("${common[@]}" --producer-hex "$producer_id" --queue-id "$queue_id"
  --consumer-private-file "$work/consumer.priv" --producer-pub-file "$work/producer.hex")
head_block() {
  curl -fsS -m 20 -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"chain_getHeader","params":[]}' "$chain" \
    | python3 -c 'import sys,json;print(int(json.load(sys.stdin)["result"]["number"],16))'
}
send() { # send <sequence-label> <payload>
  printf '%s' "$2" >"$work/payload-$1.txt"
  "$tenantctl" queue send "${common[@]}" ${3:-} --consumer-key-file "$work/consumer.pub" \
    --payload-file "$work/payload-$1.txt" --deadline-block "$(( $(head_block) + 800 ))" \
    >"$work/send-$1.out" 2>&1 || fail "send $1 failed: $(cat "$work/send-$1.out")"
}
b64() { printf '%s' "$1" | base64 -w0; }

# 3. send, receive, ack
send 1 "order #1" --first-send
got="$("$tenantctl" queue receive "${recv[@]}" 2>/dev/null)" || fail "receive 1 failed"
grep -q "$(b64 'order #1')" <<<"$got" || fail "receive 1 did not return the payload: $got"
"$tenantctl" queue ack "${common[@]}" --producer-hex "$producer_id" --queue-id "$queue_id" --sequence 1 \
  >"$work/ack1.out" 2>&1 || fail "ack 1 failed: $(cat "$work/ack1.out")"
log "send, receive and ack: ok"

# 4. crash and redelivery: receive without an ack, then receive again
send 2 "order #2"
first="$("$tenantctl" queue receive "${recv[@]}" 2>/dev/null)" || fail "receive 2 failed"
grep -q "$(b64 'order #2')" <<<"$first" || fail "receive 2 did not return the payload"
sleep 45
again="$("$tenantctl" queue receive "${recv[@]}" 2>/dev/null)" || fail "redelivery of 2 failed"
grep -q "$(b64 'order #2')" <<<"$again" || fail "message 2 was not redelivered after the crash: $again"
"$tenantctl" queue ack "${common[@]}" --producer-hex "$producer_id" --queue-id "$queue_id" --sequence 2 \
  >"$work/ack2.out" 2>&1 || fail "ack 2 failed: $(cat "$work/ack2.out")"
log "crash and redelivery: ok"

# 5. dead-letter: receive message 3 without an ack until its receives run out
send 3 "order #3"
for n in 1 2 3; do
  "$tenantctl" queue receive "${recv[@]}" >/dev/null 2>&1 || true
  sleep 40
done
"$tenantctl" queue receive "${recv[@]}" >/dev/null 2>&1 || true
dead="$("$tenantctl" queue dead-letters "${recv[@]}" 2>/dev/null)" || fail "dead-letters read failed"
grep -q "$(b64 'order #3')" <<<"$dead" || fail "message 3 is not dead-lettered: $dead"
log "dead-letter: ok"

# 6. refusal: a lease the caller does not hold
refused_lease=999999999
refused=(--wallet "$tenant_seed" --agent "$queue_agent" --genesis-hex "$genesis"
  --provider-hex "$provider_id" --lease-id "$refused_lease" --queue-id-hex "$queue_id"
  --producer-hex "$producer_id" --queue-id "$queue_id"
  --consumer-private-file "$work/consumer.priv" --producer-pub-file "$work/producer.hex")
if "$tenantctl" queue receive "${refused[@]}" >"$work/refused.out" 2>&1; then
  fail "a receive on lease $refused_lease was accepted"
fi
log "refusal of a lease the caller does not hold: ok"

log "PASS: queue registration, send, receive, ack, crash and redelivery, dead-letter and refusal (unverified on the full stack until it runs on GitHub)"
