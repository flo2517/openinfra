#!/usr/bin/env bash
# Suite 110: one queue on a live chain, five queuenode processes, one send, receive and ack, then one node
# stopped and started again (ADR-060 Amendment 5, ADR-084 rule 6, W=3 of R=5).
#
# What is real: the chain (QueueRegistry pallet), five bonded providers and their replica certificates
# (as suite 103), the queue's create and setup on the chain, five queuenode processes that admit the queue
# from the finalized chain, and the tenant's send, receive and ack over the replicas.
#
# Receive and ack run ONLY from this machine: every replica is on loopback, plain TCP. The tenant path has no
# TLS yet, so a replica on another machine is refused by design. Receive and ack from another machine are not
# tested here (see the design page on receive and ack over TLS, audit-341/designs).
#
# Rows reported in order: chain, providers, queue, admission, send, receive, ack, one node down, send with it
# down, node back and caught up. On failure every node's log is printed.
#
# Skips cleanly (exit 0, a SKIPPED line) when the chain has no QueueRegistry pallet.
# Needs a chain node at SUBSTRATE_RPC_URL (default http://127.0.0.1:9944).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
pallet_hex="$(printf QueueRegistry | xxd -p)"
metadata="$(curl -fsS -m 20 -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"state_getMetadata","params":[]}' "$chain")" \
  || fail "no chain answers at $chain"
if ! grep -qi "$pallet_hex" <<<"$metadata"; then
  log "SKIPPED: the runtime at $chain has no QueueRegistry pallet"
  exit 0
fi

ensure_shared_binaries
log "building tenantctl, queuenode and agent-cli"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/queuenode" ./cmd/queuenode
tenantctl="$E2E_BIN_DIR/tenantctl"
queuenode="$E2E_BIN_DIR/queuenode"

work="$(mktemp -d)"
replicas=5
pids=()
row() { log "ROW $1: $2"; }
node_log() { echo "--- node $1 log"; cat "$work/replica-$1/node.log" 2>/dev/null || true; }
on_exit() {
  local status=$?
  if [[ $status -ne 0 ]]; then
    for i in $(seq 1 "$replicas"); do node_log "$i"; done
  fi
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  exit $status
}
trap on_exit EXIT

genesis="$(node_genesis_hash)"
[[ "$genesis" =~ ^0x[0-9a-f]{64}$ ]] || fail "no genesis hash from $chain"
genesis_hex="${genesis#0x}"
not_after=$(( $(date +%s) + 3600 ))

# Row: providers. Five bonded providers, each with its node key and its replica certificate (as suite 103).
for i in $(seq 1 "$replicas"); do
  dir="$work/provider-$i"; mkdir -p "$dir"
  (cd "$dir" && "$E2E_BIN_DIR/agent-cli" init --chain-mode off >/dev/null) || fail "agent init for provider $i failed"
  prepare_agent_for_bonded_join "$dir" "e2e-queue110-$i" || fail "provider $i could not be bonded and registered"
  account="$(cd "$dir" && "$E2E_BIN_DIR/agent-cli" account)" || fail "agent-cli account failed for provider $i"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "provider $i: account is not 64 hex: '$account'"
  echo "$account" >"$dir/account"
  rdir="$work/replica-$i"
  node_out="$("$queuenode" init-replica --store-dir "$rdir/store" --state-dir "$rdir/state")" \
    || fail "queuenode init-replica failed for replica $i"
  node_key="$(sed -n 's/^node key: //p' <<<"$node_out")"
  [[ "$node_key" =~ ^[0-9a-f]{64}$ ]] || fail "replica $i: no node key printed"
  echo "$node_key" >"$rdir/node_key"
  (cd "$dir" && "$E2E_BIN_DIR/agent-cli" replica-certificate \
      --genesis-hex "$genesis_hex" --account-hex "$account" --node-key-hex "$node_key" \
      --not-after "$not_after" --out "$rdir/certificate.json") >/dev/null \
    || fail "agent-cli replica-certificate failed for provider $i"
done
row providers "PASS: five providers bonded, five replica certificates written"

# Row: queue. The tenant wallet is funded, then the queue is created on the chain and set up for the nodes.
tenant_seed="$work/tenant.key"
(umask 077 && head -c 32 /dev/urandom >"$tenant_seed")
owner="$("$tenantctl" account --wallet "$tenant_seed")" || fail "tenantctl account failed"
[[ "$owner" =~ ^[0-9a-f]{64}$ ]] || fail "tenantctl account did not print 64 hex: '$owner'"
producer_info="$("$tenantctl" account public-key --wallet "$tenant_seed")"
producer_pub_hex="$(sed -n 's/^composite_public_key: //p' <<<"$producer_info")"
producer_short="$(sed -n 's/^producer_id: //p' <<<"$producer_info")"
[[ "$producer_pub_hex" =~ ^[0-9a-f]+$ ]] || fail "the producer's composite public key was not printed by account public-key"
fund_out="$(SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$owner:tenant-110" 2>&1)" \
  || fail "the tenant account could not be funded: $fund_out"
# Consumer keys, and the producer's composite public key (printed by account public-key).
producer_pub="$work/producer.pub"
echo "$producer_pub_hex" >"$producer_pub"
consumer_key="$work/consumer.pub"
consumer_private="$work/consumer.key"
"$tenantctl" queue consumer-key --out "$consumer_private" >"$consumer_key" \
  || fail "tenantctl queue consumer-key failed"
[[ -s "$consumer_key" ]] || fail "the consumer key was not printed"

python3 - "$work" "$replicas" <<'PY'
import json, sys
work, n = sys.argv[1], int(sys.argv[2])
lines = []
for i in range(1, n + 1):
    provider = open(f"{work}/provider-{i}/account").read().strip()
    cert = json.load(open(f"{work}/replica-{i}/certificate.json"))
    lines.append({"provider": provider, "url": f"127.0.0.1:{9400 + i}", "lease_id": i, "certificate": cert})
json.dump({"replicas": lines}, open(f"{work}/replicas.json", "w"), indent=2)
ids = "\n".join(l["provider"] for l in lines) + "\n"
open(f"{work}/replica-ids.txt", "w").write(ids)
PY
{
  echo "owner=$owner"
  echo "producer=$producer_pub_hex"
  echo "consumer=$owner"
  echo "replication_factor=5"
  echo "write_quorum=3"
  echo "retention_days=7"
  echo "max_receives=3"
  echo "max_bytes=2097152"
} >"$work/policy.txt"
nonce="$(head -c 32 /dev/urandom | xxd -p -c 64)"
"$tenantctl" queue create --wallet "$tenant_seed" --chain "$chain" --nonce-hex "$nonce" \
  --replicas-file "$work/replica-ids.txt" --policy-file "$work/policy.txt" >"$work/create.out" 2>&1 \
  || fail "queue create failed: $(cat "$work/create.out")"
# Setup reads the queue from the finalized chain, which takes a few blocks after create: retry until it is there.
setup_ok=""
for _ in $(seq 1 45); do
  if "$tenantctl" queue setup --wallet "$tenant_seed" --chain "$chain" --nonce-hex "$nonce" \
      --replicas-file "$work/replica-ids.txt" --policy-file "$work/policy.txt" --out "$work/bundle.json" \
      >"$work/setup.out" 2>&1; then setup_ok=yes; break; fi
  sleep 2
done
[[ -n "$setup_ok" ]] || fail "queue setup failed after the create was finalized: $(cat "$work/setup.out")"
queue_id="$(sed -n 's/^queue_id: //p' "$work/create.out" | head -1)"
[[ "$queue_id" =~ ^[0-9a-f]{64}$ ]] || fail "queue create did not print a 64-hex queue id: $(cat "$work/create.out")"
row queue "PASS: queue $queue_id created on the chain and its setup bundle written"

# Row: admission. Five queuenode processes, each on loopback with its own store, admit the queue from the chain.
for i in $(seq 1 "$replicas"); do
  d="$work/replica-$i"
  args=(--enable --chain-rpc "$chain" --listen "127.0.0.1:$((9400 + i))"
        --store-dir "$d/store" --state-dir "$d/state" --replay-dir "$d/replay"
        --genesis-hex "$genesis_hex" --provider-hex "$(cat "$work/provider-$i/account")"
        --bundle "$work/bundle.json" --node-key-file "$d/state/replica.ed25519" --certificate-file "$d/certificate.json")
  for j in $(seq 1 "$replicas"); do
    [[ $j -ne $i ]] && args+=(--repair-peer "$(cat "$work/provider-$j/account")=127.0.0.1:$((9400 + j))")
  done
  "$queuenode" "${args[@]}" >"$d/node.log" 2>&1 &
  pids[$i]=$!
done
for i in $(seq 1 "$replicas"); do
  wait_until 60 2 "replica $i admits the queue" grep -q "admitted queue" "$work/replica-$i/node.log" \
    || fail "replica $i did not admit the queue: $(tail -n 20 "$work/replica-$i/node.log")"
done
row admission "PASS: all five replicas admitted the queue from the finalized chain"

# Row: send. The tenant sends one message to the five replicas; it is confirmed at a write quorum (W=3) at least.
echo "hello from suite 110" >"$work/payload.txt"
send_out="$("$tenantctl" queue send --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" \
  --consumer-key-file "$consumer_key" --deadline-block 5000 --replicas-file "$work/replicas.json" \
  --bundle-file "$work/bundle.json" --chain "$chain" --payload-file "$work/payload.txt" --first-send 2>&1)" \
  || fail "send failed: $send_out"
grep -q "confirmed by 5 of 5" <<<"$send_out" || fail "send was not confirmed by all five replicas: $send_out"
row send "PASS: one send confirmed by 5 of 5"

# Row: receive and ack, from this machine only (loopback replicas).
recv_out="$("$tenantctl" queue receive --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
  --bundle "$work/bundle.json" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
  --queue-id-hex "$queue_id" --consumer-private-file "$consumer_private" --producer-pub-file "$producer_pub" 2>&1)" \
  || fail "receive failed: $recv_out"
seq="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["sequence"])' <<<"$recv_out")" \
  || fail "receive did not print a JSON sequence: $recv_out"
text="$(python3 -c 'import json,sys,base64; print(base64.b64decode(json.loads(sys.stdin.read())["plaintext_base64"]).decode())' <<<"$recv_out")" \
  || fail "receive did not print the payload: $recv_out"
[[ "$text" == "hello from suite 110" ]] || fail "receive returned '$text', not the sent payload"
row receive "PASS: sequence $seq came back opened with the sent payload"
ack_out="$("$tenantctl" queue ack --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
  --bundle "$work/bundle.json" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
  --queue-id-hex "$queue_id" --sequence "$seq" 2>&1)" \
  || fail "ack failed: $ack_out"
grep -q "acknowledged sequence $seq" <<<"$ack_out" || fail "ack did not confirm sequence $seq: $ack_out"
row ack "PASS: sequence $seq acknowledged"

# Row: one node down. Only a process this suite started is stopped, by its pid. The send still reaches W=3.
down=3
kill "${pids[$down]}" && wait "${pids[$down]}" 2>/dev/null || true
echo "second message from suite 110" >"$work/payload2.txt"
out2="$("$tenantctl" queue send --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" \
  --consumer-key-file "$consumer_key" --deadline-block 5000 --replicas-file "$work/replicas.json" \
  --bundle-file "$work/bundle.json" --chain "$chain" --payload-file "$work/payload2.txt" 2>&1)" \
  || fail "send with one node down failed: $out2"
grep -q "confirmed by 4 of 5" <<<"$out2" || grep -q "confirmed by 5 of 5" <<<"$out2" \
  || fail "send with one node down was not confirmed at the quorum: $out2"
row down "PASS: with node $down stopped the send was still confirmed: $(grep -o 'confirmed by [0-9] of 5' <<<"$out2")"

# Row: node back. It starts again on the same store, and catches up to the others before the final check.
d="$work/replica-$down"
args=(--enable --chain-rpc "$chain" --listen "127.0.0.1:$((9400 + down))"
      --store-dir "$d/store" --state-dir "$d/state" --replay-dir "$d/replay"
      --genesis-hex "$genesis_hex" --provider-hex "$(cat "$work/provider-$down/account")"
      --bundle "$work/bundle.json" --node-key-file "$d/state/replica.ed25519" --certificate-file "$d/certificate.json")
for j in $(seq 1 "$replicas"); do
  [[ $j -ne $down ]] && args+=(--repair-peer "$(cat "$work/provider-$j/account")=127.0.0.1:$((9400 + j))")
done
"$queuenode" "${args[@]}" >>"$d/node.log" 2>&1 &
pids[$down]=$!
caught=""
for _ in $(seq 1 45); do
  out3="$("$tenantctl" queue send --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" \
    --consumer-key-file "$consumer_key" --deadline-block 5000 --replicas-file "$work/replicas.json" \
    --bundle-file "$work/bundle.json" --chain "$chain" --payload-file "$work/payload2.txt" 2>&1 || true)"
  if grep -q "confirmed by 5 of 5" <<<"$out3"; then caught=yes; break; fi
  sleep 2
done
[[ -n "$caught" ]] || fail "node $down did not catch up and take a send at five of five: $out3"
row back "PASS: node $down restarted and took a send at 5 of 5"

log "PASS suite 110: one queue, five processes, one send, receive and ack, one node down and back"
