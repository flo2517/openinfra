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
# Step A (this dispatch): five pull-mode Agents, each in its own zone, each running one tenant workload from the
# queue owner's wallet with a real lease (escrow funded). Those five real lease ids go into the replicas file,
# and one send must reach its write quorum. Each row prints PASS on its own, so a run says how far it got.
# On failure every node's log and each lease's state and provider are printed.
#
# Rows reported in order: chain, funds, providers, leases, queue, admission, send, receive, ack, one node down,
# send with it down, node back and caught up. On failure every node's log is printed.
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

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent
ensure_shared_binaries
ensure_chainverify_tool

# The delivery runtime must be the pair tenantctl encodes against (as suite 112).
tenant_spec_version="$(grep -oE 'SupportedSpecVersion\s*=\s*[0-9]+' "$repo_root/control-plane/pkg/tenantclient/runtime_version_generated.go" | grep -oE '[0-9]+')"
tenant_tx_version="$(grep -oE 'SupportedTransactionVersion\s*=\s*[0-9]+' "$repo_root/control-plane/pkg/tenantclient/runtime_version_generated.go" | grep -oE '[0-9]+')"
chain_version_json="$(curl -s -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"state_getRuntimeVersion","params":[]}' "$chain")"
chain_spec_version="$(grep -oE '"specVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+')"
chain_tx_version="$(grep -oE '"transactionVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+')"
if [[ "$chain_spec_version" != "$tenant_spec_version" || "$chain_tx_version" != "$tenant_tx_version" ]]; then
  fail "the chain's runtime version (spec=$chain_spec_version tx=$chain_tx_version) is not the pair tenantctl encodes against (spec=$tenant_spec_version tx=$tenant_tx_version)"
fi
log "runtime version gate passed (spec=$chain_spec_version tx=$chain_tx_version)"
log "building tenantctl, queuenode and agent-cli"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/queuenode" ./cmd/queuenode
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"
# A consumer key is sealed under a passphrase (tenantctl queue consumer-key): every
# command that opens one reads that passphrase as one line on stdin. Suite-only value.
consumer_pass="e2e-consumer-passphrase"
tenantctl_open() { printf '%s\n' "$consumer_pass" | "$tenantctl" "$@"; }
queuenode="$E2E_BIN_DIR/queuenode"

work="$(mktemp -d)"
replicas=5
# Processes this suite started. Two arrays, so the five node pids never overwrite the five Agent pids.
started_pids=()
node_pids=()
row() { log "ROW $1: $2"; }
node_log() { echo "--- node $1 log"; cat "$work/replica-$1/node.log" 2>/dev/null || true; }
# Registered with common.sh's run_cleanups before anything starts, so it runs on every exit, pass or fail.
# It stops only what this suite started (by pid); the shared cleanup list and its trap stay as they are.
stop_started() {
  local p
  for p in "${started_pids[@]:-}" "${node_pids[@]:-}"; do
    [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
  done
}
for i in $(seq 1 "$replicas"); do remember_work_log "$work/replica-$i/node.log"; done
# The work folder holds the test wallet's key: it is removed after the processes are stopped (cleanups run last-in first).
register_cleanup "rm -rf \"$work\""
register_cleanup "stop_started"

genesis="$(node_genesis_hash)"
[[ "$genesis" =~ ^0x[0-9a-f]{64}$ ]] || fail "no genesis hash from $chain"
genesis_hex="${genesis#0x}"
not_after=$(( $(date +%s) + 3600 ))

# Row: funds. The tenant (the queue owner) is funded; its lease escrows come from the same wallet.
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
row funds "PASS: the queue owner is funded: $owner"

# One mailbox serves all five Agents (as suite 99 and suite 112 do).
mailbox_port=$((28110 + ${OPENINFRA_PORT_OFFSET:-0}))
mailbox_log="$work/mailbox.log"
"$E2E_BIN_DIR/mailbox" --chain "$chain" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 \
  >"$mailbox_log" 2>&1 &
started_pids+=("$!")
mailbox_ready=0
for _ in $(seq 1 15); do
  if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${mailbox_port}/envelopes/1" | grep -qE '404|400'; then
    mailbox_ready=1; break
  fi
  sleep 1
done
[[ "$mailbox_ready" == "1" ]] || fail "the mailbox never answered (see $mailbox_log)"

# The chain spec of this dev chain, for the Agents (as suite 112).
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$work/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$peer_id" \
  || fail "chain spec export failed"

docker pull -q registry.k8s.io/pause:3.9 >/dev/null
image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"

# Row: providers. Five pull-mode Agents, each joined through the Control Plane in its own zone, each with its node
# key and replica certificate. The Agent's chain account is the provider's account.
declare -a zones=() accounts=() provider_ids=() leases=()
for i in $(seq 1 "$replicas"); do
  dir="$work/provider-$i"; mkdir -p "$dir"
  zones[$i]="e2e-110-$i-$(date +%s)-$RANDOM"
  provider_ids[$i]="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="${zones[$i]}" E2E_AGENT_ENROLL=1 \
    start_chain_mode_agent "$dir" "$((50190 + i))" "$chain_spec_path" "$dir/agent.pid" "pull" "http://127.0.0.1:${mailbox_port}")" \
    || fail "provider $i: the Agent did not join and start (see $dir/start.log)"
  started_pids+=("$(cat "$dir/agent.pid" 2>/dev/null || true)")
  wait_until 120 2 "provider $i's encryption key publication" \
    grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$dir/start.log" \
    || fail "provider $i never published its encryption key (see $dir/start.log)"
  account="$(cd "$dir" && "$E2E_BIN_DIR/agent-cli" account)" || fail "agent-cli account failed for provider $i"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "provider $i: account is not 64 hex: '$account'"
  accounts[$i]="$account"
  echo "$account" >"$dir/account"
  wait_until_reporting 180 5 "provider $i's on-chain resource offer in ${zones[$i]}" --fatal 3 -- \
    "$E2E_BIN_DIR/chainverify" offer --rpc "$chain" --account "$account" \
    || fail "provider $i: the on-chain resource offer never landed (account $account)"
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
row providers "PASS: five pull-mode Agents joined, each in its own zone, with its offer on chain and its replica certificate written"

# Row: leases. One tiny workload per zone, from the owner's wallet, with its escrow funded. The lease id printed by
# submit is the lease the replicas file names. Each lease must be on its own provider and be running there.
# workload_active_on <provider id> <workload id>: true when the Agent's heartbeat lists the workload as using capacity.
# A function, not a bash -c string: agent_active_workloads exists only in this shell (as suite 112's runs_on_agent).
workload_active_on() {
  agent_active_workloads "$1" 2>/dev/null | grep -qxF "$2"
}

# diagnose_inactive <provider index> <workload id>: what the Agent logged, what Docker holds, and what the heartbeat
# payload lists. Prints no secrets: only log lines that name the workload or a warning or an error, and counts.
diagnose_inactive() {
  local i="$1" wid="$2" dir="$work/provider-$1"
  echo "--- provider $i start.log (lines about $wid, warnings, errors, and the last 30 lines)"
  { grep -aE "$wid|WARN|ERROR|warn|error" "$dir/start.log" 2>/dev/null | tail -n 60; tail -n 30 "$dir/start.log" 2>/dev/null; } || true
  echo "--- provider $i containers named for $wid (with exit state)"
  docker ps -a --filter "name=openinfra-$wid" --format '{{.Names}} | {{.Status}}' 2>/dev/null || true
  echo "--- provider $i heartbeat payload: bytes, and how often the workload id appears in it"
  local payload
  payload="$(redis_exec --raw HGET "openinfra:heartbeat:${provider_ids[$i]}" payload 2>/dev/null | head -c -1 || true)"
  echo "payload bytes: ${#payload}"
  echo "workload id occurrences: $(printf '%s' "$payload" | grep -ac "$wid" || true)"
  echo "active workloads read by agent-active: $(agent_active_workloads "${provider_ids[$i]}" 2>&1 | tr '\n' ' ' || true)"
}

submit_lease() { # provider index, workload id, output file
  local i="$1" wid="$2" out="$3"
  # Each escrow reserves its max charge from the tenant, so the tenant is funded for this lease first (as suite 112 does).
  SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$owner:tenant-110-lease-$i" >/dev/null \
    || fail "could not fund the tenant for lease $i"
  "$tenantctl" submit --wallet "$tenant_seed" --chain "$chain" --mailboxes "http://127.0.0.1:${mailbox_port}" \
    --image "$image_ref" --workload-id "$wid" --cpu-millicores 250 --ram-mb 64 --storage-gb 1 \
    --zone "${zones[$i]}" --duration-blocks 20000 --wait-secs 120 >"$out" 2>&1 \
    || { cat "$out" >&2; fail "lease submission for provider $i failed"; }
  leases[$i]="$(sed -n 's/^lease: *//p' "$out" | head -1)"
  [[ "${leases[$i]}" =~ ^[0-9]+$ ]] || { cat "$out" >&2; fail "provider $i: no lease id printed"; }
  grep -qE "^provider: *${accounts[$i]}\$" "$out" && grep -q "delivery:.*HTTP 200" "$out" \
    || { cat "$out" >&2; fail "provider $i: the lease ${leases[$i]} is not on its Agent, or its spec was not delivered"; }
  "$tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain" --lease "${leases[$i]}" --provider "${accounts[$i]}" \
    --max-charge 600 --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores 250 --ram-mb 64 --storage-gb 1 --network-mb-per-second 0 --yes >"$out.escrow" 2>&1 \
    || { cat "$out.escrow" >&2; fail "provider $i: the escrow of lease ${leases[$i]} could not be funded"; }
  echo "${leases[$i]}" >"$work/provider-$i/lease"
}
for i in $(seq 1 "$replicas"); do
  wid="$(uuidgen)"
  submit_lease "$i" "$wid" "$work/submit-$i.out"
  dir="$work/provider-$i"
  wait_until 240 3 "provider $i: workload $wid deployed from its sealed spec" \
    bash -c "grep 'pull-path deploy succeeded from a verified tenant-signed spec' '$dir/start.log' | grep -qF '$wid'" \
    || fail "provider $i: workload $wid did not deploy (lease ${leases[$i]}, provider ${accounts[$i]}; see $dir/start.log)"
  if ! wait_until 120 3 "provider $i: workload $wid active on its Agent" \
      workload_active_on "${provider_ids[$i]}" "$wid"; then
    diagnose_inactive "$i" "$wid"
    fail "provider $i: workload $wid is not active on its Agent (lease ${leases[$i]})"
  fi
done
for i in $(seq 1 "$replicas"); do
  printf 'provider %s zone %s lease %s\n' "${accounts[$i]}" "${zones[$i]}" "${leases[$i]}"
done
row leases "PASS: five leases, one per provider, each active on its own Agent, escrow funded"

# Row: queue. The tenant wallet is funded, then the queue is created on the chain and set up for the nodes.
# Consumer keys, and the producer's composite public key (printed by account public-key).
producer_pub="$work/producer.pub"
echo "$producer_pub_hex" >"$producer_pub"
consumer_key="$work/consumer.pub"
consumer_private="$work/consumer.key"
printf '%s\n%s\n' "$consumer_pass" "$consumer_pass" | "$tenantctl" queue consumer-key --out "$consumer_private" >"$consumer_key" \
  || fail "tenantctl queue consumer-key failed"
[[ -s "$consumer_key" ]] || fail "the consumer key was not printed"

python3 - "$work" "$replicas" <<'PY'
import json, sys
work, n = sys.argv[1], int(sys.argv[2])
lines = []
for i in range(1, n + 1):
    provider = open(f"{work}/provider-{i}/account").read().strip()
    cert = json.load(open(f"{work}/replica-{i}/certificate.json"))
    lease = int(open(f"{work}/provider-{i}/lease").read().strip())
    lines.append({"provider": provider, "url": f"127.0.0.1:{9400 + i}", "lease_id": lease, "certificate": cert})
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
  node_pids[$i]=$!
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
recv_out="$(tenantctl_open queue receive --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
  --bundle "$work/bundle.json" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
  --queue-id-hex "$queue_id" --consumer-private-file "$consumer_private" --producer-pub-file "$producer_pub" 2>"$work/receive.err")" \
  || fail "receive failed: $recv_out $(grep -v 'plaintext seed' "$work/receive.err" || true)"
seq="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["sequence"])' <<<"$recv_out")" \
  || fail "receive did not print a JSON sequence: $recv_out $(grep -v 'plaintext seed' "$work/receive.err" || true)"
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
kill "${node_pids[$down]}" && wait "${node_pids[$down]}" 2>/dev/null || true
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
node_pids[$down]=$!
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

# Rotation rows (ADR-049 Amendment 6). Each row reports PASS or FAIL and the suite goes on. A failing row prints the
# command's exit code, stdout and stderr; nothing is hidden with `|| true`.
# What the rows expect: a reader drains what is waiting with the old key before the rotation (the new key has no
# read record, so it cannot read what is still waiting); a rotated-in key is not yet in the queue's policy, so its
# send is refused by the nodes; the old key is refused after the rotation; the old key's rerun reports already
# replaced. The new keystores are raw 32-byte seeds, so no passphrase is needed.
rows_failed=""
report() { # report <ok|fail> <row> <text>
  if [[ "$1" == ok ]]; then row "$2" "PASS: $3"; else row "$2" "FAIL: $3"; rows_failed="$rows_failed $2"; fi
}
runc() { # runc <tag> <command...>: runs it and keeps its exit code, stdout and stderr. A failing command does not stop
  # the suite here (set -e would end it with no ROW line): the row reads the exit code and reports it.
  local tag="$1" rc=0; shift
  "$@" >"$work/$tag.out" 2>"$work/$tag.err" || rc=$?
  echo "$rc" >"$work/$tag.rc"
}
shown() { # shown <tag>: the exit code, stdout and stderr of a runc
  printf 'exit=%s stdout=[%s] stderr=[%s]' "$(cat "$work/$1.rc")" "$(cat "$work/$1.out")" "$(cat "$work/$1.err")"
}
# Rows for readers (ADR-060 Amendment 9): reader B joins a queue in use, skips the entries sealed to others, and reads its
# own; reader A skips B's message and reads its own; B is removed and is refused by name. Every node restarts one at a time
# with the new bundle, and a send is confirmed at a write quorum during each restart.
BUNDLE_CUR="$work/bundle.json"
restart_node() { # index bundle
  local j="$1" b="$2" d="$work/replica-$1"
  kill "${node_pids[$j]}" 2>/dev/null && wait "${node_pids[$j]}" 2>/dev/null || true
  local a=(--enable --chain-rpc "$chain" --listen "127.0.0.1:$((9400 + j))"
    --store-dir "$d/store" --state-dir "$d/state" --replay-dir "$d/replay"
    --genesis-hex "$genesis_hex" --provider-hex "$(cat "$work/provider-$j/account")"
    --bundle "$b" --node-key-file "$d/state/replica.ed25519" --certificate-file "$d/certificate.json")
  for k in $(seq 1 "$replicas"); do
    [[ $k -ne $j ]] && a+=(--repair-peer "$(cat "$work/provider-$k/account")=127.0.0.1:$((9400 + k))")
  done
  "$queuenode" "${a[@]}" >>"$d/node.log" 2>&1 &
  node_pids[$j]=$!
}
probe_send() { # bundle payload-file [--first-send]: a message to a key no reader holds, so the rolling restart has a send to confirm
  "$tenantctl" queue send --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" \
    --consumer-key-file "$probe_pub" --deadline-block 5000 --replicas-file "$work/replicas.json" \
    --bundle-file "$1" --chain "$chain" --payload-file "$2" ${3:+"$3"} 2>&1
}
roll_nodes() { # bundle: restart each node in turn; the queue must confirm a send at 3 of 5 or more during each restart
  local b="$1" j n out ok firstflag="--first-send"
  # Right after the list change, a send without --first-send is refused by name: the new version takes its pins only with
  # the explicit --first-send. Nothing is sent by that refusal.
  out="$(probe_send "$b" "$work/probe.txt" || true)"
  grep -q -- "--first-send" <<<"$out" || fail "a send right after the list change without --first-send was not refused by name: $out"
  if grep -Eq "confirmed by" <<<"$out"; then fail "a send without --first-send was confirmed after the list change: $out"; fi
  # The send with --first-send takes the pins; later sends need none.
  for j in $(seq 1 "$replicas"); do
    restart_node "$j" "$b"
    ok=""
    for n in $(seq 1 30); do
      out="$(probe_send "$b" "$work/probe.txt" "$firstflag" || true)"
      if grep -Eq "confirmed by [3-5] of 5" <<<"$out"; then ok=yes; firstflag=""; break; fi
      sleep 2
    done
    [[ -n "$ok" ]] || fail "during the restart of node $j no send was confirmed at 3 of 5: $out"
  done
  # After the roll a normal send, with no flag, is confirmed.
  out="$(probe_send "$b" "$work/probe.txt" || true)"
  grep -Eq "confirmed by [3-5] of 5" <<<"$out" || fail "a normal send after the roll was not confirmed: $out"
}
drain_as() { # label wallet private-file expected-text: read until the expected text opens, skipping entries not sealed to this reader
  local label="$1" wallet="$2" priv="$3" want="$4" i out text seq hash
  local skipped=0
  for i in $(seq 1 80); do
    out="$(tenantctl_open queue receive --wallet "$wallet" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
      --bundle "$BUNDLE_CUR" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
      --queue-id-hex "$queue_id" --consumer-private-file "$priv" --producer-pub-file "$producer_pub" 2>"$work/$label.err" || true)"
    if grep -q '"sequence"' <<<"$out"; then
      text="$(python3 -c 'import json,sys,base64; print(base64.b64decode(json.loads(sys.stdin.read())["plaintext_base64"]).decode())' <<<"$out")"
      if [[ "$text" == "$want" ]]; then
        echo "$label skipped $skipped entries and opened its message"
        return 0
      fi
      # An earlier message of this reader's own: it is read and acknowledged in order, as an ordinary reader does.
      "$tenantctl" queue ack --wallet "$wallet" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
        --bundle "$BUNDLE_CUR" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
        --queue-id-hex "$queue_id" --sequence "$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["sequence"])' <<<"$out")" \
        >"$work/$label-ack.out" 2>&1 || fail "$label ack of its own earlier message failed: $(cat "$work/$label-ack.out")"
      continue
    fi
    seq="$(sed -n 's/.*--skip-unopened --sequence \([0-9]*\) --entry-hash \([0-9a-f]*\).*/\1/p' "$work/$label.err" | tail -1)"
    hash="$(sed -n 's/.*--skip-unopened --sequence \([0-9]*\) --entry-hash \([0-9a-f]*\).*/\2/p' "$work/$label.err" | tail -1)"
    [[ -n "$seq" && -n "$hash" ]] || fail "$label: receive neither opened nor named an unopened entry: $(cat "$work/$label.err")"
    tenantctl_open queue ack --wallet "$wallet" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
      --bundle "$BUNDLE_CUR" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
      --queue-id-hex "$queue_id" --sequence "$seq" --entry-hash "$hash" --skip-unopened \
      --consumer-private-file "$priv" --producer-pub-file "$producer_pub" >"$work/$label-skip.out" 2>&1 \
      || fail "$label skip of sequence $seq failed: $(cat "$work/$label-skip.out")"
    grep -q "skipped sequence $seq" "$work/$label-skip.out" || fail "$label skip of $seq did not confirm: $(cat "$work/$label-skip.out")"
    skipped=$((skipped + 1))
  done
  fail "$label did not reach its message in 80 receives"
}

# Setup: reader B and a probe key that no reader holds.
head -c 32 /dev/urandom >"$work/readerb.key" && chmod 600 "$work/readerb.key"
printf '%s\n%s\n' "$consumer_pass" "$consumer_pass" | "$tenantctl" queue consumer-key --out "$work/readerb-private.key" >"$work/readerb.pub" || fail "reader B consumer key failed"
printf '%s\n%s\n' "$consumer_pass" "$consumer_pass" | "$tenantctl" queue consumer-key --out "$work/probe-private.key" >"$work/probe.pub" || fail "probe consumer key failed"
probe_pub="$work/probe.pub"
readerb_account="$("$tenantctl" account --wallet "$work/readerb.key")" || fail "reader B account failed"
[[ "$readerb_account" =~ ^[0-9a-f]{64}$ ]] || fail "reader B account is not 64 hex: '$readerb_account'"
echo "reader B joins the queue" >"$work/probe.txt"
echo "hello from reader B" >"$work/payload-b.txt"
echo "reader A's own message after B's" >"$work/payload-a.txt"
echo "reader A after B's removal" >"$work/payload-after.txt"

# Row: add reader B with the new command, sign, and roll every node onto the new bundle.
if "$tenantctl" queue readers --wallet "$tenant_seed" --chain "$chain" --bundle "$work/bundle.json" \
     --add "$readerb_account" --yes --out "$work/bundle-b.json" >"$work/readers-add.out" 2>&1 && [[ -s "$work/bundle-b.json" ]]; then
  report ok readers-add "reader B added with 'queue readers', a new bundle version written"
else
  report fail readers-add "$(shown readers-add)"
  fail "readers add failed: $(cat "$work/readers-add.out")"
fi
roll_nodes "$work/bundle-b.json"
report ok roll-add "every node restarted in turn on the new bundle, and a send was confirmed at 3 of 5 or more during each restart"

# B's message (sealed to B's key) goes after the earlier messages and the probes; A's own message follows it.
BUNDLE_CUR="$work/bundle-b.json"
out="$("$tenantctl" queue send --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" \
  --consumer-key-file "$work/readerb.pub" --deadline-block 5000 --replicas-file "$work/replicas.json" \
  --bundle-file "$work/bundle-b.json" --chain "$chain" --payload-file "$work/payload-b.txt" 2>&1)" \
  || fail "send to reader B failed: $out"
grep -Eq "confirmed by [3-5] of 5" <<<"$out" || fail "send to reader B was not confirmed at the quorum: $out"
out="$("$tenantctl" queue send --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" \
  --consumer-key-file "$consumer_key" --deadline-block 5000 --replicas-file "$work/replicas.json" \
  --bundle-file "$work/bundle-b.json" --chain "$chain" --payload-file "$work/payload-a.txt" 2>&1)" \
  || fail "send to reader A failed: $out"
grep -Eq "confirmed by [3-5] of 5" <<<"$out" || fail "send to reader A was not confirmed at the quorum: $out"

# Row: B joins a queue in use. Its first message is one it cannot open: it skips that, and keeps skipping until its own.
b_text="$(drain_as readerb "$work/readerb.key" "$work/readerb-private.key" "hello from reader B" 2>&1)" \
  || fail "reader B could not reach its message: $b_text"
report ok reader-b "$b_text"

# Row: A skips B's message and goes on to its own (sealed to A's key, sent after B's).
a_text="$(drain_as reader-a "$tenant_seed" "$consumer_private" "reader A's own message after B's" 2>&1)" \
  || fail "reader A could not reach its message: $a_text"
report ok reader-a "$a_text"

# Row: remove B with the command and roll every node onto the new bundle, with sends still confirmed during the restarts.
if "$tenantctl" queue readers --wallet "$tenant_seed" --chain "$chain" --bundle "$work/bundle-b.json" \
     --remove "$readerb_account" --yes --out "$work/bundle-c.json" >"$work/readers-remove.out" 2>&1 && [[ -s "$work/bundle-c.json" ]]; then
  report ok readers-remove "reader B removed with 'queue readers', a new bundle version written"
else
  report fail readers-remove "$(shown readers-remove)"
  fail "readers remove failed: $(cat "$work/readers-remove.out")"
fi
roll_nodes "$work/bundle-c.json"
BUNDLE_CUR="$work/bundle-c.json"
out="$("$tenantctl" queue send --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" \
  --consumer-key-file "$work/readerb.pub" --deadline-block 5000 --replicas-file "$work/replicas.json" \
  --bundle-file "$work/bundle-c.json" --chain "$chain" --payload-file "$work/payload-b.txt" 2>&1)" || true
grep -Eq "confirmed by [3-5] of 5" <<<"$out" || fail "send to removed reader B's key was not confirmed at the quorum: $out"
if tenantctl_open queue receive --wallet "$work/readerb.key" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
     --bundle "$work/bundle-c.json" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
     --queue-id-hex "$queue_id" --consumer-private-file "$work/readerb-private.key" --producer-pub-file "$producer_pub" \
     >"$work/refused-b.out" 2>"$work/refused-b.err"; then
  fail "removed reader B still received a message"
fi
if grep -q "caller is not a listed consumer of this queue" "$work/refused-b.out" "$work/refused-b.err"; then
  report ok reader-b-removed "removed reader B is refused by the nodes: caller is not a listed consumer of this queue"
else
  report fail reader-b-removed "removed reader B was refused, but not by name: $(cat "$work/refused-b.err")"
fi
out="$("$tenantctl" queue send --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" \
  --consumer-key-file "$consumer_key" --deadline-block 5000 --replicas-file "$work/replicas.json" \
  --bundle-file "$work/bundle-c.json" --chain "$chain" --payload-file "$work/payload-after.txt" 2>&1)" || true
grep -Eq "confirmed by [3-5] of 5" <<<"$out" || fail "send to reader A after the removal was not confirmed: $out"
a_text="$(drain_as reader-a-after "$tenant_seed" "$consumer_private" "reader A after B's removal" 2>&1)" \
  || fail "reader A could not reach its message after B's removal: $a_text"
report ok reader-a-after "$a_text"
cp "$work/bundle-c.json" "$work/bundle.json"
rotate_key() { # rotate_key <tag> <from wallet> <to keystore> [extra flags]
  local tag="$1" from="$2" to="$3"; shift 3
  runc "$tag" "$tenantctl" keys rotate --wallet "$from" --new-keystore "$to" --chain "$chain" --genesis "$genesis_hex" --yes "$@"
}
head -c 32 /dev/urandom >"$work/tenant2.key"
head -c 32 /dev/urandom >"$work/tenant3.key"
chmod 600 "$work/tenant2.key" "$work/tenant3.key"

# Row: the reader drains what is waiting with the old key, and acknowledges each entry, before the rotation.
drained=0
for i in 1 2 3 4 5; do
  runc "drain-recv-$i" tenantctl_open queue receive --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
    --bundle "$work/bundle.json" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
    --queue-id-hex "$queue_id" --consumer-private-file "$consumer_private" --producer-pub-file "$producer_pub"
  seq_d="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["sequence"])' <"$work/drain-recv-$i.out" 2>/dev/null || true)"
  [[ -n "$seq_d" ]] || break
  runc "drain-ack-$i" "$tenantctl" queue ack --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
    --bundle "$work/bundle.json" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
    --queue-id-hex "$queue_id" --sequence "$seq_d"
  if grep -q "acknowledged sequence $seq_d" "$work/drain-ack-$i.out" && [[ "$(cat "$work/drain-ack-$i.rc")" == 0 ]]; then
    drained=$((drained + 1))
  else
    report fail drain "ack of sequence $seq_d with the old key failed: $(shown "drain-ack-$i")"; break
  fi
done
if [[ "$drained" -ge 1 ]]; then report ok drain "the old key read and acknowledged $drained entr(y/ies) before the rotation"; else report fail drain "nothing was read before the rotation: $(shown drain-recv-1)"; fi

# Row: the next message is sent before the rotation, so it is waiting for the reader after it.
echo "third message from suite 110" >"$work/payload3.txt"
runc next-send "$tenantctl" queue send --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" \
  --consumer-key-file "$consumer_key" --deadline-block 5000 --replicas-file "$work/replicas.json" \
  --bundle-file "$work/bundle.json" --chain "$chain" --payload-file "$work/payload3.txt"
if grep -q "confirmed by 5 of 5\|confirmed by 4 of 5" "$work/next-send.out" "$work/next-send.err"; then report ok next-sent "the next message was stored before the rotation"; else report fail next-sent "$(shown next-send)"; fi

rotate_key rot1 "$tenant_seed" "$work/tenant2.key"
if grep -q "^rotated:" "$work/rot1.out"; then report ok rotate1 "the tenant rotated its key once"; else report fail rotate1 "first rotation did not finalize: $(shown rot1)"; fi

# Row: the reader's record moves with the rotation (QG231), so the new key reads the NEXT message, opened, and acks it.
runc new-recv tenantctl_open queue receive --wallet "$work/tenant2.key" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
  --bundle "$work/bundle.json" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
  --queue-id-hex "$queue_id" --consumer-private-file "$consumer_private" --producer-pub-file "$producer_pub"
new_text="$(python3 -c 'import json,sys,base64; print(base64.b64decode(json.loads(sys.stdin.read())["plaintext_base64"]).decode())' <"$work/new-recv.out" 2>/dev/null || true)"
new_seq="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["sequence"])' <"$work/new-recv.out" 2>/dev/null || true)"
if [[ "$new_text" == "third message from suite 110" && -n "$new_seq" ]]; then report ok new-key-reads-next "the rotated-in key reads the next message (sequence $new_seq) opened with the sent payload"; else report fail new-key-reads-next "$(shown new-recv)"; fi
if [[ -n "$new_seq" ]]; then
  runc new-ack "$tenantctl" queue ack --wallet "$work/tenant2.key" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
    --bundle "$work/bundle.json" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
    --queue-id-hex "$queue_id" --sequence "$new_seq"
  if grep -q "acknowledged sequence $new_seq" "$work/new-ack.out"; then report ok new-key-acks "the rotated-in key acknowledges sequence $new_seq"; else report fail new-key-acks "$(shown new-ack)"; fi
fi

# Row: the old wallet file, after the rotation, is refused by the nodes (their check is under the key in force).
runc old-recv tenantctl_open queue receive --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --producer-hex "$producer_short" \
  --bundle "$work/bundle.json" --chain-rpc "$chain" --replicas-file "$work/replicas.json" \
  --queue-id-hex "$queue_id" --consumer-private-file "$consumer_private" --producer-pub-file "$producer_pub"
if [[ "$(cat "$work/old-recv.rc")" != 0 ]] && ! grep -q '"sequence"' "$work/old-recv.out"; then report ok old-key-no-read "the old wallet reads nothing after the rotation: $(shown old-recv)"; else report fail old-key-no-read "the old wallet read after the rotation: $(shown old-recv)"; fi

# Row: the rotated-in key is a new producer of the same account, so its first send passes --first-send. The queue's
# policy does not list it yet, so the nodes refuse it: "0 valid signed confirmations", and nothing is stored.
runc new-send "$tenantctl" queue send --wallet "$work/tenant2.key" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" --first-send \
  --consumer-key-file "$consumer_key" --deadline-block 5000 --replicas-file "$work/replicas.json" \
  --bundle-file "$work/bundle.json" --chain "$chain" --payload-file "$work/payload.txt"
if grep -q "0 valid signed confirmations" "$work/new-send.out" "$work/new-send.err" && grep -q "producer is not listed for this queue" "$work/new-send.out" "$work/new-send.err"; then report ok rotated-key-refused "the rotated-in key's send is refused by the nodes: producer not listed, nothing stored"; else report fail rotated-key-refused "$(shown new-send)"; fi

# Row: the old key's send is refused by the nodes: not the key in force, nothing stored.
runc old-send "$tenantctl" queue send --wallet "$tenant_seed" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" \
  --consumer-key-file "$consumer_key" --deadline-block 5000 --replicas-file "$work/replicas.json" \
  --bundle-file "$work/bundle.json" --chain "$chain" --payload-file "$work/payload.txt"
if grep -q "0 valid signed confirmations" "$work/old-send.out" "$work/old-send.err" && grep -q "not the key in force for this account" "$work/old-send.out" "$work/old-send.err"; then report ok old-key-refused "the old key's send is refused: not the key in force, nothing stored"; else report fail old-key-refused "$(shown old-send)"; fi

# Row: a rerun of rotation one with the old key reports already replaced and sends nothing.
rotate_key rerun1 "$tenant_seed" "$work/tenant2.key"
if grep -q "already replaced" "$work/rerun1.out"; then report ok rerun-one "a rerun of rotation one reports already replaced"; else report fail rerun-one "$(shown rerun1)"; fi

# Row: rotation two, from the rotated-in key. Its refused send is still pending, so the rotation needs the override,
# which lifts the refusal and changes no file.
rotate_key rot2 "$work/tenant2.key" "$work/tenant3.key" --abandon-pending
if grep -q "^rotated:" "$work/rot2.out"; then report ok rotation-two "the second rotation finalized (with --abandon-pending over the refused send)"; else report fail rotation-two "$(shown rot2)"; fi
runc new2-send "$tenantctl" queue send --wallet "$work/tenant3.key" --genesis-hex "$genesis_hex" --queue-id-hex "$queue_id" --first-send \
  --consumer-key-file "$consumer_key" --deadline-block 5000 --replicas-file "$work/replicas.json" \
  --bundle-file "$work/bundle.json" --chain "$chain" --payload-file "$work/payload2.txt"
if grep -q "0 valid signed confirmations" "$work/new2-send.out" "$work/new2-send.err" && grep -q "producer is not listed for this queue" "$work/new2-send.out" "$work/new2-send.err"; then report ok rotation-two-key-refused "the third key's send is refused by the nodes: producer not listed, nothing stored"; else report fail rotation-two-key-refused "$(shown new2-send)"; fi

# Row: a rerun of rotation two from the second key reports already replaced and sends nothing.
rotate_key rerun2 "$work/tenant2.key" "$work/tenant3.key"
if grep -q "already replaced" "$work/rerun2.out"; then report ok rerun-two "a rerun of rotation two reports already replaced"; else report fail rerun-two "$(shown rerun2)"; fi

[[ -z "$rows_failed" ]] || fail "rotation rows failed:$rows_failed (see the ROW lines above)"
log "PASS suite 110: one queue, five processes, one send, receive and ack, one node down and back"
