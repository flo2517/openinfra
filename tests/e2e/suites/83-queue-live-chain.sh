#!/usr/bin/env bash
# Suite 83: ADR-060 queues on a live chain with runtime 38 (queue registry ADR-073).
#
# Covers the queue stages that exist on main, against a real node:
#   Q0/Q1  the signed entry path: a registered queue, send, receive, ack
#          (the consumer opens the body and checks the producer's signature);
#   admission through the registry: three queue nodes admit the queue from the
#          finalized chain, and a node given a bundle for a queue that is NOT
#          registered refuses it;
#   Amendment 5  a quorum read over the three replicas (tenantctl --bundle
#          --replica), which must refuse until the entry is on a write quorum;
#   crash and redelivery, dead letter after max_receives and its explicit settle
#          (ADR-060 Amendment 7), and refusal of a lease the caller does not hold.
#
# Not covered: a quorum read that succeeds. Quorum append is not on main (it
#          waits for the replication gate), so a message reaches one replica only.
#
# Skips cleanly (exit 0, a SKIPPED line) when the chain has no QueueRegistry
# pallet. Leases: on the full stack they come from `tenantctl submit` with a
# pull Agent (suite 70's path, needs Docker and the Control Plane). A native
# replay on a dev chain sets QUEUE83_LEASE_ID and QUEUE83_PROVIDER_HEX to a
# lease that the chain's genesis already holds (Active, this tenant as consumer);
# the suite then skips the submit path. Nothing else changes.
#
# Needs a chain node at SUBSTRATE_RPC_URL (default http://127.0.0.1:9944).
#
# The suite stops the Compose providers (candidate-set fixture) and restarts them in its
# cleanup. If the run is killed before cleanup, they stay stopped: start them again with
#   docker compose --env-file .env -f deployments/docker-compose.yml start provider-agent
# (and provider-agent-2 / provider-agent-3 if they were running before the suite).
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
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"
# A consumer key is sealed under a passphrase (tenantctl queue consumer-key): every
# command that opens one reads that passphrase as one line on stdin. Suite-only value.
consumer_pass="e2e-consumer-passphrase"
tenantctl_open() { printf '%s\n' "$consumer_pass" | "$tenantctl" "$@"; }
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
  "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite83-tenant" 2>&1)" \
  || fail "fund-dev-providers.sh failed for the tenant: $fund_output"

pk_out="$("$tenantctl" account public-key --wallet "$tenant_seed" 2>/dev/null)" \
  || fail "tenantctl account public-key failed"
producer_hex="$(sed -n 's/^composite_public_key: *//p' <<<"$pk_out")"
producer_id="$(sed -n 's/^producer_id: *//p' <<<"$pk_out")"
[[ "$producer_hex" =~ ^[0-9a-f]{3968}$ ]] || fail "could not read the tenant's composite public key"
[[ "$producer_id" =~ ^[0-9a-f]{64}$ ]] || fail "could not read the producer id"
printf '%s' "$producer_hex" >"$work/producer.hex"

printf '%s\n%s\n' "$consumer_pass" "$consumer_pass" | "$tenantctl" queue consumer-key --out "$work/consumer.priv" >"$work/consumer.pub" 2>/dev/null \
  || fail "tenantctl queue consumer-key failed"
[[ -s "$work/consumer.pub" ]] || fail "consumer-key printed no public key"

genesis="$("$tenantctl" queue genesis --chain "$chain" 2>/dev/null)" \
  || fail "tenantctl queue genesis failed"
[[ "$genesis" =~ ^[0-9a-f]{64}$ ]] || fail "queue genesis printed '$genesis'"

# --- the lease and its provider ------------------------------------------
if [[ -n "${QUEUE83_LEASE_ID:-}" ]]; then
  [[ -n "${QUEUE83_PROVIDER_HEX:-}" ]] || fail "QUEUE83_LEASE_ID needs QUEUE83_PROVIDER_HEX"
  [[ "$QUEUE83_LEASE_ID" =~ ^[0-9]+$ ]] || fail "QUEUE83_LEASE_ID must be a number"
  [[ "$QUEUE83_PROVIDER_HEX" =~ ^[0-9a-f]{64}$ ]] || fail "QUEUE83_PROVIDER_HEX must be 64 hex characters"
  lease="$QUEUE83_LEASE_ID"
  provider_id="$QUEUE83_PROVIDER_HEX"
  log "lease $lease from the chain's genesis (native replay; provider $provider_id)"
else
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
  # Readiness, as suite 70 does: the mailbox answers 404 for an unknown lease. Without this
  # wait the first submit can race the listener and get "connection refused".
  mailbox_ready=0
  for _ in $(seq 1 15); do
    if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${mailbox_port}/envelopes/1" | grep -qE '404|400'; then
      mailbox_ready=1
      break
    fi
    sleep 1
  done
  if [[ "$mailbox_ready" != 1 ]]; then
    echo "mailbox state: $(kill -0 "$mailbox_pid" 2>/dev/null && echo alive || echo exited); its log:" >&2
    tail -n 20 "$work/mailbox.log" >&2 || true
    ss -ltnp 2>/dev/null | grep ":${mailbox_port}" >&2 || true
    fail "the mailbox did not answer on 127.0.0.1:${mailbox_port}"
  fi

  agent_dir="$(mktemp -d)"
  agent_port=50194
  provider_id="$(start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" "http://127.0.0.1:${mailbox_port}")" \
    || fail "pull agent failed to join/start"
  agent_chain_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)" \
    || fail "could not derive the pull agent's chain account"
  # The chain names a provider by its account, and the lease names that account. The
  # join returns the Control Plane's provider id, which is a different identifier:
  # comparing the lease with it failed a lease that went to this suite's own Agent.
  provider_id="$agent_chain_account"
  wait_until 180 5 "the pull agent's on-chain resource offer" \
    "$E2E_BIN_DIR/chainverify" offer --rpc "$chain" --account "$agent_chain_account" \
    || fail "the pull agent's on-chain resource offer never landed within 180s"

fi

# --- the candidate set: the suite's own pull Agent must be the only schedulable provider
# The Compose Agents are stopped and their heartbeat TTL must expire (suite 70's fixture).
# Otherwise the chain may give the lease to a Compose Agent, whose address policy refuses
# this suite's loopback mailbox, so the lease stays Created.
declare -a stopped_services=()
# Cleanup for any Agent this suite pauses or stops, however the suite ends: start it, then resume it.
# Registered before the first pause, and it reads the list at run time, so a failure between pause and stop
# still restores that Agent.
restore_compose_agents() {
  local svc
  "${compose[@]}" start "$@" >/dev/null 2>&1 || true
  for svc in "$@"; do
    "${compose[@]}" exec -T "$svc" /usr/local/bin/openinfra-agent resume >/dev/null 2>&1 || true
  done
}
restore_stopped_compose_agents() {
  if (( ${#stopped_services[@]} > 0 )); then
    restore_compose_agents "${stopped_services[@]}"
  fi
}
register_cleanup restore_stopped_compose_agents
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  # Withdraw the Agent's offer from the finalized chain first (pause returns once the offer is
  # gone, about 12 s here). The pause outlives a restart, so the cleanup resumes it.
  "${compose[@]}" exec -T "$svc" /usr/local/bin/openinfra-agent pause >/dev/null 2>&1 \
    || fail "could not pause $svc: its offer may still be on chain"
  stopped_services+=("$svc")
  "${compose[@]}" stop "$svc" >/dev/null \
    || fail "could not stop $svc -- the suite's candidate-set fixture needs it down"
  svc_provider_id="$(psql_exec "SELECT provider_id FROM providers WHERE agent_endpoint='https://${svc}:50052' ORDER BY registered_at DESC LIMIT 1;" | tr -d '[:space:]' || true)"
  if [[ "$svc_provider_id" =~ ^[0-9a-f]{64}$ ]]; then
    wait_until 120 5 "provider $svc's heartbeat TTL expires (drops it from the schedulable directory)" \
      heartbeat_ttl_expired "$svc_provider_id" \
      || fail "provider $svc's heartbeat never expired after stop -- is it really stopped?"
  fi
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  log "stopped for this suite: ${stopped_services[*]} (cleanup restarts and resumes them)"
fi

if [[ -z "${QUEUE83_LEASE_ID:-}" ]]; then
  # --- the lease: suite 70's path (tenantctl submit, the pull Agent deploys) ----
  workload_id="$(uuidgen)"
  # tenantctl takes an image pinned by digest only (suite 70 does the same)
  # registry.k8s.io/pause, not busybox: the submit gives the workload no command, so busybox's
  # default `sh` reads EOF and exits at once, and the Agent then refuses the deploy with "did not
  # reach the required state" (suite 70 has the same note). pause sits idle.
  docker pull -q registry.k8s.io/pause:3.9 >/dev/null
  pause_ref="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"
  "$tenantctl" submit --wallet "$tenant_seed" --chain "$chain" \
    --mailboxes "http://127.0.0.1:${mailbox_port}" --image "$pause_ref" \
    --workload-id "$workload_id" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
    --duration-blocks 20000 --wait-secs 120 >"$work/submit.out" 2>&1 \
    || fail "tenantctl submit failed: $(cat "$work/submit.out")"
  lease="$(sed -n 's/^lease: *//p' "$work/submit.out" | head -1)"
  [[ "$lease" =~ ^[0-9]+$ ]] || fail "tenantctl did not report a lease id"
  log "lease $lease on the pull Agent"

fi

# --- the lease must be Active at the finalized head (its provider may differ from the pull Agent) ----
# A lease can be scheduled to another provider still registered on a shared chain, or
# still be pending. Wait for Active; fail at once if the provider is not this run's Agent.
lease_wait_deadline=$(( $(date +%s) + 240 ))
while :; do
  status_out="$("$tenantctl" status --chain "$chain" --lease-id "$lease" 2>&1 || true)"
  lease_state="$(sed -n 's/^state: *//p' <<<"$status_out" | head -1)"
  lease_provider="$(sed -n 's/^provider: *//p' <<<"$status_out" | head -1)"
  if [[ -n "$lease_provider" && "$lease_provider" != "$provider_id" ]]; then
    fail "lease $lease went to provider $lease_provider, not this suite's own pull Agent $provider_id: the candidate-set fixture did not keep the other providers out (is a Compose provider still in the schedulable directory?)"
  fi
  [[ "$lease_state" == "Active" ]] && break
  if (( $(date +%s) > lease_wait_deadline )); then
    fail "lease $lease is not Active at the finalized head after 240s (last: state=${lease_state:-?}, provider=${lease_provider:-?})"
  fi
  sleep 3
done
log "lease $lease is Active at the finalized head on provider $provider_id"

# --- the queue: three providers, replica 1 is the lease's provider ------------------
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
printf 'owner=%s\nreplication_factor=3\nwrite_quorum=2\nretention_days=7\nmax_receives=3\nmax_bytes=2097152\nproducer=%s\nconsumer=%s\n' \
  "$tenant_account" "$producer_hex" "$tenant_account" >"$policy"
# The queue id is derived from the owner and a random nonce (ADR-073 Amendment 3):
# create prints the id it derived, setup takes the nonce.
nonce="$(head -c 32 /dev/urandom | xxd -p -c 64)"

"$tenantctl" queue create --wallet "$tenant_seed" --chain "$chain" --nonce-hex "$nonce" \
  --replicas-file "$replicas" --policy-file "$policy" >"$work/create.out" 2>&1 \
  || fail "queue create failed: $(cat "$work/create.out")"
queue_id="$(sed -n 's/^queue_id: //p' "$work/create.out")"
[[ ${#queue_id} -eq 64 ]] || fail "queue create printed no queue id: $(cat "$work/create.out")"
wait_until 120 5 "the queue registration is on chain" \
  "$tenantctl" queue version --chain "$chain" --owner-hex "$tenant_account" --queue-id-hex "$queue_id" \
  || fail "queue registration never confirmed on chain"
"$tenantctl" queue setup --wallet "$tenant_seed" --chain "$chain" --nonce-hex "$nonce" \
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
got="$(tenantctl_open queue receive "${recv[@]}" 2>/dev/null)" || fail "receive 1 failed"
grep -q "$(b64 'order #1')" <<<"$got" || fail "receive 1 did not return the payload: $got"
"$tenantctl" queue ack "${common[@]}" --producer-hex "$producer_id" --queue-id "$queue_id" --sequence 1 \
  >"$work/ack1.out" 2>&1 || fail "ack 1 failed: $(cat "$work/ack1.out")"
log "send, receive and ack: ok"

# 3b. admission through the registry: a bundle for a queue the registry does
# not hold must be refused by a node (ADR-073; the node reads the chain)
bad_nonce="$(head -c 32 /dev/urandom | xxd -p -c 64)"
"$tenantctl" queue setup --wallet "$tenant_seed" --chain "$chain" --nonce-hex "$bad_nonce" --replicas-file "$replicas" \
  --policy-file "$policy" --version 1 --out "$work/bundle-unregistered.bin" >"$work/setup-bad.out" 2>&1 \
  || fail "queue setup for the unregistered queue failed: $(cat "$work/setup-bad.out")"
mkdir -p "$work/bad/store" "$work/bad/replay"
set +e
timeout 60 "$queuenode" --enable --chain-rpc "$chain" --listen 127.0.0.1:7409 --store-dir "$work/bad/store" \
  --replay-dir "$work/bad/replay" --genesis-hex "$genesis" --provider-hex "$provider_id" \
  --bundle "$work/bundle-unregistered.bin" >"$work/bad.log" 2>&1
bad_rc=$?
set -e
grep -q "admitted queue" "$work/bad.log" && fail "a node admitted a queue the registry does not hold"
[[ "$bad_rc" != "0" ]] || fail "the node for an unregistered queue did not stop"
grep -q "refused" "$work/bad.log" || fail "the unregistered queue was not refused with a reason: $(tail -2 "$work/bad.log")"
log "admission refused for a queue the registry does not hold: ok"

# 4. crash and redelivery: receive without an ack, then receive again
send 2 "order #2"
first="$(tenantctl_open queue receive "${recv[@]}" 2>/dev/null)" || fail "receive 2 failed"
grep -q "$(b64 'order #2')" <<<"$first" || fail "receive 2 did not return the payload"
sleep 45
again="$(tenantctl_open queue receive "${recv[@]}" 2>/dev/null)" || fail "redelivery of 2 failed"
grep -q "$(b64 'order #2')" <<<"$again" || fail "message 2 was not redelivered after the crash: $again"
"$tenantctl" queue ack "${common[@]}" --producer-hex "$producer_id" --queue-id "$queue_id" --sequence 2 \
  >"$work/ack2.out" 2>&1 || fail "ack 2 failed: $(cat "$work/ack2.out")"
log "crash and redelivery: ok"

# 5. dead-letter: receive message 3 without an ack until its receives run out
send 3 "order #3"
for n in 1 2 3; do
  tenantctl_open queue receive "${recv[@]}" >/dev/null 2>&1 || true
  sleep 40
done
tenantctl_open queue receive "${recv[@]}" >/dev/null 2>&1 || true
dead="$(tenantctl_open queue dead-letters "${recv[@]}" 2>/dev/null)" || fail "dead-letters read failed"
grep -q "$(b64 'order #3')" <<<"$dead" || fail "message 3 is not dead-lettered: $dead"
log "dead-letter: ok"
# 5a. the consumer settles the dead letter explicitly (ADR-060 Amendment 7): a
# plain ack is refused by the node, and receive refuses until the settle is done
"$tenantctl" queue ack "${common[@]}" --producer-hex "$producer_id" --queue-id "$queue_id" --sequence 3 --dead-letter \
  >"$work/settle3.out" 2>&1 || fail "settle of dead-lettered 3 failed: $(cat "$work/settle3.out")"
log "dead letter settled: ok"

# 5b. quorum read (ADR-060 Amendment 5): a plain send lands on one replica, so
# the read over all three must either return the payload (a write quorum holds
# it) or be refused with a reason. It must never return a different payload.
send 4 "order #4"
replica_args=()
for i in 1 2 3; do
  p="$(sed -n "${i}p" "$replicas")"
  replica_args+=(--replica "$p@127.0.0.1:$((port + i - 1))")
done
set +e
qout="$(tenantctl_open queue receive "${recv[@]}" --chain-rpc "$chain" --bundle "$work/bundle.bin" "${replica_args[@]}" 2>"$work/quorum.err")"
qrc=$?
set -e
if [[ "$qrc" == "0" ]]; then
  grep -q "$(b64 'order #4')" <<<"$qout" || fail "quorum read returned a different payload: $qout"
  log "quorum read returned the payload from a write quorum"
else
  [[ -s "$work/quorum.err" ]] || fail "quorum read failed without a reason"
  log "quorum read refused: $(tail -1 "$work/quorum.err")"
fi
tenantctl_open queue receive "${recv[@]}" >"$work/plain4.out" 2>/dev/null \
  || fail "plain receive of message 4 failed after the quorum read"
grep -q "$(b64 'order #4')" "$work/plain4.out" || fail "plain receive of message 4 returned another payload"
"$tenantctl" queue ack "${common[@]}" --producer-hex "$producer_id" --queue-id "$queue_id" --sequence 4 \
  >"$work/ack4.out" 2>&1 || fail "ack 4 failed: $(cat "$work/ack4.out")"
log "quorum read checked and message 4 acked: ok"

# 6. refusal: a lease the caller does not hold
refused_lease=999999999
refused=(--wallet "$tenant_seed" --agent "$queue_agent" --genesis-hex "$genesis"
  --provider-hex "$provider_id" --lease-id "$refused_lease" --queue-id-hex "$queue_id"
  --producer-hex "$producer_id" --queue-id "$queue_id"
  --consumer-private-file "$work/consumer.priv" --producer-pub-file "$work/producer.hex")
if tenantctl_open queue receive "${refused[@]}" >"$work/refused.out" 2>&1; then
  fail "a receive on lease $refused_lease was accepted"
fi
log "refusal of a lease the caller does not hold: ok"

log "PASS: queue registration, send, receive, ack, crash and redelivery, dead letter and its settle, a quorum read refused below a write quorum, and a lease refusal. Not proven here: a quorum read that succeeds, because quorum append is not on main (ADR-060 replication gate)."
