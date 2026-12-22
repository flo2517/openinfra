#!/usr/bin/env bash
# Suite 94: ADR-060 queues against a real chain (issue #351, queue registry ADR-073).
#
# Skips cleanly (exit 0, a SKIPPED line) when the chain's runtime has no
# QueueRegistry pallet, which is the case on main until the queue registry
# runtime PR is merged. When the pallet is there, the suite:
#   1. registers a queue on chain (`tenantctl queue create`, the owner's wallet),
#   2. signs the owner's setup bundle at the chain's version (`queue setup`),
#   3. starts three queue nodes, one per provider, and checks each admits the
#      queue from the finalized chain.
#
# NOT covered yet, and named here so nobody reads this suite as covering them:
# send, read, ack, a crash with redelivery, dead-lettering and a revoked
# consumer. Each needs a lease on chain, and no helper in this repo creates
# one for the queue path yet (suite 70 makes its leases through the
# schedule_workload path).
#
# Needs a chain node at SUBSTRATE_RPC_URL (default http://127.0.0.1:9944) and
# the funder account of the dev chain to fund the tenant.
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

tenant_seed="$work/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"
tenant_account="$("$tenantctl" account --wallet "$tenant_seed" 2>/dev/null)" \
  || fail "tenantctl account failed for the tenant wallet"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "tenantctl account printed '$tenant_account'"

fund_output="$(SUBSTRATE_RPC_URL="$chain" \
  "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite94-tenant" 2>&1)" \
  || fail "fund-dev-providers.sh failed for the tenant: $fund_output"
log "tenant funded ($tenant_account)"

genesis="$(rpc chain_getBlockHash '[0]')"
genesis="${genesis#0x}"
[[ "$genesis" =~ ^[0-9a-f]{64}$ ]] || fail "could not read the genesis hash"

# Three provider accounts from fresh seeds. Each one must be Active on chain
# before its node is useful; that is the chain's genesis or governance step,
# not this suite's.
providers=()
for i in 1 2 3; do
  head -c 32 /dev/urandom >"$work/prov$i.key"
  chmod 600 "$work/prov$i.key"
  providers+=("$("$tenantctl" account --wallet "$work/prov$i.key" 2>/dev/null)")
done
printf '%s\n' "${providers[@]}" >"$work/replicas.txt"

queue_id="$(head -c 32 /dev/urandom | xxd -p -c 64)"
owner="$tenant_account"
# The policy names the producer by its composite public key and the consumer
# by its account; `account public-key` prints both public halves (no secret).
pk_out="$("$tenantctl" account public-key --wallet "$tenant_seed" 2>/dev/null)" \
  || fail "tenantctl account public-key failed for the tenant wallet"
producer_hex="$(sed -n 's/^composite_public_key: *//p' <<<"$pk_out")"
[[ "$producer_hex" =~ ^[0-9a-f]{3968}$ ]] || fail "could not read the tenant's composite public key"
policy="$work/policy.txt"
printf 'owner=%s\nreplication_factor=3\nwrite_quorum=2\nretention_days=7\nmax_receives=3\nproducer=%s\nconsumer=%s\n' \
  "$owner" "$producer_hex" "$tenant_account" >"$policy"

log "registering queue $queue_id on chain"
"$tenantctl" queue create --wallet "$tenant_seed" --chain "$chain" --queue-id-hex "$queue_id" \
  --replicas-file "$work/replicas.txt" --policy-file "$policy" >"$work/create.out" 2>&1 \
  || fail "queue create failed: $(cat "$work/create.out")"
grep -q "submitted register" "$work/create.out" || fail "queue create did not submit: $(cat "$work/create.out")"

log "signing the owner's setup bundle at version 1"
"$tenantctl" queue setup --wallet "$tenant_seed" --queue-id-hex "$queue_id" \
  --replicas-file "$work/replicas.txt" --policy-file "$policy" --version 1 \
  --out "$work/bundle.bin" >"$work/setup.out" 2>&1 || fail "queue setup failed: $(cat "$work/setup.out")"

port=7101
for i in 1 2 3; do
  mkdir -p "$work/n$i/store" "$work/n$i/replay"
  "$queuenode" --enable --chain-rpc "$chain" --listen "127.0.0.1:$((port + i - 1))" \
    --store-dir "$work/n$i/store" --replay-dir "$work/n$i/replay" \
    --genesis-hex "$genesis" --provider-hex "${providers[$((i - 1))]}" \
    --bundle "$work/bundle.bin" >"$work/n$i.log" 2>&1 &
  pids+=("$!")
done

for i in 1 2 3; do
  wait_until 60 1 "queue node $i admits the queue" grep -q "admitted queue $queue_id" "$work/n$i.log" \
    || fail "queue node $i did not admit the queue: $(tail -3 "$work/n$i.log")"
done
log "PASS (partial): the queue is registered on chain and all three queue nodes admit it"
log "NOT COVERED: send, read, ack, crash and redelivery, dead-letter, revoked consumer (need leases on chain)"
