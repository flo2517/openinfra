#!/usr/bin/env bash
# Suite 103: the replica list of a queue on a live chain (ADR-084 rule 6, W=3 of R=5).
#
# Part one (this suite): five providers, each bonded and registered on the chain through the
# same bonded-join helper suites 80 and 90 use; each provider's replica certificate from
# agent-cli replica-certificate; each replica's node key from queuenode init-replica; a replicas
# file built from them; and tenantctl queue check-replicas must accept the file and refuse one
# whose certificate names another provider.
#
# Later parts (not here): the send to five real queue nodes, two down and three down, and the
# receive from a replica that was down. Those are in the Go five-node test (cmd/queuenode) today.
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
log "building tenantctl and queuenode"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/queuenode" ./cmd/queuenode
tenantctl="$E2E_BIN_DIR/tenantctl"
queuenode="$E2E_BIN_DIR/queuenode"

work="$(mktemp -d)"
replicas=5
genesis="$(node_genesis_hash)"
[[ "$genesis" =~ ^0x[0-9a-f]{64}$ ]] || fail "no genesis hash from $chain"
genesis_hex="${genesis#0x}"
not_after=$(( $(date +%s) + 3600 ))

# Five providers, one after another: each joins the chain's registry through the bonded-join
# helper (funding, its own registration, and the validators' governance verification).
for i in $(seq 1 "$replicas"); do
  dir="$work/provider-$i"
  mkdir -p "$dir"
  (cd "$dir" && "$E2E_BIN_DIR/agent-cli" init --chain-mode off >/dev/null) \
    || fail "agent init for provider $i failed"
  prepare_agent_for_bonded_join "$dir" "e2e-quorum-$i" || fail "provider $i could not be bonded and registered"
  account="$(cd "$dir" && "$E2E_BIN_DIR/agent-cli" account)" || fail "agent-cli account failed for provider $i"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "provider $i: account is not 64 hex: '$account'"
  echo "$account" >"$dir/account"
  log "provider $i registered: $account"
done

# Each replica: its own node key and store (init-replica marks the store caught up), then the
# provider's certificate for that key, signed offline by the provider's identity.
for i in $(seq 1 "$replicas"); do
  dir="$work/provider-$i"
  account="$(cat "$dir/account")"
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
  log "replica $i: node key $node_key, certificate written"
done

# The replicas file: one line per provider, in the order the list is written.
python3 - "$work" "$replicas" <<'PY'
import json, sys
work, n = sys.argv[1], int(sys.argv[2])
lines = []
for i in range(1, n + 1):
    provider = open(f"{work}/provider-{i}/account").read().strip()
    with open(f"{work}/replica-{i}/certificate.json") as f:
        cert = json.load(f)
    lines.append({"provider": provider, "url": f"127.0.0.1:{9400 + i}", "lease_id": i, "certificate": cert})
with open(f"{work}/replicas.json", "w") as f:
    json.dump({"replicas": lines}, f, indent=2)
PY
[[ -s "$work/replicas.json" ]] || fail "the replicas file was not written"

out="$("$tenantctl" queue check-replicas --replicas-file "$work/replicas.json" --genesis-hex "$genesis_hex")" \
  || fail "check-replicas refused the good replica list: $out"
grep -q "replicas: $replicas ok" <<<"$out" || fail "check-replicas did not accept all $replicas: $out"
log "the replica list checks: $replicas ok"

# A line whose certificate names another provider is refused, and the line is named.
python3 - "$work" <<'PY'
import json, sys
work = sys.argv[1]
d = json.load(open(f"{work}/replicas.json"))
d["replicas"][1]["certificate"], d["replicas"][2]["certificate"] = d["replicas"][2]["certificate"], d["replicas"][1]["certificate"]
json.dump(d, open(f"{work}/replicas-swapped.json", "w"))
PY
if bad="$("$tenantctl" queue check-replicas --replicas-file "$work/replicas-swapped.json" --genesis-hex "$genesis_hex" 2>&1)"; then
  fail "a certificate for another provider was accepted: $bad"
fi
grep -q "replica 1" <<<"$bad" || fail "the refusal does not name replica 1: $bad"
grep -q "another provider" <<<"$bad" || fail "the refusal does not give the reason: $bad"
log "a swapped certificate is refused and named: $bad"

log "PASS suite 103 part one"
