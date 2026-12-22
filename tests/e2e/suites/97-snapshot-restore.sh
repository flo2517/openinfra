#!/usr/bin/env bash
# Suite 97: tenant snapshot backup and restore over real storage nodes (#349,
# ADR-057 on ADR-068 storage).
#
# Three disposable Provider Agents join the chain with their storage node on,
# as in suite 95. The tenant archives a small volume with the archive bridge,
# creates a snapshot (sealed, packed, signed) on the three nodes, stops one
# holder, then verifies and restores. The restored tree must match the source
# byte for byte, and restore must refuse once the snapshot key is gone.
#
# Asserted: create reports a snapshot; verify and restore succeed with one node
# stopped; the restored files equal the source files; restore refuses with the
# key file removed.
#
# Needs the Compose stack (`make dev-up`). Not in CI.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane

chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log "building tenantctl and the archive bridge"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
(cd "$repo_root/provider-agent" && cargo build -q --locked -p agent-snapshot --bin archive-to-file)
bridge="$repo_root/provider-agent/target/debug/archive-to-file"
tenantctl="$E2E_BIN_DIR/tenantctl"

work="$(mktemp -d)"
register_cleanup "rm -rf \"$work\""

(umask 077 && head -c 32 /dev/urandom >"$work/storage.key")
tenant_key="$("$tenantctl" object key --key "$work/storage.key" 2>/dev/null)"
[[ "$tenant_key" =~ ^[0-9a-f]{64}$ ]] || fail "no storage public key"
"$tenantctl" secrets init --root "$work/root.seed" >/dev/null
snapshot_key_id="$("$tenantctl" snapshot keygen --out "$work/snapshot.seed")"
[[ "$snapshot_key_id" =~ ^[0-9a-f]{64}$ ]] || fail "no snapshot key"
mkdir -p "$work/vault"
chmod 700 "$work/vault"

nodes=()
for i in 1 2 3; do
  cat >"$work/storage-$i.yaml" <<YAML
storage:
  enabled: true
  listen_address: 127.0.0.1:$((50190 + i))
  quota_bytes: 1000000000
  tenants:
    - public_key: "$tenant_key"
      quota_bytes: 500000000
YAML
  provider_id="$(start_provider_agent "$work/node-$i" "$((50193 + i))" "$work/storage-$i.yaml")" \
    || fail "storage node $i did not join: $provider_id"
  account="$(cd "$work/node-$i" && "$E2E_BIN_DIR/agent-cli" account)"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for node $i"
  nodes+=("$account@127.0.0.1:$((50190 + i))")
done
node_list="$(IFS=,; echo "${nodes[*]}")"
log "three storage nodes are ACTIVE"

# The volume to snapshot: files of several sizes, one nested.
mkdir -p "$work/volume/sub"
printf 'small\n' >"$work/volume/small.txt"
head -c 300000 /dev/urandom >"$work/volume/blob.bin"
: >"$work/volume/empty"
printf 'nested\n' >"$work/volume/sub/nested.txt"
"$bridge" "$work/volume" "$work/stream.bin" || fail "archive the volume"

common=(--index "$work/snap-index.json" --root "$work/root.seed" --vault "$work/vault"
  --key "$work/storage.key" --chain "$chain" --nodes "$node_list")

"$tenantctl" snapshot create "${common[@]}" --snapshot-key "$work/snapshot.seed" \
  --stream "$work/stream.bin" --anchor-out "$work/anchor.json" >/dev/null \
  || fail "snapshot create"
log "snapshot created on three nodes"

kill "$(cat "$work/node-1/agent.pid")"
"$tenantctl" snapshot verify "${common[@]}" --anchor "$work/anchor.json" >/dev/null \
  || fail "verify with one node stopped"
mkdir -p "$work/restored"
"$tenantctl" snapshot restore "${common[@]}" --anchor "$work/anchor.json" \
  --dst "$work/restored" >/dev/null || fail "restore with one node stopped"
diff -r "$work/volume" "$work/restored" || fail "restored files differ from the source"
log "restored files equal the source with one node stopped"

# With the wrapper gone the restore must refuse, not fall back to anything.
rm -f "$work/vault"/*.dek
mkdir -p "$work/refused"
if "$tenantctl" snapshot restore "${common[@]}" --anchor "$work/anchor.json" \
  --dst "$work/refused" >/dev/null 2>&1; then
  fail "restore worked with the key wrapper removed"
fi
log "restore refuses once the key is gone"
log "PASS: suite 97"
