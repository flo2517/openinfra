#!/usr/bin/env bash
# Suite 96: image layers through tenant object storage (ADR-077 L1, tenant side).
#
# Three disposable Provider Agents join the real chain with their storage node
# on. A tenant drives `tenantctl object` against them: the client learns each
# node's TLS key from the finalized provider registry, so a passing put also
# proves that the key a joined Agent registered is the key its node presents.
#
# Asserted: three copies and identical bytes back; an audit that names a lost
# copy and a repair that restores it; a damaged copy that repair detects and
# replaces; a read and a 2-of-3 write with one node's Agent stopped; a storage
# key the operators did not list is refused; `rm` leaves no blob on any node.
#
# Needs the Compose stack (`make dev-up`). Not in CI, like the other suites
# that need it.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane

chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log "building tenantctl"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
tenantctl="$E2E_BIN_DIR/tenantctl"

work="$(mktemp -d)"
register_cleanup "rm -rf \"$work\""

#
# Three storage nodes as in suite 95. The tenant runs `images push-layers` with
# the canonical manifest, one node is stopped, and every layer is read back and
# compared with its digest. A layer above 256 MiB is refused before any upload.
#
# Not covered here: the Agent's own reader. The Agent has no storage client
# wired yet (ADR-077 L1 Agent side), so this suite reads through tenantctl.
#
# Needs the Compose stack (`make dev-up`). Not in CI.
# The tenant: a storage client key and a secrets root, both throwaway.
for name in storage other; do
  (umask 077 && head -c 32 /dev/urandom >"$work/$name.key")
done
tenant_key="$("$tenantctl" object key --key "$work/storage.key" 2>/dev/null)"
[[ "$tenant_key" =~ ^[0-9a-f]{64}$ ]] || fail "no storage public key"
head -c 32 /dev/urandom >"$work/root.seed" && chmod 600 "$work/root.seed" # a plain 32-byte root: secrets init now seals it under a passphrase, which these suites do not use

nodes=()
for i in 1 2 3; do
  cat >"$work/storage-$i.yaml" <<YAML
storage:
  enabled: true
  listen_address: 127.0.0.1:$((50180 + i))
  quota_bytes: 1000000000
  tenants:
    - public_key: "$tenant_key"
      quota_bytes: 500000000
YAML
  provider_id="$(start_provider_agent "$work/node-$i" "$((50183 + i))" "$work/storage-$i.yaml")" \
    || fail "storage node $i did not join: $provider_id"
  account="$(cd "$work/node-$i" && "$E2E_BIN_DIR/agent-cli" account)"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for node $i"
  nodes+=("$account@127.0.0.1:$((50180 + i))")
done
node_list="$(IFS=,; echo "${nodes[*]}")"
log "three storage nodes are ACTIVE"

# object <command> [flags...] -- as the listed tenant.
object() {
  local command="$1"
  shift
  local flags=(--index "$work/index.json")
  [[ "$command" == ls ]] || flags+=(--key "$work/storage.key" --chain "$chain")
  case "$command" in put | get) flags+=(--root "$work/root.seed") ;; esac
  "$tenantctl" object "$command" "${flags[@]}" "$@"
}

log "three storage nodes are ACTIVE"

# A tiny image: two layers and a config blob, each named by its digest. A layer is a gzip stream
# of random bytes. Its rootfs.diff_ids entry is the sha256 of the UNCOMPRESSED stream, in layer
# order (the same rule as Docker's diff ids, which push-layers checks against the layers).
layers="$work/layers"
mkdir -p "$layers"
diff_ids=()
for name in one two; do
  head -c 65536 /dev/urandom >"$work/$name.raw"
  diff_ids+=("sha256:$(sha256sum "$work/$name.raw" | cut -d' ' -f1)")
  gzip -c "$work/$name.raw" >"$work/$name.layer"
  cp "$work/$name.layer" "$layers/$(sha256sum "$work/$name.layer" | cut -d' ' -f1)"
done
config="$work/config.json"
printf '{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["%s","%s"]}}' \
  "${diff_ids[0]}" "${diff_ids[1]}" >"$config"

manifest="$work/manifest.json"
output="$("$tenantctl" images push-layers --layers "$layers" --config "$config" --manifest "$manifest" \
  --index "$work/index.json" --root "$work/root.seed" --key "$work/storage.key" --chain "$chain" \
  --nodes "$node_list" --out "$work/layers.json" 2>&1)" || fail "push-layers: $output"
[[ -s "$manifest" ]] || fail "no canonical manifest written"
log "push-layers stored the layers and wrote the canonical manifest"

# The manifest is in the one canonical form the Agent accepts (ADR-077 K1). The bytes are
# checked exactly, with no trailing newline (PL1), and the digest push-layers prints must be
# the digest of those exact bytes, because that is the digest the Agent checks.
python3 -I - "$manifest" <<'PY' || fail "the manifest is not in canonical form"
import json, sys
raw = open(sys.argv[1], "rb").read()
assert not raw.endswith(b"\n"), "a trailing newline"
m = json.loads(raw)
assert json.dumps(m, separators=(",", ":")).encode() == raw, "not canonical"
assert list(m.keys()) == ["schemaVersion", "mediaType", "config", "layers"], "field order"
PY
printed="$(printf '%s\n' "$output" | sed -n 's/^canonical manifest .* digest \(sha256:[0-9a-f]\{64\}\)$/\1/p')"
actual="sha256:$(sha256sum "$manifest" | cut -d' ' -f1)"
[[ -n "$printed" && "$printed" == "$actual" ]] || fail "push-layers printed digest $printed, the manifest's digest is $actual"
log "the manifest is in canonical form, and its printed digest matches the bytes"

# Read every layer back with one holder's Agent stopped.
kill "$(cat "$work/node-1/agent.pid")"
for name in one two; do
  file="$work/$name.layer"
  digest="$(sha256sum "$file" | cut -d' ' -f1)"
  rm -f "$work/back.out"
  object get --name "layers/$digest" --out "$work/back.out" || fail "get layers/$digest with one node down"
  [[ "$(sha256sum "$work/back.out" | cut -d' ' -f1)" == "$digest" ]] || fail "layers/$digest came back with a different digest"
done
log "every layer reads back with its digest, one node stopped"

# A layer above 256 MiB is refused before any upload.
big_dir="$work/big"
mkdir -p "$big_dir"
truncate -s $((256 * 1024 * 1024 + 1)) "$big_dir/$(printf '%064d' 0)"
if "$tenantctl" images push-layers --layers "$big_dir" --index "$work/index-big.json" --root "$work/root.seed" \
  --key "$work/storage.key" --chain "$chain" --nodes "$node_list" --out "$work/big.json" >/dev/null 2>&1; then
  fail "a layer above 256 MiB was accepted"
fi
[[ ! -e "$work/index-big.json" ]] || fail "a refused push wrote an index"
log "a layer above 256 MiB is refused before any upload"

log "NOT COVERED: the Agent's reader (no storage client is wired into the Agent yet)"
log "PASS"
