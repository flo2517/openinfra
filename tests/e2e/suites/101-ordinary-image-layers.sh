#!/usr/bin/env bash
# Suite 101: an ordinary container whose image comes from the lease's image layers, on an
# Agent with no registry (ADR-077 L2, field 17 for an ordinary deploy).
#
# The tenant pushes a tiny image (a static busybox that serves a page) into three storage nodes,
# then submits a workload whose spec names the layers' manifest digest (field 17) and whose image
# is pinned to that digest under a registry that does not exist (registry.example). The pull
# Agent has the layers switch on and its loopback mirror bound. It fetches the layers from the
# storage nodes, serves them through its mirror and deploys the mirror reference. Docker never
# pulls from a registry, because the spec's name points at none.
#
# Asserted:
#   1. the tenant's push-layers stores three copies and prints the manifest digest;
#   2. the lease is delivered and the Agent deploys it ("pull-path deploy succeeded");
#   3. the container runs, and it answers a request from inside (busybox serves its page);
#   4. the container's image is the Agent's mirror reference, never registry.example.
#
# Needs the Compose stack (`make dev-up`) with the native replay recipe the project keeps outside
# the repository, and busybox-static on the host. Not in CI.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
ensure_chainverify_tool
require_stack_up postgres redis blockchain-node control-plane

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log "building tenantctl"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
tenantctl="$E2E_BIN_DIR/tenantctl"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""
work="$test_dir"

# --- the Compose providers step aside, so the suite's pull Agent is the only candidate -----
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null || fail "could not stop $svc"
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
  log "stopped for this suite: ${stopped_services[*]} (cleanup restores them)"
fi

# --- the mailbox: the delivery channel for the spec and the layers part ---------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export failed"
mailbox_port=28101
mailbox_log="$test_dir/mailbox.log"
("$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 --image-layers) \
  >"$mailbox_log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
mailbox_ready=0
for _ in $(seq 1 15); do
  if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${mailbox_port}/envelopes/1" | grep -qE '404|400'; then
    mailbox_ready=1
    break
  fi
  sleep 1
done
[[ "$mailbox_ready" == "1" ]] || fail "the mailbox never answered (see $mailbox_log)"

# --- the tenant: a wallet, its storage key and a secrets root, all throwaway ---------------
tenant_seed="$test_dir/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"
for name in storage; do
  (umask 077 && head -c 32 /dev/urandom >"$work/$name.key")
done
tenant_key="$("$tenantctl" object key --key "$work/storage.key" 2>/dev/null)"
[[ "$tenant_key" =~ ^[0-9a-f]{64}$ ]] || fail "no storage public key"
head -c 32 /dev/urandom >"$work/root.seed" && chmod 600 "$work/root.seed" # a plain 32-byte root: secrets init now seals it under a passphrase, which these suites do not use
tenant_account="$("$tenantctl" account --wallet "$tenant_seed")" || fail "tenantctl account failed"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "no tenant account"
tenant_fund_output="$(SUBSTRATE_RPC_URL="$chain_rpc" \
  "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite101-tenant" 2>&1)" \
  || fail "fund-dev-providers.sh failed for the tenant: $tenant_fund_output"

# The read grant the Agent presents: a node serves a read only for a tenant that names this grant
# key, and only with the chain on (as suite 95 does). Without it every read is refused at the TLS
# handshake, which the Agent reports as "the node could not be reached".
grant_key_id="$("$tenantctl" object grant-key --key "$work/storage.key" 2>/dev/null)"
[[ "$grant_key_id" =~ ^[0-9a-f]{64}$ ]] || fail "no grant key id"

# --- three storage nodes (as suite 95 and 96), each a joined provider with its storage section ----
nodes=()
for i in 1 2 3; do
  cat >"$work/storage-$i.yaml" <<YAML
storage:
  enabled: true
  listen_address: 127.0.0.1:$((50280 + i))
  allow_private_address: true
  quota_bytes: 1000000000
  tenants:
    - public_key: "$tenant_key"
      quota_bytes: 500000000
      grant_key_id: "$grant_key_id"
YAML
  provider_id="$(E2E_AGENT_CHAIN_MODE=verify start_provider_agent "$work/node-$i" "$((50283 + i))" "$work/storage-$i.yaml")" \
    || fail "storage node $i did not join: $provider_id"
  account="$(cd "$work/node-$i" && "$E2E_BIN_DIR/agent-cli" account)"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for storage node $i"
  nodes+=("$account@127.0.0.1:$((50280 + i))")
done
node_list="$(IFS=,; echo "${nodes[*]}")"
log "three storage nodes are ACTIVE"

# --- the image: a static busybox that serves a page, as two gzipped layers --------------------
busybox_bin="$(command -v busybox || true)"
[[ -x "$busybox_bin" ]] || fail "busybox is not installed on this host (apt-get install busybox-static)"
image_dir="$work/image"
mkdir -p "$image_dir/root/bin" "$image_dir/root/www" "$image_dir/layer-1" "$image_dir/layer-2"
cp "$busybox_bin" "$image_dir/root/bin/busybox"
printf 'served from image layers\n' >"$image_dir/root/www/index.html"
tar -C "$image_dir/root" -czf "$image_dir/layer-1.tgz" bin
tar -C "$image_dir/root" -czf "$image_dir/layer-2.tgz" www
layers="$work/layers"
mkdir -p "$layers"
for layer in "$image_dir/layer-1.tgz" "$image_dir/layer-2.tgz"; do
  cp "$layer" "$layers/$(sha256sum "$layer" | cut -d' ' -f1)"
done
config="$work/config.json"
# rootfs.diff_ids: the sha256 of each layer's UNCOMPRESSED tar, in layer order. Docker checks the
# count against the manifest's layers ("number of layers and diffIDs don't match"), so the config
# must carry them.
diff_1="$(gzip -dc "$image_dir/layer-1.tgz" | sha256sum | cut -d' ' -f1)"
diff_2="$(gzip -dc "$image_dir/layer-2.tgz" | sha256sum | cut -d' ' -f1)"
cat >"$config" <<JSON
{"architecture":"amd64","os":"linux","config":{"Cmd":["/bin/busybox","httpd","-f","-p","8080","-h","/www"]},"rootfs":{"type":"layers","diff_ids":["sha256:$diff_1","sha256:$diff_2"]}}
JSON

manifest="$work/manifest.json"
output="$("$tenantctl" images push-layers --layers "$layers" --config "$config" --manifest "$manifest" \
  --index "$work/index.json" --root "$work/root.seed" --key "$work/storage.key" --chain "$chain_rpc" \
  --nodes "$node_list" --out "$work/layers.json" 2>&1)" || fail "push-layers: $output"
manifest_digest="$(printf '%s\n' "$output" | sed -n 's/^canonical manifest .* digest \(sha256:[0-9a-f]\{64\}\)$/\1/p')"
[[ "$manifest_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "push-layers printed no manifest digest: $output"
[[ "$manifest_digest" == "sha256:$(sha256sum "$manifest" | cut -d' ' -f1)" ]] || fail "the printed digest is not the manifest's digest"
log "1. push-layers stored the two layers on three nodes; manifest $manifest_digest"

# --- the pull Agent: the layers switch on, its mirror on loopback -----------------------------
agent_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$agent_dir\""
agent_port=50290
zone_101="e2e-101-$(date +%s)-$RANDOM"
export OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR=true
export OPENINFRA_AGENT_IMAGE_LAYERS_DISK_LIMIT_BYTES=2147483648
export OPENINFRA_AGENT_IMAGE_LAYERS_STORAGE=true
export OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR_BIND=127.0.0.1:5055
provider_id="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$zone_101" E2E_AGENT_ALLOW_NON_PUBLIC_LOCATORS=1 \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" \
  "http://127.0.0.1:${mailbox_port}")" || fail "pull agent failed to join/start"
wait_until 120 2 "the pull Agent's encryption key" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the pull Agent never published its encryption key"
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "no pull Agent account"
wait_until 180 5 "the pull Agent's on-chain resource offer" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_account" \
  || fail "the pull Agent has no on-chain offer"
log "the pull Agent is up as $provider_id, zone $zone_101, layers switch on"

# --- the workload: an ordinary container whose image is the layers' manifest -----------------
workload="$(uuidgen)"
image="registry.example/suite101/app@$manifest_digest"
submit_out="$test_dir/tenant-submit.out"
set +e
"$tenantctl" submit \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --image "$image" \
  --image-layers "$manifest_digest" \
  --workload-id "$workload" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --zone "$zone_101" \
  --duration-blocks 20000 \
  --wait-secs 120 >"$submit_out" 2>&1
submit_rc=$?
set -e
[[ "$submit_rc" == "0" ]] || { cat "$submit_out" >&2; fail "tenantctl submit failed (rc=$submit_rc)"; }
lease="$(sed -n 's/^lease: *//p' "$submit_out" | head -1)"
[[ "$lease" =~ ^[0-9]+$ ]] || fail "tenantctl did not report a lease id (see $submit_out)"
log "the workload is submitted on lease $lease with its image layers named"

# --- the layers part: the tenant seals the grant to the Agent and publishes it -----------------
# The storage key needs its ML-DSA companion before a signing call (as suite 95 does).
"$tenantctl" object grant-key --key "$work/storage.key" >/dev/null 2>&1 \
  || fail "tenantctl object grant-key failed"
"$tenantctl" images publish-part --wallet "$tenant_seed" --key "$work/storage.key" \
  --index "$work/index.json" --root "$work/root.seed" --chain "$chain_rpc" --lease "$lease" \
  --list "$work/layers.json" --nodes "$node_list" --mailbox "http://127.0.0.1:${mailbox_port}" \
  >"$test_dir/publish-part.out" 2>&1 || { cat "$test_dir/publish-part.out" >&2; fail "publish-part failed"; }
log "the layers part is published to the mailbox for lease $lease"

# --- the escrow, then the Agent's deploy ------------------------------------------------------
provider_on_lease="$(sed -n 's/^provider: *//p' "$submit_out" | head -1)"
"$tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$lease" \
  --provider "$provider_on_lease" --max-charge 300 \
  --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 --yes \
  >"$test_dir/escrow.out" 2>&1 || { cat "$test_dir/escrow.out" >&2; fail "escrow fund failed"; }

wait_until 300 3 "the pull Agent to deploy the ordinary container" \
  grep -q "pull-path deploy succeeded" "$agent_dir/start.log" \
  || { tail -40 "$agent_dir/start.log" >&2; fail "the Agent did not deploy lease $lease from its image layers (see $agent_dir/start.log)"; }
log "2. the Agent deployed lease $lease from its image layers"

# --- the container runs and answers; its image is the mirror, never the registry --------------
container_id=""
wait_until 120 3 "the container to run" \
  bash -c "docker ps --filter name=openinfra-$workload --format '{{.ID}}' | grep -q ." \
  || fail "no running container for workload $workload"
container_id="$(docker ps --filter "name=openinfra-$workload" --format '{{.ID}}' | head -1)"
container_image="$(docker inspect --format '{{.Config.Image}}' "$container_id")"
[[ "$container_image" == 127.0.0.1:5055/* ]] || fail "the container runs $container_image, not the Agent's mirror reference"
[[ "$container_image" != *registry.example* ]] || fail "the container names the registry, which does not exist"
answer=""
for _ in $(seq 1 20); do
  answer="$(docker exec "$container_id" /bin/busybox wget -qO- http://127.0.0.1:8080/ 2>/dev/null || true)"
  [[ "$answer" == *"served from image layers"* ]] && break
  sleep 2
done
[[ "$answer" == *"served from image layers"* ]] || fail "the container did not answer with its page (got: $answer)"
log "3. the container runs from the mirror ($container_image) and answers its page"
log "4. no registry was used: the spec's name registry.example never resolved"
log "PASS"
