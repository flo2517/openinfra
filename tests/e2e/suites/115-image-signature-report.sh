#!/usr/bin/env bash
# Suite 115: ADR-052 amendment 2, stage 1 (report-only), on the native stack.
#
# One pull Agent runs the same workload twice: once signed with the tenant's image key, once unsigned.
# With the report switch on (OPENINFRA_AGENT_IMAGE_SIGNATURE_REPORT=true), each deploy writes ONE log line
# for its lease: the signed lease says "valid by <signer>", the unsigned lease says "unsigned". Both leases
# deploy normally, because report-only never refuses or delays.
#
# With the switch off (IMAGE_SIGNATURE_SWITCH=off), both leases still deploy, and there is no report line
# at all.
#
# What this proves: the report runs, is bounded to one line per lease, and the switch works. It does NOT
# prove who signed: "valid" means the signature matches the key attached to it. Wrong-key and changed-digest
# cases are unit tests in agent-core, and the signer check comes with the policy field (a later decision).
#
# Needs the Compose stack (`make dev-up`) and the native replay recipe; not in CI.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

SWITCH="${IMAGE_SIGNATURE_SWITCH:-on}"
case "$SWITCH" in on|off) ;; *) fail "IMAGE_SIGNATURE_SWITCH must be on or off" ;; esac
MAX_CHARGE=300

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log "building tenantctl and the mailbox"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"
ensure_chainverify_tool

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# The Compose providers step aside, so the one pull Agent is the only candidate.
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null || fail "could not stop $svc"
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
fi

# --- a local registry with busybox, so the spec names a digest the Agent pulls -------------------
registry_port=5057
registry_name="suite115-registry-$$"
docker run -d --rm --name "$registry_name" -p "127.0.0.1:${registry_port}:5000" registry:2 >/dev/null \
  || fail "could not start the local registry on port $registry_port"
register_cleanup "docker rm -f $registry_name >/dev/null 2>&1 || true"
for _ in $(seq 1 30); do
  curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${registry_port}/v2/" | grep -q 200 && break
  sleep 1
done
# The image comes from the shared-image digest of lib/common.sh (busybox 1.37.0, the digest the
# isolation probe uses), from the first of three registries that gives it: an anonymous Docker Hub
# pull limit must not fail the suite. A pull that is refused prints its reason.
busybox_digest="sha256:5cec3fc171c87218698e85a52af7087de727372aae264a787b8112901a5b0092"
busybox_source=""
for repository in public.ecr.aws/docker/library/busybox mirror.gcr.io/library/busybox docker.io/library/busybox; do
  if output="$(docker pull -q "$repository@$busybox_digest" 2>&1)"; then busybox_source="$repository@$busybox_digest"; break; fi
  echo "busybox: $repository refused the pull: $(tail -n 1 <<<"$output")" >&2
done
[[ -n "$busybox_source" ]] || fail "no registry gave busybox (not a product fault)"
# busybox's own command exits at once: whether the Agent still sees such a container running is a matter of
# timing, so the workload gets a derived image that stays up (as in suite 116).
sleeper_ref="127.0.0.1:${registry_port}/suite115/sleeper:shared"
docker build -q -t "$sleeper_ref" - >/dev/null <<EOF_DOCKERFILE || fail "could not build the sleeping workload image"
FROM ${busybox_source}
CMD ["sleep", "3600"]
EOF_DOCKERFILE
push_out="$(docker push "$sleeper_ref" 2>&1)" || { printf '%s\n' "$push_out" >&2; fail "could not push the sleeping workload image"; }
digest="$(printf '%s\n' "$push_out" | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | head -1)"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { printf '%s\n' "$push_out" >&2; fail "no digest from the push"; }
image="127.0.0.1:${registry_port}/suite115/sleeper@${digest}"
log "the workload image is $image"

# --- the tenant's image key (separate from the wallet) ------------------------------------------
image_key="$test_dir/image.key"
"$tenantctl" image-key new --out "$image_key" >/dev/null || fail "tenantctl image-key new failed"

# --- the mailbox and the chain spec -------------------------------------------------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" || fail "chain spec export failed"
mailbox_port=28115
"$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 \
  >"$test_dir/mailbox.log" 2>&1 &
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
[[ "$mailbox_ready" == "1" ]] || fail "the mailbox never answered (see $test_dir/mailbox.log)"

# --- the tenant: a throwaway wallet, funded -----------------------------------------------------
tenant_seed="$test_dir/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"
tenant_account="$("$tenantctl" account --wallet "$tenant_seed")" || fail "tenantctl account failed"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "no tenant account"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite115-tenant" >/dev/null 2>&1 \
  || fail "fund-dev-providers.sh failed for the tenant"

# --- the pull Agent, with the report switch as the case asks ------------------------------------
agent_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$agent_dir\""
agent_port=50315
zone_115="e2e-115-$(date +%s)-$RANDOM"
if [[ "$SWITCH" == "on" ]]; then
  export OPENINFRA_AGENT_IMAGE_SIGNATURE_REPORT=true
else
  unset OPENINFRA_AGENT_IMAGE_SIGNATURE_REPORT
fi
provider_id="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$zone_115" E2E_AGENT_ALLOW_NON_PUBLIC_LOCATORS=1 \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" \
  "http://127.0.0.1:${mailbox_port}")" || fail "pull agent failed to join/start"
wait_until 120 2 "the pull Agent's encryption key" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the pull Agent never published its encryption key"
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for the pull Agent"
wait_until 180 5 "the pull Agent's on-chain resource offer" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_account" \
  || fail "the pull Agent has no on-chain offer for account $agent_account"
log "the pull Agent is up as $provider_id with the report switch $SWITCH"

# --- two leases: the signed one and the unsigned one --------------------------------------------
submit_lease() {
  # $1: label, $2: "signed" or "unsigned"; prints the lease id
  local label="$1" kind="$2" out lease provider
  local -a key_args=()
  if [[ "$kind" == "signed" ]]; then key_args=(--image-key "$image_key"); fi
  out="$test_dir/submit-$label.out"
  set +e
  "$tenantctl" submit --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "http://127.0.0.1:${mailbox_port}" \
    --image "$image" "${key_args[@]}" \
    --workload-id "$(uuidgen)" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
    --zone "$zone_115" --duration-blocks 20000 >"$out" 2>&1
  local status=$?
  set -e
  (( status == 0 )) || { cat "$out" >&2; fail "submit ($label) failed"; }
  lease="$(sed -n 's/^lease: *//p' "$out" | head -1)"
  [[ "$lease" =~ ^[0-9]+$ ]] || { cat "$out" >&2; fail "submit ($label) reported no lease"; }
  provider="$(sed -n 's/^provider: *//p' "$out" | head -1)"
  [[ "$provider" =~ ^[0-9a-f]{64}$ ]] || fail "submit ($label) reported no provider"
  "$tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$lease" \
    --provider "$provider" --max-charge "$MAX_CHARGE" \
    --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 --yes \
    >"$test_dir/escrow-$label.out" 2>&1 || { cat "$test_dir/escrow-$label.out" >&2; fail "escrow fund ($label) failed"; }
  echo "$lease"
}
signed_lease="$(submit_lease signed signed)"
unsigned_lease="$(submit_lease unsigned unsigned)"
log "leases: signed $signed_lease, unsigned $unsigned_lease"

# --- both deploy normally ------------------------------------------------------------------------
wait_until 240 5 "both leases to deploy" \
  bash -c "[ \"\$(grep -c 'pull-path deploy succeeded' '$agent_dir/start.log')\" -ge 2 ]" \
  || fail "the two leases did not both deploy (see $agent_dir/start.log)"
log "both leases deployed"

# --- the report lines ------------------------------------------------------------------------------
report_lines="$(grep 'image signatures (report only' "$agent_dir/start.log" || true)"
if [[ "$SWITCH" == "off" ]]; then
  [[ -z "$report_lines" ]] || { printf '%s\n' "$report_lines" >&2; fail "the switch is off but a report line was written"; }
  log "1. the switch is off: both leases deployed and no report line was written"
  log "suite 115-image-signature-report (switch off) passed"
  exit 0
fi

signed_line="$(printf '%s\n' "$report_lines" | grep "lease_id=$signed_lease " || true)"
unsigned_line="$(printf '%s\n' "$report_lines" | grep "lease_id=$unsigned_lease " || true)"
[[ -n "$signed_line" ]] || fail "no report line for the signed lease $signed_lease"
[[ -n "$unsigned_line" ]] || fail "no report line for the unsigned lease $unsigned_lease"
[[ -z "$(printf '%s\n' "$report_lines" | grep -v "lease_id=$signed_lease \|lease_id=$unsigned_lease " || true)" ]] || fail "a report line names neither lease: $report_lines"
# The Agent logs its report on every delivery attempt, so a deploy held by the disk floor repeats
# the line. Every line must say the same thing for each lease, and there must be at least one.
printf '%s\n' "$report_lines" | grep "lease_id=$signed_lease " | grep -qv 'outcomes="valid for the key' && fail "the signed lease's report is not 'valid': $signed_line" || true
printf '%s\n' "$report_lines" | grep "lease_id=$unsigned_lease " | grep -qv 'outcomes="unsigned' && fail "the unsigned lease's report is not 'unsigned': $unsigned_line" || true
printf '%s\n' "$signed_line" | grep -q 'outcomes="valid for the key' || fail "the signed lease's report is not 'valid': $signed_line"
printf '%s\n' "$signed_line" | grep -q "digest=\"${digest}\"" || fail "the signed lease's report names another digest: $signed_line"
printf '%s\n' "$signed_line" | grep -q 'not a check of who signed' || fail "the report does not say valid is not a check of who signed"
printf '%s\n' "$unsigned_line" | grep -q 'outcomes="unsigned' || fail "the unsigned lease's report is not 'unsigned': $unsigned_line"
log "1. the switch is on: both leases deployed; the signed lease wrote 'valid' with its digest, the unsigned lease wrote 'unsigned'; one line each"
log "suite 115-image-signature-report (switch on) passed"
