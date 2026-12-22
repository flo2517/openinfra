#!/usr/bin/env bash
# Suite 92: the Terraform apply path against a live stack (ADR-062 Stage E, #346).
#
# The openinfra_workload resource is applied with terraform/provider-openinfra/e2e/run.sh:
# create, a read-back of the lease id, a plan that must show no change, then destroy.
# terraform runs from the official hashicorp/terraform image, pinned by digest,
# with host networking, so the provider reaches the chain on loopback.
#
# Placement: as in suite 70, the other dev provider Agents are stopped for the
# run, so the suite's own pull-mode Agent is the only schedulable candidate. After the
# run the lease's provider, read from the chain, must be that Agent. On failure the
# placement decision and the Agent's last log lines are printed.
#
# Needs the Compose stack (`make dev-up`), the same as suites 60 and 70.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent
ensure_shared_binaries

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
# hashicorp/terraform:1.9.8, pinned by the digest of its manifest list.
tf_image="hashicorp/terraform@sha256:18f9986038bbaf02cf49db9c09261c778161c51dcc7fb7e355ae8938459428cd"

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

log "building tenantctl and mailbox"
( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl && go build -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox )
tenantctl="$E2E_BIN_DIR/tenantctl"

# --- the candidate set: only this suite's Agent may take the lease -------------
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null \
    || fail "could not stop $svc -- the placement check needs it down"
  svc_provider_id="$(psql_exec "SELECT provider_id FROM providers WHERE agent_endpoint='https://${svc}:50052' ORDER BY registered_at DESC LIMIT 1;" | tr -d '[:space:]' || true)"
  if [[ "$svc_provider_id" =~ ^[0-9a-f]{64}$ ]]; then
    wait_until 120 5 "provider $svc's heartbeat TTL expires" \
      heartbeat_ttl_expired "$svc_provider_id" \
      || fail "provider $svc's heartbeat never expired after stop"
  fi
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
  log "stopped for this suite: ${stopped_services[*]} (cleanup restores them)"
fi

# --- the chain spec, the mailbox and the pull-mode Agent (as suite 70) ----------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export for openinfra-dev failed"

mailbox_port=28081
mailbox_log="$test_dir/mailbox.log"
( "$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 ) \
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

agent_dir="$(mktemp -d)"
agent_port=50132
# A per-run zone: the Agent declares it, and the workload asks for it, so the
# chain can only place the lease on this Agent (stopped Agents stay on chain).
zone_92="e2e-92-$(date +%s)-$RANDOM"
provider_id="$(E2E_AGENT_ZONE="$zone_92" start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" "http://127.0.0.1:${mailbox_port}" | tail -n 1)" \
  || fail "pull agent failed to join/start (see $agent_dir/start.log)"
register_cleanup "kill \"\$(cat '$agent_dir/agent.pid' 2>/dev/null)\" >/dev/null 2>&1 || true"
# The lease's provider is the Agent's ACCOUNT (a T::AccountId, as suite 70 reads it
# with agent-cli account), which is not the join's provider id. Compare with the account.
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)" || fail "agent-cli account failed for the pull Agent"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "agent-cli account did not print a 64-hex account: '$agent_account'"
log "pull agent joined as $provider_id in zone $zone_92 (mailbox http://127.0.0.1:${mailbox_port}, port $agent_port)"

wait_until 120 2 "the Agent's encryption key publication (start.log)" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the Agent never published its encryption key (see $agent_dir/start.log)"

# --- the tenant wallet and the Terraform run --------------------------------
tenant_key="$test_dir/tenant.key"
# A throwaway 32-byte seed, made as suite 95 makes its storage key; object key reads it.
(umask 077 && head -c 32 /dev/urandom > "$tenant_key")
"$tenantctl" object key --key "$tenant_key" >/dev/null || fail "tenantctl object key could not read the tenant key"
# The tenant signs schedule_workload and pays its fee, so the account needs funds
# (suite 70 does the same with fund-dev-providers.sh on the dev chain).
tenant_account="$("$tenantctl" account --wallet "$tenant_key")" || fail "tenantctl account failed for the tenant wallet"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "tenantctl account did not print a 64-hex account: '$tenant_account'"
tenant_fund_output="$(SUBSTRATE_RPC_URL="$chain_rpc" \
  "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite92-tenant" 2>&1)" \
  || fail "fund-dev-providers.sh failed for the tenant ($tenant_account): $tenant_fund_output"
grep -q "funded" <<<"$tenant_fund_output" || fail "the funding script did not report funding: $tenant_fund_output"
log "tenant funded ($tenant_account)"
export OPENINFRA_KEYSTORE_PASSPHRASE="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"

# terraform from the official image: a shim on PATH runs it with host networking,
# as the invoking user, with the suite's folder mounted at the same path.
mkdir -p "$test_dir/bin"
cat > "$test_dir/bin/terraform" <<SHIM
#!/usr/bin/env bash
exec docker run --rm --network host --user "\$(id -u):\$(id -g)" \\
  -e HOME="$test_dir" -e TF_IN_AUTOMATION=1 -e CHECKPOINT_DISABLE=1 \\
  -e TF_CLI_CONFIG_FILE -e OPENINFRA_KEYSTORE_PASSPHRASE \\
  -v "$test_dir:$test_dir" -w "\$PWD" "$tf_image" "\$@"
SHIM
chmod 0755 "$test_dir/bin/terraform"

lease_file="$test_dir/lease.id"
# Between apply and destroy, wait for what a user would see: the lease Active on the
# finalized chain, and the Agent's deploy confirmation (its container is running).
before_destroy="$test_dir/before-destroy.sh"
cat > "$before_destroy" <<HOOK
#!/usr/bin/env bash
lease="\$1"
deadline=\$((SECONDS + 240))
until "$tenantctl" status --chain "$chain_rpc" --lease-id "\$lease" 2>&1 | grep -q '^state: *Active'; do
  if (( SECONDS >= deadline )); then
    echo "lease \$lease did not become Active within 240 s" >&2
    "$tenantctl" status --chain "$chain_rpc" --lease-id "\$lease" >&2 2>&1 || true
    grep -E "ERROR|WARN|deploy|container|executor|spec" "$agent_dir/start.log" | grep -v "GPU discovery\|bandwidth usage\|scan cycle" | tail -n 80 >&2 || true
    exit 1
  fi
  sleep 5
done
echo "[92-terraform-apply] lease \$lease is Active on the finalized chain"
deadline=\$((SECONDS + 240))
until grep -q "deploy confirmation landed on chain" "$agent_dir/start.log"; do
  if (( SECONDS >= deadline )); then
    echo "the Agent never confirmed the deployment (container not running) within 240 s" >&2
    grep -E "ERROR|WARN|deploy|container|executor|spec" "$agent_dir/start.log" | grep -v "GPU discovery\|bandwidth usage\|scan cycle" | tail -n 80 >&2 || true
    exit 1
  fi
  sleep 5
done
echo "[92-terraform-apply] the Agent confirmed the deployment: container running"
HOOK
chmod 0755 "$before_destroy"
# The container the Terraform workload runs: pause sits idle with no privileges (suite 00's
# reason). alpine's shell exits at once without a terminal. The digest is read here, not
# hard-coded, so the pinned reference is the one the runner pulled.
e2e_image="registry.k8s.io/pause:3.9"
docker pull -q "$e2e_image" >/dev/null || fail "could not pull $e2e_image"
e2e_image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$e2e_image")"
[[ "$e2e_image_ref" == *@sha256:* ]] || fail "no digest for $e2e_image (got '$e2e_image_ref')"
log "terraform workload image: $e2e_image_ref"
tf_status=0
PATH="$test_dir/bin:$PATH" TMPDIR="$test_dir" \
  OPENINFRA_E2E_WALLET="$tenant_key" \
  OPENINFRA_E2E_MAILBOX="http://127.0.0.1:${mailbox_port}" \
  OPENINFRA_E2E_CHAIN="$chain_rpc" \
  OPENINFRA_E2E_ZONE="$zone_92" \
  OPENINFRA_E2E_LEASE_FILE="$lease_file" \
  OPENINFRA_E2E_BEFORE_DESTROY="$before_destroy" \
  OPENINFRA_E2E_IMAGE="$e2e_image_ref" \
  bash "$repo_root/terraform/provider-openinfra/e2e/run.sh" || tf_status=$?

# --- placement: the chain's provider for the lease must be this Agent ----------
if [[ ! -s "$lease_file" ]]; then
  echo "--- the Agent's last log lines ---" >&2
  tail -n 40 "$agent_dir/start.log" >&2 || true
  fail "terraform did not record a lease (exit $tf_status); the run never got a placement"
fi
lease_id="$(tr -d '[:space:]' < "$lease_file")"
status_out="$("$tenantctl" status --chain "$chain_rpc" --lease-id "$lease_id" 2>&1 || true)"
placed_on="$(grep -oE 'provider: +[0-9a-f]+' <<<"$status_out" | grep -oE '[0-9a-f]+$' || true)"
log "placement decision: lease $lease_id on provider ${placed_on:-unknown}, this suite's Agent account is $agent_account (provider id $provider_id)"
if [[ "$placed_on" != "$agent_account" ]]; then
  echo "$status_out" >&2
  echo "placement diagnostics: zone $zone_92, Agent zone line: $(grep -E '^  zone:' "$agent_dir/config.yaml" 2>/dev/null || echo '<none>')" >&2
  echo "placement diagnostics: the workload asked for zone '$zone_92'; the chain's own offer for this Agent is in its start.log (DeclareAttributes lines below)" >&2
  grep -E "DeclareAttributes|declare_attributes|zone" "$agent_dir/start.log" 2>/dev/null | tail -n 8 >&2 || true
  echo "--- the Agent's last log lines ---" >&2
  tail -n 40 "$agent_dir/start.log" >&2 || true
  fail "lease $lease_id went to provider '${placed_on:-unknown}', not this suite's Agent account $agent_account"
fi

if [[ "$tf_status" -ne 0 ]]; then
  echo "--- the pull Agent's start.log tail (why the lease did not go Active) ---" >&2
  tail -n 60 "$agent_dir/start.log" >&2 || true
fi
[[ "$tf_status" -eq 0 ]] || fail "terraform run failed (exit $tf_status) after placement on this Agent"
log "PASS: terraform apply, read-back, no-change plan and destroy on this suite's Agent"
