#!/usr/bin/env bash
# Suite 108: a VM through the normal path, on a host Agent beside the Compose stack.
#
# First run: setup, one host Agent with the VM option on (run as root through sudo, since a VM
# backend needs it), a plain VM start through the tenant's signed lease, the VM seen running,
# and the tenant's signed stop, after which no VMM is left. The VH48 row (restart with the option
# off and the VM settings removed) comes after this one passes.
#
# Needs: /dev/kvm usable by root, cloud-hypervisor and its firmware in the places the workflow
# installs them (/usr/local/bin, /usr/local/share/openinfra-vm). The workflow sets all of that.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane
ensure_shared_binaries

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
# The tenant client and the mailbox are not in the shared build: this suite builds them, as 101 does.
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"
test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# dump_isolation <label> -- the isolation table as root (the Agent's user) and as the runner, for a diagnosis.
dump_isolation() {
  log "isolation table $1, as root:"
  sudo -n nft list table inet openinfra_isolation 2>&1 | sed 's/^/  /' || true
  log "isolation table $1, as the runner:"
  nft list table inet openinfra_isolation 2>&1 | sed 's/^/  /' || true
}

# --- row 0: the prerequisites of a VM host ------------------------------------------------------
sudo -n test -w /dev/kvm || fail "row 0: /dev/kvm is not usable by root"
[[ -x /usr/local/bin/cloud-hypervisor ]] || fail "row 0: cloud-hypervisor is not installed"
[[ -f /usr/local/share/openinfra-vm/hypervisor-fw ]] || fail "row 0: the VM firmware is not installed"
log "row 0: /dev/kvm, cloud-hypervisor and the firmware are in place"

# --- the isolation table, loaded for this Agent's VM range (once, before it starts) -------------
export OPENINFRA_AGENT_VM_ENABLED=true
export OPENINFRA_AGENT_VM_SUBNET=10.203.0.0/24
export OPENINFRA_AGENT_VM_ID_RANGE=61000-61063
export OPENINFRA_AGENT_VM_FIRMWARE=/usr/local/share/openinfra-vm/hypervisor-fw
sudo -E "$E2E_BIN_DIR/agent-cli" network-policy apply --allow 10.0.0.0/8 \
  >"$test_dir/policy.out" 2>&1 || { cat "$test_dir/policy.out" >&2; fail "row 0: network-policy apply failed"; }
log "row 0: the isolation table is loaded for the VM range"
# The compose service workload-network-policy re-applies the table every 10 s with the range it was
# started with. The stack came up before this suite set the range, so its table has no VM rule and
# would replace this one: recreate that service with the range now exported.
"${compose[@]}" up -d --no-deps --force-recreate workload-network-policy >"$test_dir/watcher.out" 2>&1 \
  || { cat "$test_dir/watcher.out" >&2; fail "row 0: could not restart the workload policy watcher with the VM range"; }
dump_isolation "after row 0"

# --- the tenant, its funds and the mailbox ------------------------------------------------------
tenant_seed="$test_dir/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"
tenant_account="$("$tenantctl" account --wallet "$tenant_seed")" || fail "tenantctl account failed"
"$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite108-tenant" >"$test_dir/fund.out" 2>&1 \
  || { cat "$test_dir/fund.out" >&2; fail "fund-dev-providers.sh failed for the tenant"; }

mailbox_port=28108
("$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 16 --sweep-secs 10) \
  >"$test_dir/mailbox.log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"

# --- row 1: one host Agent, VM option on, joined like any provider ------------------------------
export E2E_AGENT_WRAPPER="sudo -E --preserve-env=OPENINFRA_AGENT_VM_ENABLED,OPENINFRA_AGENT_VM_SUBNET,OPENINFRA_AGENT_VM_ID_RANGE,OPENINFRA_AGENT_VM_FIRMWARE"
agent_dir="$test_dir/vm-agent"
provider_id="$(start_provider_agent "$agent_dir" 18108)" \
  || { tail -60 "$agent_dir/start.log" >&2 2>/dev/null || true; fail "row 1: the host Agent did not join"; }
log "row 1: the host Agent joined as provider $provider_id with the VM option on"

dump_isolation "before row 2"
# --- row 2: the plain VM start through the tenant's signed lease --------------------------------
workload="$(uuidgen)"
vm_url="https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261211/ubuntu-24.04-minimal-cloudimg-amd64.img"
vm_sha="998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60"
submit_out="$test_dir/tenant-submit.out"
set +e
"$tenantctl" submit \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --vm-image-url "$vm_url" --vm-image-sha256 "$vm_sha" --requires-vm \
  --workload-id "$workload" \
  --cpu-millicores 1000 --ram-mb 512 --storage-gb 1 \
  --duration-blocks 20000 \
  --wait-secs 300 >"$submit_out" 2>&1
submit_rc=$?
set -e
if [[ "$submit_rc" != "0" ]]; then
  dump_isolation "at the row 2 failure"
  cat "$submit_out" >&2; tail -60 "$agent_dir/start.log" >&2 || true
  log "rows 3 and later: not run, row 2 failed"
  fail "row 2: tenantctl submit failed (rc=$submit_rc)"
fi
lease="$(sed -n 's/^lease: *//p' "$submit_out" | head -1)"
[[ "$lease" =~ ^[0-9]+$ ]] || fail "row 2: tenantctl did not report a lease id (see $submit_out)"
log "row 2: the VM is submitted on lease $lease"

vm_running() {
  sudo pgrep -f 'cloud-hypervisor' >/dev/null 2>&1
}
wait_until 600 15 "the VMM of lease $lease runs" vm_running \
  || { tail -80 "$agent_dir/start.log" >&2 || true; fail "row 2: no VMM runs for lease $lease"; }
log "row 2: a cloud-hypervisor process runs for the VM"

# --- row 3: the tenant's signed stop; no VMM is left --------------------------------------------
stop_out="$test_dir/tenant-stop.out"
set +e
"$E2E_BIN_DIR/tenantctl" stop \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --lease-id "$lease" \
  --wait-secs 300 >"$stop_out" 2>&1
stop_rc=$?
set -e
[[ "$stop_rc" == "0" ]] || { cat "$stop_out" >&2; fail "row 3: the tenant's stop did not complete (rc=$stop_rc)"; }
no_vmm() { ! sudo pgrep -f 'cloud-hypervisor' >/dev/null 2>&1; }
wait_until 300 10 "no VMM is left after lease $lease" no_vmm \
  || { tail -80 "$agent_dir/start.log" >&2 || true; fail "row 3: a VMM is still running after the stop"; }
log "row 3: the stop completed and no VMM is left"
log "suite 108 first run: rows 0 to 3 passed"
