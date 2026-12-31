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

# --- preflight: everything the rows below need on this runner, checked before any stack or VM work.
# Every missing piece is reported in one go, so one failed run shows them all.
# The image's source on the public web, and its digest. The runner downloads it once and serves it
# from its own HTTPS server (below), with an Ed25519 chain. Public image hosts use RSA chains (ADR-048
# Amendment 1): rows 2d (Ubuntu, a whole download) and 2f (Debian, a refused redirect) cover those.
vm_source_url="https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261211/ubuntu-24.04-minimal-cloudimg-amd64.img"
vm_sha="998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60"
# The image's virtual size is 3.5 GiB (3758096384 bytes). The Agent refuses a VM whose image is larger than the ordered
# storage, so the VM orders 4 GB. Storage is priced at 0 in these rows, so the charge does not change.
vm_firmware="${OPENINFRA_AGENT_VM_FIRMWARE:-/usr/local/share/openinfra-vm/hypervisor-fw}"
preflight_missing=()
need() { # need <description> <command...>: records the failure, runs on
  local what="$1"; shift
  "$@" >/dev/null 2>&1 || preflight_missing+=("$what")
}
need "/dev/kvm is writable by root" sudo -n test -w /dev/kvm
need "the kernel offers Landlock" grep -q landlock /sys/kernel/security/lsm
need "cloud-hypervisor is installed and executable" test -x /usr/local/bin/cloud-hypervisor
need "cloud-hypervisor runs (--version)" /usr/local/bin/cloud-hypervisor --version
need "the VM firmware is at $vm_firmware" test -f "$vm_firmware"
need "nft is installed" command -v nft
need "root can list nftables tables" sudo -n nft list tables
need "ip is installed" command -v ip
need "pgrep and pkill are installed" bash -c 'command -v pgrep && command -v pkill'
need "uuidgen is installed" command -v uuidgen
need "curl is installed" command -v curl
need "sudo runs without a password" sudo -n true
need "the VM image URL answers (HEAD)" curl -sfIL --max-time 60 -o /dev/null "$vm_source_url"
need "python3 is installed" command -v python3
need "openssl is installed" command -v openssl
free_kib="$(df -Pk /tmp | awk 'NR==2 {print $4}')"
if [[ "${free_kib:-0}" -lt $((3 * 1024 * 1024)) ]]; then
  preflight_missing+=("at least 3 GiB free under /tmp (have $((${free_kib:-0} / 1024)) MiB)")
fi
if [[ "${#preflight_missing[@]}" -gt 0 ]]; then
  printf 'preflight: %s\n' "${preflight_missing[@]}" >&2
  fail "preflight: ${#preflight_missing[@]} requirement(s) missing on this runner (listed above)"
fi
log "preflight: every requirement of suite 108 is here"

require_stack_up postgres redis blockchain-node control-plane
ensure_shared_binaries

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
# The tenant client and the mailbox are not in the shared build: this suite builds them, as 101 does.
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"
# killchain reads a lease's escrow on the finalized head (as suite 112 builds it).
if [[ ! -x "$E2E_BIN_DIR/killchain" ]]; then
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/killchain" ./cmd/killchain ) || fail "could not build cmd/killchain"
fi
test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# dump_isolation <label> -- the isolation table as root (the Agent's user) and as the runner, for a diagnosis.
dump_isolation() {
  log "isolation table $1, as root:"
  sudo -n nft list table inet openinfra_isolation 2>&1 | sed 's/^/  /' || true
  log "isolation table $1, as the runner:"
  nft list table inet openinfra_isolation 2>&1 | sed 's/^/  /' || true
}

# no_agent_running: true once no host Agent is left (rows 3b and 4 use it)
no_agent_running() { ! sudo pgrep -f "agent-cl[i] start" >/dev/null 2>&1; }

# --- row 4: with VMs off and no VMM running, a start removes this host's VM tables -------------
# A function, so it also runs after a row 2 failure: it needs no VM to have started.
row4_vms_off() {
sudo -n pkill -f "agent-cl[i] start" || true
wait_until 30 2 "the VM host's Agent has stopped" no_agent_running \
  || fail "row 4: the VM host's Agent did not stop"
off_dir="$test_dir/off-agent"
off_provider="$(OPENINFRA_AGENT_VM_ENABLED=false E2E_AGENT_CHAIN_MODE=pull E2E_AGENT_CHAIN_SPEC="$chain_spec_path" \
  start_provider_agent "$off_dir" 18109)" \
  || { tail -60 "$off_dir/start.log" >&2 2>/dev/null || true; fail "row 4: the VM-off Agent did not join"; }
if sudo -n nft list tables | grep -q '^table inet openinfra_vm_'; then
  sudo -n nft list tables >&2
  echo "row 4: the shared VM folder (what holds capacity):" >&2
  sudo -n ls -la /var/lib/openinfra-vm >&2 || true
  echo "row 4: the VM-off Agent's words on its VM tables:" >&2
  grep -E "VM tables|VM table" "$off_dir/start.log" >&2 || echo "(none in $off_dir/start.log)" >&2
  fail "row 4: a VM table is still loaded after a start with VMs off"
fi
log "row 4: the VM-off Agent ($off_provider) started and no VM table is left"
}

# --- the VM image, served by this runner over HTTPS with an Ed25519 chain -----------------------
# The Agent fetches it as a customer would: by URL, through its own client, checked against the
# digest. Its trust comes from one root file the operator names (OPENINFRA_AGENT_VM_IMAGE_TRUST_ROOT),
# and that root is Ed25519, as the Agent's ED25519-only rule requires. The server listens on one
# routable address (the Agent refuses reserved ranges), which is local to this runner: the route is
# checked before anything starts, and the address and the name are removed at the end.
image_host="images.openinfra-e2e.test"
image_addr="203.0.114.7"
image_port=8443
image_dir="$(mktemp -d /tmp/openinfra-image.XXXXXX)"
register_cleanup "rm -rf '$image_dir'"
mkdir -p "$image_dir/www"
curl -fsSL --max-time 1800 -o "$image_dir/www/ubuntu.qcow2" "$vm_source_url" \
  || fail "image: could not download the VM image from its source"
echo "$vm_sha  $image_dir/www/ubuntu.qcow2" | sha256sum -c - >/dev/null \
  || fail "image: the downloaded VM image does not match its digest"
(
  cd "$image_dir"
  openssl genpkey -algorithm ED25519 -out ca.key 2>/dev/null
  openssl req -x509 -key ca.key -subj "/CN=openinfra e2e image CA" -days 2 \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem
  openssl genpkey -algorithm ED25519 -out leaf.key 2>/dev/null
  openssl req -new -key leaf.key -subj "/CN=$image_host" -out leaf.csr
  printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' \
    "$image_host" >leaf.ext
  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile leaf.ext -out leaf.pem 2>/dev/null
) || fail "image: could not make the test certificate chain"
cat >"$image_dir/serve.py" <<'PY'
import functools, http.server, ssl, sys
addr, port, root, cert, key = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
httpd = http.server.ThreadingHTTPServer((addr, port), functools.partial(http.server.SimpleHTTPRequestHandler, directory=root))
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
PY
# the address: a dummy interface if the runner has the module, else an alias on loopback; both are local
if sudo -n ip link add openinfra-img0 type dummy 2>/dev/null && sudo -n ip link set openinfra-img0 up; then
  image_dev=openinfra-img0
  register_cleanup "sudo -n ip link del openinfra-img0 2>/dev/null || true"
else
  image_dev=lo
fi
sudo -n ip addr add "$image_addr/32" dev "$image_dev" || fail "image: could not add $image_addr on $image_dev"
register_cleanup "sudo -n ip addr del $image_addr/32 dev $image_dev 2>/dev/null || true"
route="$(ip route get "$image_addr" 2>/dev/null | head -1)"
case "$route" in
  "local $image_addr "*|*"dev $image_dev "*) ;;
  *) fail "image: the route to $image_addr is not local (got: ${route:-nothing})" ;;
esac
echo "$image_addr $image_host" | sudo -n tee -a /etc/hosts >/dev/null || fail "image: could not name the image host"
register_cleanup "sudo -n sed -i '/ $image_host\$/d' /etc/hosts 2>/dev/null || true"
[[ "$(getent hosts "$image_host" | awk '{print $1}')" == "$image_addr" ]] || fail "image: $image_host does not resolve to $image_addr"
(cd "$image_dir" && exec python3 serve.py "$image_addr" "$image_port" "$image_dir/www" "$image_dir/leaf.pem" "$image_dir/leaf.key") \
  >"$image_dir/serve.log" 2>&1 &
image_pid=$!
register_cleanup "kill $image_pid >/dev/null 2>&1 || true"
for _ in $(seq 1 20); do
  timeout 5 openssl s_client -connect "$image_addr:$image_port" -servername "$image_host" -CAfile "$image_dir/ca.pem" \
    -verify_return_error -tls1_3 -groups X25519 -sigalgs ed25519 </dev/null 2>/dev/null | grep -q "Verify return code: 0" && break
  sleep 1
done
timeout 5 openssl s_client -connect "$image_addr:$image_port" -servername "$image_host" -CAfile "$image_dir/ca.pem" \
  -verify_return_error -tls1_3 -groups X25519 -sigalgs ed25519 </dev/null 2>/dev/null | grep -q "Verify return code: 0" \
  || fail "image: the image server does not answer the Agent's ED25519-only offer"
# the Agent's root: an operator-owned file in a folder root owns, as an operator would install it
sudo -n install -d -m 0755 -o root -g root /var/lib/openinfra-e2e || fail "image: could not make the root folder"
sudo -n install -m 0644 -o root -g root "$image_dir/ca.pem" /var/lib/openinfra-e2e/image-trust-root.pem \
  || fail "image: could not install the trust root"
register_cleanup "sudo -n rm -rf /var/lib/openinfra-e2e"
export OPENINFRA_AGENT_VM_IMAGE_TRUST_ROOT=/var/lib/openinfra-e2e/image-trust-root.pem
vm_url="https://$image_host:$image_port/ubuntu.qcow2"
log "image: served at $vm_url from $image_dev ($image_addr) with an Ed25519 chain"

# --- row 0: the prerequisites of a VM host ------------------------------------------------------
sudo -n test -w /dev/kvm || fail "row 0: /dev/kvm is not usable by root"
[[ -x /usr/local/bin/cloud-hypervisor ]] || fail "row 0: cloud-hypervisor is not installed"
[[ -f /usr/local/share/openinfra-vm/hypervisor-fw ]] || fail "row 0: the VM firmware is not installed"
log "row 0: /dev/kvm, cloud-hypervisor and the firmware are in place"
# The start refuses IPv4 forwarding off (the boot proof turns it on the same way).
sudo -n sysctl -w net.ipv4.ip_forward=1 >/dev/null || fail "row 0: could not turn IPv4 forwarding on"
[[ "$(cat /proc/sys/net/ipv4/ip_forward)" == "1" ]] || fail "row 0: IPv4 forwarding is still off"
# The deploy reserves the disk limit for the VM and for its download: 2 x 8 GiB must fit.
free_vm_disk="$(df -B1 --output=avail /var/lib 2>/dev/null | tail -1 | tr -d ' ')"
[[ "${free_vm_disk:-0}" -ge 17179869184 ]] || fail "row 0: less than 16 GiB free under /var/lib for the VM disks (${free_vm_disk:-?} bytes)"

# --- the isolation table, loaded for this Agent's VM range (once, before it starts) -------------
export OPENINFRA_AGENT_VM_ENABLED=true
# the VM slots: the default is 0, which refuses every VM ("VM workloads are disabled on this Agent")
export OPENINFRA_AGENT_MAX_VM_WORKLOADS=2
export OPENINFRA_AGENT_VM_SUBNET=10.203.0.0/24
export OPENINFRA_AGENT_VM_ID_RANGE=61000-61063
export OPENINFRA_AGENT_VM_FIRMWARE=/usr/local/share/openinfra-vm/hypervisor-fw
# the boot proof sets the serial log too: the guest's own boot lines are the first thing to read
export OPENINFRA_AGENT_VM_SERIAL_LOG=1
# the default limit is 20 GiB, reserved in full while an image downloads: this runner keeps 8 GiB
export OPENINFRA_AGENT_VM_DISK_LIMIT_BYTES=8589934592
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
export E2E_AGENT_WRAPPER="sudo -E --preserve-env=OPENINFRA_AGENT_VM_IMAGE_TRUST_ROOT,OPENINFRA_AGENT_VM_ENABLED,OPENINFRA_AGENT_MAX_VM_WORKLOADS,OPENINFRA_AGENT_VM_SUBNET,OPENINFRA_AGENT_VM_ID_RANGE,OPENINFRA_AGENT_VM_FIRMWARE,OPENINFRA_AGENT_VM_SERIAL_LOG,OPENINFRA_AGENT_VM_DISK_LIMIT_BYTES"
agent_dir="$test_dir/vm-agent"
# Pull mode, as suite 110 runs its Agents and as the product defaults to: the Agent publishes its
# offer on chain and takes its leases from the mailbox the tenant names. Its chain spec is the dev
# chain's, exported as suite 110 does.
ensure_chainverify_tool || fail "row 1: the chainverify tool cannot be built"
peer_id="$(blockchain_node_peer_id)" || fail "row 1: cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$peer_id" \
  || fail "row 1: chain spec export failed"
provider_id="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_CHAIN_MODE=pull E2E_AGENT_CHAIN_SPEC="$chain_spec_path" E2E_AGENT_MAILBOXES="http://127.0.0.1:${mailbox_port}" \
  start_provider_agent "$agent_dir" 18108)" \
  || { tail -60 "$agent_dir/start.log" >&2 2>/dev/null || true; fail "row 1: the host Agent did not join"; }
log "row 1: the host Agent joined as provider $provider_id with the VM option on"
# The offer is on chain, with the VM capability, before any lease is submitted. The Announce step makes an
# offer before DeclareAttributes sets virtualization_capable, and the chain refuses a VM order until it is set.
agent_account="$(cd "$agent_dir" && ${E2E_AGENT_WRAPPER:-} "$E2E_BIN_DIR/agent-cli" account)" \
  || fail "row 1: agent-cli account failed"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "row 1: the Agent's account is not 64 hex: '$agent_account'"
wait_until_reporting 180 5 "the VM host's on-chain resource offer" --fatal 3 -- \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_account" --require-vm \
  || fail "row 1: the on-chain resource offer with the VM capability never landed (account $agent_account)"
log "row 1: the offer of account $agent_account is on chain"
# log_fees <when>: the Agent's own account of its fees (ADR-044 Amendment 11): what is free, what it keeps to end
# its open orders, and from how much it takes a new one. The Agent writes it once a minute.
log_fees() {
  log "fees $1: $(sudo -n cat "$agent_dir/.openinfra-state-fees.json" 2>/dev/null || echo "not written yet")"
}
log_fees "after the join"

dump_isolation "before row 2"
# --- row 2: the plain VM start through the tenant's signed lease --------------------------------
workload="$(uuidgen)"
submit_out="$test_dir/tenant-submit.out"
set +e
"$tenantctl" submit \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --vm-image-url "$vm_url" --vm-image-sha256 "$vm_sha" --requires-vm \
  --workload-id "$workload" \
  --cpu-millicores 1000 --ram-mb 512 --storage-gb 4 \
  --duration-blocks 20000 \
  --wait-secs 300 >"$submit_out" 2>&1
submit_rc=$?
set -e
if [[ "$submit_rc" != "0" ]]; then
  dump_isolation "at the row 2 failure"
  cat "$submit_out" >&2; tail -60 "$agent_dir/start.log" >&2 || true
  log "rows 3 to 3b and 4 need the VM: row 4 runs alone after the failure"
  set +e
  row4_vms_off
  row4_rc=$?
  set -e
  [[ "$row4_rc" == "0" ]] && log "row 4 passed after the row 2 failure"
  fail "row 2: tenantctl submit failed (rc=$submit_rc); row 4 rc=$row4_rc"
fi
lease="$(sed -n 's/^lease: *//p' "$submit_out" | head -1)"
[[ "$lease" =~ ^[0-9]+$ ]] || fail "row 2: tenantctl did not report a lease id (see $submit_out)"
log "row 2: the VM is submitted on lease $lease"
# The escrow reserves the max charge from the tenant, so the tenant is funded for it first (as suite 110 does).
# The tenant holds the reservations of every lease open at once (row 2 at 200000, row 2e at 10000,
# row 3b at 600), with the fees and deposits. A customer amount; the default funding is too small.
FUND_AMOUNT=250000 "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite108-tenant-escrow" >"$test_dir/fund-escrow.out" 2>&1 \
  || { cat "$test_dir/fund-escrow.out" >&2; fail "row 2: could not fund the tenant for the escrow"; }
"$tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$lease" --provider "$agent_account" \
  --max-charge 200000 --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
  --cpu-millicores 1000 --ram-mb 512 --storage-gb 4 --network-mb-per-second 0 --yes >"$test_dir/escrow.out" 2>&1 \
  || { cat "$test_dir/escrow.out" >&2; fail "row 2: the escrow of lease $lease could not be funded"; }

vm_running() {
  sudo pgrep -f 'cloud-h[y]pervisor' >/dev/null 2>&1
}
# The Agent's own words for a refused VM, so the first refusal is seen at once (not after a timeout).
vm_refusal() {
  sudo -n grep -E "deploy hook refused|could not start|VM workloads are disabled|reservation refused|not enough free disk|the VM backend is refused|executor refused|VM image is refused|could not be fetched" \
    "$agent_dir/start.log" 2>/dev/null | tail -5 || true
}
row2_wait_for_vmm() {
  local i refusal
  for i in $(seq 1 40); do
    vm_running && return 0
    refusal="$(vm_refusal)"
    if [[ -n "$refusal" ]]; then
      echo "row 2: the Agent refused the VM of lease $lease:" >&2
      echo "$refusal" >&2
      return 1
    fi
    sleep 15
  done
  return 1
}
if ! row2_wait_for_vmm; then
  tail -40 "$agent_dir/start.log" >&2 || true
  log "rows 3 to 3b need the VM: row 4 runs alone after the failure"
  set +e
  row4_vms_off
  row4_rc=$?
  set -e
  fail "row 2: no VMM runs for lease $lease (the Agent's reason is above); row 4 rc=$row4_rc"
fi
log "row 2: a cloud-hypervisor process runs for the VM"

# --- row 2b: the VM's rule stays in its own table through the watcher's reloads ------------------
# Security's three cases: a watcher with no range, a watcher with another range, and an nft that
# fails on `list`. Each runs for a while with the VM running; the VM's rule must be there at every
# second, and the VMM must keep running.
vm_table="openinfra_vm_61000_61063"
vm_rule_seen() {
  sudo -n nft list table inet "$vm_table" 2>/dev/null | grep -q 'meta skuid 61000-61063'
}
watch_keeps_the_rule() {  # watch_keeps_the_rule <label> <seconds> <env assignments...> -- runs the watcher
  local label="$1" seconds="$2"; shift 2
  local watch_log="$test_dir/watch-$label.log" i
  sudo -E env "$@" "$E2E_BIN_DIR/agent-cli" network-policy apply --allow 10.0.0.0/8 --watch 2 \
    >"$watch_log" 2>&1 &
  for i in $(seq 1 "$seconds"); do
    vm_rule_seen || { sudo pkill -f 'network-polic[y] apply --allow 10.0.0.0/8 --watch 2' || true; fail "row 2b ($label): the VM rule was missing at second $i (see $watch_log)"; }
    vm_running || { sudo pkill -f 'network-polic[y] apply --allow 10.0.0.0/8 --watch 2' || true; fail "row 2b ($label): the VMM stopped at second $i"; }
    sleep 1
  done
  sudo pkill -f 'network-polic[y] apply --allow 10.0.0.0/8 --watch 2' || true
  sleep 1
  log "row 2b ($label): the VM rule and the VMM held for ${seconds}s"
}
watch_keeps_the_rule "no-range" 20 -u OPENINFRA_AGENT_VM_ID_RANGE
watch_keeps_the_rule "other-range" 20 OPENINFRA_AGENT_VM_ID_RANGE=61064-61127
# An nft that fails on `list`: the watcher's own listing fails, and it must not drop the VM rule.
nft_shim="$test_dir/nft-shim"
mkdir -p "$nft_shim"
real_nft="$(command -v nft)"
printf '#!/bin/bash\nif [[ "$1" == "list" ]]; then exit 1; fi\nexec %s "$@"\n' "$real_nft" >"$nft_shim/nft"
chmod +x "$nft_shim/nft"
watch_keeps_the_rule "list-fails" 20 OPENINFRA_AGENT_VM_ID_RANGE=61000-61063 "PATH=$nft_shim:$PATH"

# --- row 2c: the VM's usage reached the chain as a charge above zero ----------------------------
# "<state> <charged>" of the lease's escrow on the finalized head; the escrow is Funded and charged.
escrow_charged_above_zero() {
  local state charged
  read -r state charged < <("$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$lease" 2>/dev/null) || return 1
  [[ "$state" == "Funded" && "$charged" -gt 0 ]]
}
# escrow_closed <lease>: the escrow reads Completed, Refunded or Degraded on the finalized head. A
# read that fails or finds no escrow is not a closed escrow.
escrow_closed() {
  local state charged
  read -r state charged < <("$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$1" 2>/dev/null) || return 1
  [[ "$state" == "Completed" || "$state" == "Refunded" || "$state" == "Degraded" ]]
}
# On failure, the state and charge as read, and the host Agent's settler and escrow lines.
host_settler_lines() {
  grep -E "partial statement|no partial statement|NOT PAID|cannot pay|escrow|payout|chain.payment" "$agent_dir/start.log" | tail -80 >&2 || true
}
wait_until 300 10 "the escrow of lease $lease to be charged above zero" escrow_charged_above_zero \
  || { echo "row 2c: escrow as read: $("$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$lease" 2>&1)" >&2; host_settler_lines; fail "row 2c: lease $lease was not charged above zero in Funded state on chain"; }
log "row 2c: lease $lease was charged on chain: $("$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$lease")"

# --- row 2c, plausibility: the charge must match what the host measured for this VM ----------
# The escrow is funded at --price-cpu 1 and --price-ram 1 (per core-second, per MB-second), with
# storage and network at 0. So the charge is CPU seconds plus RAM MB-seconds. The host measures the
# VMM's CPU time itself (never the guest), and the RAM term is the configured memory for the window.
# Bounds: the charge trails the host by at most a sample period, so it is at least half the host's
# CPU; and it is at most the host's CPU plus the configured memory for the whole window, plus slack.
# Egress and disk are not on the chain at these prices, so they are not checked here.
vmm_cpu_seconds() {
  local pid hz stat
  pid="$(ps -eo pid=,args= | awk '/cloud-hypervisor/ && !/awk/ {print $1; exit}')"
  [[ -n "$pid" && -r "/proc/$pid/stat" ]] || return 1
  hz="$(getconf CLK_TCK)"
  stat="$(cat "/proc/$pid/stat")"
  stat="${stat##*) }"
  # After the command name, field 3 (state) is the first token, so utime (14) is $12 and stime (15) $13.
  awk -v hz="$hz" '{ printf "%.2f\n", ($12 + $13) / hz }' <<< "$stat"
}
row2c_start="$(date +%s)"
# The VMM's age in seconds, from ps (elapsed time since the process started).
vmm_age_seconds() {
  local pid
  pid="$(ps -eo pid=,args= | awk '/cloud-hypervisor/ && !/awk/ {print $1; exit}')"
  [[ -n "$pid" ]] || return 1
  ps -o etimes= -p "$pid" | tr -d ' '
}
# The low bound below allows 150 s of unbilled time: on a VM younger than that it is under zero and checks
# nothing. So the VM runs for 240 s first, and at least 90 s of its 240 must then be billed.
vmm_ran_240s() { [[ "$(vmm_age_seconds || echo 0)" -ge 240 ]]; }
wait_until 300 5 "the VM has run for 240 s" vmm_ran_240s || fail "row 2c: the VM did not run for 240 s"
cpu_at_check="$(vmm_cpu_seconds)" || fail "row 2c: the VMM process of lease $lease is not found, so the charge cannot be checked"
age_at_check="$(vmm_age_seconds)" || fail "row 2c: the VMM's age cannot be read"
charged_now="$("$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$lease" 2>/dev/null | awk '{print $2}')"
# Expected: one CPU unit a core-second plus one RAM unit a MB-second for 512 MB over the VMM's age.
# The Agent looks at its leases every 60 s (POLL_EVERY in partial.rs and escrowwatch.rs), whatever the
# shorter partial_statement_secs says. The first look only sets the baseline, so up to 60 s are never
# billed, and the last statement is up to 60 s old, plus 30 s for finality. The low bound allows that
# lag; the high bound allows 10% and 10 units of slack. Too much is a fault too.
expected="$(awk -v cpu="$cpu_at_check" -v age="$age_at_check" 'BEGIN { printf "%.0f", cpu + 512 * age }')"
log "row 2c plausibility: charged=$charged_now expected=$expected host_cpu_s=$cpu_at_check age_s=$age_at_check memory_mb=512"
log_fees "after row 2c"
awk -v c="$charged_now" -v e="$expected" -v lag="$((512 * (2 * 60 + 30)))" \
  'BEGIN { lo = e - lag - 0; hi = e * 1.1 + 10; exit !(c >= lo && c <= hi) }' \
  || { host_settler_lines; fail "row 2c: the charge $charged_now is not within the expected $expected for 512 MB and one core over $age_at_check s"; }

# --- row 2d and 2e (VH84): the watcher stopped while a VM runs -------------------------------------
# The VM host needs a permanent watcher. Stopped with the rules in place, the VM goes on (2d). Stopped
# with the rules erased (nft flush ruleset), the VM is shut down within about 30 s and its disk is kept,
# and the Agent says why (2e). Restarting the watcher loads the rules again.
start_watcher() {
  "${compose[@]}" up -d --no-deps --force-recreate workload-network-policy >"$test_dir/watcher-restart.out" 2>&1 \
    || { cat "$test_dir/watcher-restart.out" >&2; fail "could not restart the workload policy watcher"; }
}
shared_loaded() { sudo -n nft list table inet openinfra_isolation >/dev/null 2>&1; }
own_loaded() { sudo -n nft list table inet "$vm_table" >/dev/null 2>&1; }
vmm_gone() { ! sudo pgrep -f 'cloud-h[y]pervisor' >/dev/null 2>&1; }
# vm_shut_down: no VM runs. The Agent's shutdown that keeps the disk ends the VM, not its VMM process, so
# each VMM is asked for its VM's state. A VMM that does not answer is not a VM that is shut down.
vm_shut_down() {
  local sock info seen=1
  vmm_gone && return 0
  while IFS= read -r sock; do
    info="$(sudo -n curl -sf --noproxy '*' --max-time 5 --unix-socket "$sock" http://localhost/api/v1/vm.info 2>/dev/null)" || return 1
    grep -Eq '"state": *"Shutdown"' <<<"$info" || return 1
    seen=0
  done < <(sudo -n find /var/lib/openinfra-vm -name api.sock 2>/dev/null)
  return "$seen"
}
# refused_for_missing_table <lease>: the Agent's refusal line for this lease names a table that is not loaded.
refused_for_missing_table() {
  awk -v id="lease_id=$1" '
    /deploy hook refused/ && /not loaded/ { for (i = 1; i <= NF; i++) if ($i == id) found = 1 }
    END { exit !found }' "$agent_dir/start.log"
}
# The VMs' own disks, in the Agent's VM folder; the Agent's work folder holds only the image cache.
disk_files() { sudo -n find /var/lib/openinfra-vm -type f -name '*.disk.qcow2' 2>/dev/null | wc -l; }

log "row 2d: the watcher is stopped with the VM running: the rules stay and the VM goes on"
"${compose[@]}" stop workload-network-policy >"$test_dir/watcher-stop.out" 2>&1 \
  || { cat "$test_dir/watcher-stop.out" >&2; fail "row 2d: could not stop the watcher"; }
sleep 25
vm_running || fail "row 2d: the VMM stopped when the watcher was stopped"
shared_loaded && own_loaded || fail "row 2d: a rule was removed when the watcher was stopped"
start_watcher
wait_until 60 5 "the shared table is loaded again after the watcher restarts" shared_loaded \
  || fail "row 2d: the watcher did not load the table again"
log "row 2d: the rules stayed and the VMM kept running with the watcher stopped"

log "row 2e: the watcher is stopped and the rules are erased: the VM is shut down, its disk kept"
disks_before="$(disk_files)"
[[ "$disks_before" -ge 1 ]] || fail "row 2e: no VM disk found under /var/lib/openinfra-vm before the erase"
"${compose[@]}" stop workload-network-policy >"$test_dir/watcher-stop2.out" 2>&1 \
  || { cat "$test_dir/watcher-stop2.out" >&2; fail "row 2e: could not stop the watcher"; }
# The whole ruleset is saved first and put back after, so the runner's other tables (Docker's
# among them) are not left erased for the rows behind this one.
sudo -n nft list ruleset >"$test_dir/ruleset-before-2e.nft" || fail "row 2e: could not save the ruleset"
sudo -n nft flush ruleset || fail "row 2e: nft flush ruleset failed"
erased_at="$(date +%s)"
wait_until 120 5 "the VM is shut down after the rules are erased" vm_shut_down \
  || { tail -60 "$agent_dir/start.log" >&2 || true; fail "row 2e: the VM still runs 120 s after the rules were erased"; }
log "row 2e: the VM was shut down $(( $(date +%s) - erased_at )) s after the rules were erased"
[[ "$(disk_files)" -ge "$disks_before" ]] || fail "row 2e: a VM disk was removed with the rules"
grep -q "not loaded" "$agent_dir/start.log" || { tail -60 "$agent_dir/start.log" >&2 || true; fail "row 2e: the Agent did not say why the VM was stopped (no 'not loaded' message)"; }
sudo -n nft flush ruleset || fail "row 2e: could not clear the rules before the restore"
sudo -n nft -f "$test_dir/ruleset-before-2e.nft" || fail "row 2e: could not restore the ruleset"
start_watcher
wait_until 60 5 "the shared table is loaded again after the watcher restarts" shared_loaded \
  || fail "row 2e: the watcher did not load the table again"
log "row 2e: the disk was kept and the Agent named the missing table"

# --- row 2d (ADR-048 Amendment 1): one whole download from a public image host through the Agent's
# own image client, digest checked. The image is the minimal Ubuntu 24.04 cloud image of the dated
# release 20240608 (238,747,648 bytes). Its SHA-256 is pinned from that release's SHA256SUMS. The
# dated directory never changes, so the pin stays valid. The live test is ignored in the unit runs.
UBUNTU_IMAGE_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release-20240608/ubuntu-24.04-minimal-cloudimg-amd64.img"
UBUNTU_IMAGE_SHA256="da21d7d27c242f79102e2943cde0cc8bbd900690297814b03b8559f3022e6957"
(
  cd "$repo_root/provider-agent" && \
  OPENINFRA_LIVE_IMAGE_URL="$UBUNTU_IMAGE_URL" OPENINFRA_LIVE_IMAGE_SHA256="$UBUNTU_IMAGE_SHA256" \
    cargo test -p agent-executor a_public_image_host_downloads_and_verifies_through_the_image_client -- --ignored --nocapture
) || fail "row 2d: the Ubuntu image did not download and verify through the Agent's image client"
log "row 2d: the Ubuntu image downloaded through the image client and its digest matched"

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
no_vmm() { ! sudo pgrep -f 'cloud-h[y]pervisor' >/dev/null 2>&1; }
wait_until 300 10 "no VMM is left after lease $lease" no_vmm \
  || { tail -80 "$agent_dir/start.log" >&2 || true; fail "row 3: a VMM is still running after the stop"; }
wait_until 300 10 "the escrow of lease $lease is closed after the stop" escrow_closed "$lease" \
  || { echo "row 3: escrow as read: $("$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$lease" 2>&1)" >&2; host_settler_lines; fail "row 3: the escrow of lease $lease is not closed after the stop"; }
log "row 3: the stop completed, no VMM is left and the escrow of lease $lease is closed"
log_fees "after row 3"
log "suite 108 first run: rows 0 to 3 passed"

# --- row 3b (VH84 case A): the watcher is late at startup; a VM is refused, then started by the retry --
# The watcher is stopped and the rules are erased; a new VM lease is submitted and funded. The Agent
# refuses its start and names the missing table in its log. The watcher is started again, and the
# Agent's retry starts the VM.
log "row 3b: the watcher is late: a VM is submitted with no rules, refused, then started by the retry"
"${compose[@]}" stop workload-network-policy >"$test_dir/watcher-stop3.out" 2>&1 \
  || { cat "$test_dir/watcher-stop3.out" >&2; fail "row 3b: could not stop the watcher"; }
sudo -n nft list ruleset >"$test_dir/ruleset-before-3b.nft" || fail "row 3b: could not save the ruleset"
sudo -n nft flush ruleset || fail "row 3b: nft flush ruleset failed"
workload2="$(uuidgen)"
set +e
"$tenantctl" submit \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --vm-image-url "$vm_url" --vm-image-sha256 "$vm_sha" --requires-vm \
  --workload-id "$workload2" \
  --cpu-millicores 1000 --ram-mb 512 --storage-gb 4 \
  --duration-blocks 20000 \
  --wait-secs 60 >"$test_dir/tenant-submit-3b.out" 2>&1
set -e
lease2="$(sed -n 's/^lease: *//p' "$test_dir/tenant-submit-3b.out" | head -1)"
[[ "$lease2" =~ ^[0-9]+$ ]] || { cat "$test_dir/tenant-submit-3b.out" >&2; fail "row 3b: no lease id for the late-watcher VM"; }
"$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite108-tenant-3b" >"$test_dir/fund-3b.out" 2>&1 \
  || { cat "$test_dir/fund-3b.out" >&2; fail "row 3b: could not fund the tenant for the escrow"; }
"$tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$lease2" --provider "$agent_account" \
  --max-charge 600 --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
  --cpu-millicores 1000 --ram-mb 512 --storage-gb 4 --network-mb-per-second 0 --yes >"$test_dir/escrow-3b.out" 2>&1 \
  || { cat "$test_dir/escrow-3b.out" >&2; fail "row 3b: the escrow of lease $lease2 could not be funded"; }
wait_until 120 5 "the Agent refuses the VM of lease $lease2 and names the missing table" \
  refused_for_missing_table "$lease2" \
  || { tail -60 "$agent_dir/start.log" >&2 || true; fail "row 3b: the Agent did not refuse lease $lease2 with the missing table named"; }
vmm_gone || fail "row 3b: a VMM runs while the rules are missing"
log "row 3b: lease $lease2 is refused and its log line names the missing table"
sudo -n nft flush ruleset || fail "row 3b: could not clear the rules before the restore"
sudo -n nft -f "$test_dir/ruleset-before-3b.nft" || fail "row 3b: could not restore the ruleset"
start_watcher
wait_until 60 5 "the shared table is loaded again" shared_loaded || fail "row 3b: the watcher did not load the table again"
wait_until 240 10 "the retry starts the VM of lease $lease2" vm_running \
  || { tail -60 "$agent_dir/start.log" >&2 || true; fail "row 3b: the retry did not start the VM of lease $lease2"; }
log "row 3b: the retry started the VM of lease $lease2"
# A 600 escrow is used up by the first statement: the chain caps the payout at 600 and moves the
# escrow to Degraded. This row proves that capped case, and nothing else.
capped_600() {
  local st ch
  read -r st ch < <("$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$lease2" 2>/dev/null) || return 1
  [[ "$st" == "Degraded" && "$ch" == "600" ]]
}
wait_until 300 10 "lease $lease2 is capped at 600 and Degraded" capped_600 \
  || { echo "row 3b: escrow as read: $("$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$lease2" 2>&1)" >&2; host_settler_lines; fail "row 3b: lease $lease2 was not capped at 600 in Degraded state"; }
log "row 3b: lease $lease2 is Degraded with 600 charged, the capped case"
log_fees "after row 3b"
set +e
"$E2E_BIN_DIR/tenantctl" stop --wallet "$tenant_seed" --chain "$chain_rpc" --lease-id "$lease2" --wait-secs 300 >"$test_dir/tenant-stop-3b.out" 2>&1
stop3b_rc=$?
set -e
[[ "$stop3b_rc" == "0" ]] || { cat "$test_dir/tenant-stop-3b.out" >&2; fail "row 3b: the stop of lease $lease2 did not complete"; }
wait_until 300 10 "no VMM is left after lease $lease2" vmm_gone || fail "row 3b: a VMM is still running after the stop"

# --- row 2e (ADR-078 Amendment 3): the disk is billed at the image's virtual size, never the order ---
# Runs last and alone: the VM of row 3b is stopped, so one VM runs at a time on this Agent. The Agent
# bills the qcow2 virtual size (min with the order). The order is set six GiB above that size, storage
# is the only priced item (1 per GiB-second), and the charge must match the virtual size times the time
# the VM ran, within 90 s on each side (the usage sampling interval). Billing the order instead turns red.
vsize_bytes="$(python3 -c 'import struct,sys; print(struct.unpack(">Q", open(sys.argv[1],"rb").read(32)[24:32])[0])' "$image_dir/www/ubuntu.qcow2")" \
  || fail "row 2e: cannot read the qcow2 virtual size of the image"
GIB_BYTES=1073741824
order_gb=$(( (vsize_bytes + GIB_BYTES - 1) / GIB_BYTES + 6 ))
disk_workload="$(uuidgen)"
disk_out="$test_dir/tenant-disk-submit.out"
set +e
"$tenantctl" submit \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --vm-image-url "$vm_url" --vm-image-sha256 "$vm_sha" --requires-vm \
  --workload-id "$disk_workload" \
  --cpu-millicores 1000 --ram-mb 512 --storage-gb "$order_gb" \
  --duration-blocks 20000 \
  --wait-secs 300 >"$disk_out" 2>&1
disk_rc=$?
set -e
[[ "$disk_rc" == "0" ]] || { cat "$disk_out" >&2; fail "row 2e: tenantctl submit failed (rc=$disk_rc)"; }
disk_lease="$(sed -n 's/^lease: *//p' "$disk_out" | head -1)"
[[ "$disk_lease" =~ ^[0-9]+$ ]] || fail "row 2e: tenantctl did not report a lease id (see $disk_out)"
"$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite108-tenant-disk-escrow" >"$test_dir/fund-disk.out" 2>&1 \
  || { cat "$test_dir/fund-disk.out" >&2; fail "row 2e: could not fund the tenant for the escrow"; }
# The disk row prices one core at the Agent's minimum (its payment terms refuse a lower price). One core for
# 240 s is about 240 units, well inside the disk band of about 90 s of GiB.
"$tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$disk_lease" --provider "$agent_account" \
  --max-charge 10000 --price-cpu 1 --price-ram 0 --price-storage 1 --price-network 0 --schema 1 \
  --cpu-millicores 1000 --ram-mb 512 --storage-gb "$order_gb" --network-mb-per-second 0 --yes >"$test_dir/escrow-disk.out" 2>&1 \
  || { cat "$test_dir/escrow-disk.out" >&2; fail "row 2e: the escrow of lease $disk_lease could not be funded"; }
wait_until 240 10 "the VM of lease $disk_lease runs" vm_running \
  || { tail -60 "$agent_dir/start.log" >&2 || true; fail "row 2e: the VM of lease $disk_lease did not start"; }
disk_t0="$(date +%s)"
sleep 240
set +e
"$E2E_BIN_DIR/tenantctl" stop --wallet "$tenant_seed" --chain "$chain_rpc" --lease-id "$disk_lease" --wait-secs 300 >"$test_dir/tenant-stop-2e.out" 2>&1
stop2e_rc=$?
set -e
[[ "$stop2e_rc" == "0" ]] || { cat "$test_dir/tenant-stop-2e.out" >&2; fail "row 2e: the stop of lease $disk_lease did not complete"; }
disk_t1="$(date +%s)"
disk_window=$(( disk_t1 - disk_t0 ))
# Closed first, so the charge read below is the final one and no lease is left open.
wait_until 300 10 "the escrow of lease $disk_lease is closed after the stop" escrow_closed "$disk_lease" \
  || { echo "row 2e: escrow as read: $("$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$disk_lease" 2>&1)" >&2; host_settler_lines; fail "row 2e: the escrow of lease $disk_lease is not closed after the stop"; }
disk_charged=0
disk_charge_known() {
  local st ch
  read -r st ch < <("$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$disk_lease" 2>/dev/null) || return 1
  disk_charged="${ch:-0}"
  [[ "$disk_charged" -gt 0 ]]
}
wait_until 300 10 "lease $disk_lease is charged on chain" disk_charge_known \
  || fail "row 2e: lease $disk_lease was never charged for its disk"
log "row 2e: virtual=${vsize_bytes} bytes order=${order_gb} GiB window=${disk_window} s charged=${disk_charged}"
awk -v c="$disk_charged" -v v="$vsize_bytes" -v g="$GIB_BYTES" -v w="$disk_window" -v o="$order_gb" \
  'BEGIN {
     vgib = v / g; lo = vgib * (w - 90); hi = vgib * (w + 90); ordered_lo = o * (w - 90);
     if (hi >= ordered_lo) { print "row 2e: bounds overlap the order" > "/dev/stderr"; exit 2 }
     exit !(c >= lo && c <= hi)
   }' \
  || fail "row 2e: the disk charge $disk_charged is not the virtual size times the window (order $order_gb GiB)"
log "row 2e: the disk is billed at the virtual size, not at the order"
log_fees "after the last order"
# Every order was closed, so the Agent must still be able to take one, and doctor must say so.
doctor_out="$(sudo -n sh -c 'cd "$1" && "$2" doctor' sh "$agent_dir" "$E2E_BIN_DIR/agent-cli" 2>&1)" \
  || { echo "$doctor_out" >&2; fail "row 2e: agent-cli doctor failed on the host Agent"; }
grep -q '^Fees: OK (' <<<"$doctor_out" \
  || { echo "$doctor_out" >&2; fail "row 2e: doctor does not say that the Agent can pay for a new order"; }
log "row 2e: doctor says $(grep '^Fees: ' <<<"$doctor_out")"

row4_vms_off

# --- row 2f (ADR-048 Amendment 1): a public address that redirects is refused, with the direct-address message ---
# The image client follows no redirect, so an address that only redirects must be refused. This row proves that
# on a live public host: it finds the Debian 12 cloud image through cloud.debian.org, requires that the address
# redirects, and runs the Agent's own client against it. It passes only when the client's message tells the
# customer to use the file's direct address. It does not prove that a Debian image works: no image is downloaded.
# It places no order, so nothing is charged; it checks that no VM runs and that no VM disk was made.
# Runs last, so a failure of the Debian host cannot hide another row.
debian_base="https://cloud.debian.org/images/cloud/bookworm/"
debian_listing="$(curl -fsSL --max-time 120 "$debian_base")" \
  || fail "row 2f: could not list the Debian releases at $debian_base"
debian_dir="$(grep -o 'href="[0-9]\{8\}-[0-9]\{4\}/"' <<<"$debian_listing" | sed 's/href="//; s/"$//' | sort | tail -1)" || true
[[ -n "$debian_dir" ]] || fail "row 2f: no dated release directory under $debian_base"
debian_dir_url="${debian_base}${debian_dir}"
debian_dir_listing="$(curl -fsSL --max-time 120 "$debian_dir_url")" \
  || fail "row 2f: could not list the Debian images at $debian_dir_url"
debian_image="$(grep -o 'debian-12-genericcloud-amd64-[0-9-]*\.qcow2' <<<"$debian_dir_listing" | sort -u | head -1)" || true
[[ -n "$debian_image" ]] || fail "row 2f: no generic amd64 image in $debian_dir_url"
debian_url="${debian_dir_url}${debian_image}"
debian_redirect="$(curl -sIo /dev/null -w '%{redirect_url}' --max-time 120 "$debian_url" || true)"
[[ -n "$debian_redirect" ]] \
  || fail "row 2f: $debian_url no longer redirects; the redirect check needs a redirecting address (pick another one)"
log "row 2f: $debian_url redirects to a mirror, so the image client must refuse it"
disks_2f_before="$(disk_files)"
(
  cd "$repo_root/provider-agent" && \
  OPENINFRA_LIVE_IMAGE_URL="$debian_url" \
    cargo test -p agent-executor a_redirecting_address_is_refused_through_the_image_client -- --ignored --nocapture
) || fail "row 2f: the image client did not refuse the redirecting address with the direct-address message"
vmm_gone || fail "row 2f: a VMM process runs after the refused fetch"
[[ "$(disk_files)" -eq "$disks_2f_before" ]] || fail "row 2f: a VM disk was made by the refused fetch"
log "row 2f: the image client refused the redirecting address and told the customer to use the direct address; no VM runs and no disk was made"
