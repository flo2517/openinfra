#!/usr/bin/env bash
# Suite 109, step 1 of the own-domain live proof (ADR-082 Amendment 1, v4.0):
# the three local DNSSEC-capable resolvers that the gateway's start check and its votes will use.
#
# It starts them (lib/own-resolvers.sh: nsd with a signed zone, three unbound instances validating
# it, DNS over TLS with a test CA) and checks, over TLS with that CA, that each resolver:
#   1. answers the signed name good.<zone> with NOERROR and the AD flag (it validates);
#   2. answers the broken name bad.<zone> with SERVFAIL (a validator refuses it).
# Both are the start check's two names. It does not touch any stack: no Compose, no chain.
#
# Still to come in this suite (steps 2 to 9 of the proof): the lease that serves TLS under the
# customer's name, the gateway with --own-domain and the three operators, tenantctl declare, open,
# the request through the gateway, status, a second lease, a gateway restart, a key change with
# resign, and withdraw. Not written yet: this step only proves the resolvers.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
. "$repo_root/tests/e2e/lib/common.sh"
. "$repo_root/tests/e2e/lib/own-resolvers.sh"
. "$repo_root/tests/e2e/lib/relay-user.sh"
E2E_SUITE_TAG=109

if [[ -z "${GITHUB_ACTIONS:-}" ]]; then
  fail "suite 109 runs on a CI runner: it installs and starts resolvers, and it must not run beside a developer's stack"
fi

log "installing the DNS tools (nsd, unbound, stunnel4, bind9utils, knot-dnsutils)"
sudo apt-get update -qq >/dev/null 2>&1 || true
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nsd unbound stunnel4 bind9utils knot-dnsutils >/dev/null \
  || fail "could not install the DNS tools"

stack_dir="$(mktemp -d)"
register_cleanup "own_resolvers_stop; rm -rf \"$stack_dir\""
zone="e2e109$RANDOM.example"

own_resolvers_start "$stack_dir/res" "$zone" || fail "the local resolvers did not start (see $stack_dir/res)"
# The gateway checks its DNS-over-TLS resolvers against the system roots (no test flag, verification on).
# The throwaway test CA of this run is added to the runner's system roots for this suite only, and removed
# at the end; the runner is not used by any other suite in this job.
own_trust_test_ca() {
  sudo cp "$own_ca_file" /usr/local/share/ca-certificates/e2e-own-test-ca.crt \
    && sudo update-ca-certificates >/dev/null \
    && openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt "$own_resolvers_dir/tls.crt" >/dev/null 2>&1
}
own_trust_test_ca || fail "the test CA could not be added to the system roots"
register_cleanup "sudo rm -f /usr/local/share/ca-certificates/e2e-own-test-ca.crt && sudo update-ca-certificates --fresh >/dev/null 2>&1 || true"

check_resolver() {
  local addr="$1" port="$2" server="$3" name="$4" out
  out="$(kdig +tls +tls-ca="$own_ca_file" +tls-hostname="$server" "@$addr" -p "$port" "$name" TXT +dnssec 2>&1)" || true
  printf '%s\n' "$out"
}

for i in 0 1 2; do
  addr="${own_dot_addrs[$i]%:*}"
  port="${own_dot_addrs[$i]#*:}"
  server="${own_server_names[$i]}"
  good="$(check_resolver "$addr" "$port" "$server" "good.$zone")"
  grep -q 'status: NOERROR' <<<"$good" || fail "resolver $addr:$port did not answer good.$zone with NOERROR: $good"
  grep -qiE ';; flags:.* ad[; ]' <<<"$good" || fail "resolver $addr:$port did not set AD for good.$zone (it does not validate): $good"
  bad="$(check_resolver "$addr" "$port" "$server" "bad.$zone")"
  grep -q 'status: SERVFAIL' <<<"$bad" || fail "resolver $addr:$port did not answer bad.$zone with SERVFAIL: $bad"
  log "resolver $addr:$port validates: good.$zone AD, bad.$zone SERVFAIL"
done

log "suite 109 step 1 passed: three DNSSEC-validating resolvers over TLS for zone $zone"

# The shared ingress stack: a pull-mode Agent with a lease of this run's consumer, the mailbox, the
# relay, and the lease active. Step 2 adds the gateway with its own-domain flags on top of it.
# --- the customer's HTTPS image (row 3): the certificate and key are made now, for this run only. The
# test registry runs on 127.0.0.1:5000 (Docker takes plain HTTP for 127.0.0.0/8 by default); the base
# image and the registry are pinned by digest. The image is pushed to that registry and used by digest.
own_tls_name="shop.$zone"
tls_build_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$tls_build_dir\""
openssl req -newkey ed25519 -nodes -keyout "$tls_build_dir/tls.key" -out "$tls_build_dir/tls.csr" \
  -subj "/CN=$own_tls_name" 2>/dev/null || fail "could not make the customer's key"
openssl x509 -req -in "$tls_build_dir/tls.csr" -CA "$own_resolvers_dir/ca.crt" -CAkey "$own_resolvers_dir/ca.key" \
  -CAcreateserial -days 2 -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$own_tls_name") \
  -out "$tls_build_dir/tls.crt" 2>/dev/null || fail "could not sign the customer's certificate"
chmod 0644 "$tls_build_dir/tls.key"  # the image's user must read it; the key lives only in this run's image
cat >"$tls_build_dir/default.conf" <<'NGINX'
server {
  listen 8443 ssl;
  server_name _;
  ssl_certificate /etc/nginx/tls/tls.crt;
  ssl_certificate_key /etc/nginx/tls/tls.key;
  location / {
    default_type text/plain;
    return 200 "shop-tls-page\n";
  }
}
NGINX
cat >"$tls_build_dir/Dockerfile" <<'DOCKER'
FROM nginxinc/nginx-unprivileged@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
COPY tls.crt tls.key /etc/nginx/tls/
COPY default.conf /etc/nginx/conf.d/default.conf
DOCKER
registry_name="e2e109-registry-$$"
docker run -d --rm --name "$registry_name" -p 127.0.0.1:5000:5000 \
  registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373 >/dev/null \
  || fail "could not start the test registry"
register_cleanup "docker rm -f $registry_name >/dev/null 2>&1 || true"
wait_until 30 1 "the test registry to answer" curl -s -o /dev/null --fail http://127.0.0.1:5000/v2/ \
  || fail "the test registry does not answer on 127.0.0.1:5000"
tls_ref="127.0.0.1:5000/e2e109-shop:$$"
docker build -q -t "$tls_ref" "$tls_build_dir" >/dev/null || fail "could not build the customer's image"
docker push -q "$tls_ref" >/dev/null || fail "could not push the customer's image"
tls_image="$(docker inspect --format='{{index .RepoDigests 0}}' "$tls_ref" 2>/dev/null)"
[[ "$tls_image" == 127.0.0.1:5000/e2e109-shop@sha256:* ]] || fail "the customer's image has no digest: $tls_image"
export E2E_WORKLOAD_IMAGE="$tls_image"
log "the customer's image is $tls_image (certificate for $own_tls_name, made for this run)"

# Row 5 needs the Agent to publish two ingress ports, so its range covers the stack port and the next one.
# Suites that do not set this keep the single port (ingress-stack.sh).
row5_off="${OPENINFRA_PORT_OFFSET:-0}"
ingress_range="$((20500 + row5_off))-$((20501 + row5_off))"
. "$repo_root/tests/e2e/lib/ingress-stack.sh"
log "suite 109 setup passed: the lease is active"

# --- the own-domain gateway (step 2): its account, registered; its own intake and its three DNS-over-TLS
# resolvers, the operators named for the gateway's three resolvers, and its check names.
own_intake_port=$((28195 + off))
row_result() {
  echo "ROW $1 $2: $3"
  case "$3" in FAIL*) suite_rows_failed=1 ;; esac
}
gw9_dir="$stack_dir/gw9"
mkdir -p "$gw9_dir"
openssl genpkey -algorithm ed25519 -out "$gw9_dir/gw-key.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$gw9_dir/transport.pem" 2>/dev/null
gw9_account="$(openssl pkey -in "$gw9_dir/gw-key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n')"
openssl pkey -in "$gw9_dir/transport.pem" -pubout -outform DER | tail -c 32 >"$gw9_dir/transport-public.bin"
openssl pkey -in "$gw9_dir/transport.pem" -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n' >"$gw9_dir/transport.seed"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$gw9_account:suite109-gateway" >/dev/null 2>&1 \
  || fail "could not fund the own-domain gateway"
"$stack_dir/gwtool" register "$chain_rpc" "$gw9_dir/gw-key.pem" "$gw9_dir/transport-public.bin" "127.0.0.1:$own_intake_port" \
  || fail "the own-domain gateway did not register"
# --- the operator's wallet: its own replica group is not reached through the pair route (row 7) ---
op_seed="$stack_dir/operator.key"
head -c 32 /dev/urandom >"$op_seed"
chmod 600 "$op_seed"
op_account="$("$stack_dir/tenantctl" account --wallet "$op_seed")"
[[ "$op_account" =~ ^[0-9a-f]{64}$ ]] || fail "tenantctl account did not print 64 hex for the operator"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$op_account:suite109-operator" >/dev/null 2>&1 \
  || fail "could not fund the operator"
gw9_log="$stack_dir/gateway9.log"
gw9_start() {
  "$stack_dir/gateway" --enable --chain "$chain_rpc" --account "$gw9_account" --transport-key "$gw9_dir/transport.seed" \
    --consumer "$tenant_account" --commitment "$commitment" --mailbox "$mailbox_url" \
    --own-domain --own-addr "127.0.0.1:$own_intake_port" --own-suffix "gateway.$zone" \
    --own-pair --own-group-consumer "$op_account" \
    --own-dot "127.0.0.1:8530@${own_server_names[0]}" --own-dot "127.0.0.2:8531@${own_server_names[1]}" --own-dot "127.0.0.3:8532@${own_server_names[2]}" \
    --own-operator "127.0.0.1=op-alpha" --own-operator "127.0.0.2=op-beta" --own-operator "127.0.0.3=op-gamma" \
    --own-check-good "good.$zone" --own-check-bad "bad.$zone" --own-state "$stack_dir/own-gateway-state.json" \
    --listen "127.0.0.1:$((gateway_port + 10))" --sni-listen "127.0.0.1:$((gateway_sni_port + 10))" \
    --statement-pins "$stack_dir/statement-pins9.json" --dev-loopback >>"$gw9_log" 2>&1 &
  gw9_pid=$!
}
gw9_start
register_cleanup 'kill $gw9_pid >/dev/null 2>&1 || true; wait $gw9_pid 2>/dev/null || true'
wait_until 60 1 "the own-domain gateway's intake listens" bash -c "exec 3<>/dev/tcp/127.0.0.1/$own_intake_port" \
  || { tail -n 40 "$gw9_log" >&2; fail "the own-domain gateway's intake did not start"; }
log "own-domain gateway $gw9_account listens on its own intake 127.0.0.1:$own_intake_port"

# declare_until_204 EXPIRY LEASE INGRESS_STATE: the tool prints the record and then sends it. A 202 means the
# gateway has not seen the record on the resolvers yet, and the tool says to publish it and run again. So the
# record is published here and the same declaration is run again, until the gateway answers 204. The output of
# the last run is in declare_last_out.
declare_last_out=""
declare_saw_202=0
declare_until_204() {
  local tries=0 rc out txt
  declare_saw_202=0
  while (( tries < 10 )); do
    tries=$((tries + 1))
    echo "CALL $tries of declare_until_204 (lease $2, ingress state $3, expiry $1)"
    out="$("$stack_dir/tenantctl" own-domain declare --wallet "$tenant_seed" --chain "$chain_rpc" \
      --mailbox "$mailbox_url" --ingress-state "$3" --intake "$own_intake9" --lease "$2" \
      --name "$name" --gateway "$gw9_account" --genesis "$genesis9" --port 8443 --expiry "$1" \
      --dns 127.0.0.1:5300 --allow-unrestricted-caa --state-dir "$own_state9" 2>&1)" && rc=0 || rc=$?
    declare_last_out="$out"
    if [[ "$rc" == 0 ]] && grep -q 'gateway answered 204' <<<"$out"; then return 0; fi
    # 202 exits 8 once the tool's PR for its own code is in; 0 is the older behaviour.
    if { [[ "$rc" == 0 ]] || [[ "$rc" == 8 ]]; } && grep -q 'gateway answered 202' <<<"$out"; then
      txt="$(grep -o 'v=oi4 h=[0-9a-f]*' <<<"$out" | head -1)"
      [[ -n "$txt" ]] || return 1
      declare_saw_202=$((declare_saw_202 + 1))
      own_publish_txt "_openinfra.$name." "$txt" || return 1
      sleep 5
      continue
    fi
    return 1
  done
  return 1
}

# --- row 1: a customer's name is declared, its record is published, the three resolvers answer it
genesis9="$(rpc_result '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[0]}' | tr -d '"' | sed 's/^0x//')"
head9="$(finalized_head_number)"
expiry9=$((head9 + 600))
name="shop.$zone"
own_state9="$stack_dir/own-tenant-state"
own_ingress9="$stack_dir/own-ingress.json"
own_intake9="http://127.0.0.1:$own_intake_port"
declare_until_204 "$expiry9" "$lease" "$own_ingress9" || true
declare9_out="$declare_last_out"
txt9="$(grep -o 'v=oi4 h=[0-9a-f]*' <<<"$declare9_out" | head -1)"
if [[ -n "$txt9" ]] && grep -q 'gateway answered 204' <<<"$declare9_out"; then
  r1_check() {
    local addr port srv out ok=0
    for i in 0 1 2; do
      addr="${own_dot_addrs[$i]%:*}"; port="${own_dot_addrs[$i]#*:}"; srv="${own_server_names[$i]}"
      out="$(kdig +tls +tls-ca="$own_ca_file" +tls-hostname="$srv" "@$addr" -p "$port" "_openinfra.$name" TXT +dnssec 2>&1 || true)"
      grep -qF "$txt9" <<<"$out" && ok=$((ok + 1))
    done
    [[ "$ok" == 3 ]]
  }
  if wait_until 60 2 "the three resolvers to answer the record of $name" r1_check; then
    row_result 1 "name proof" "PASS: $name declared, record $txt9 answered by all three resolvers (validated); the gateway answered 202 $declare_saw_202 time(s) before 204"
  else
    row_result 1 "name proof" "FAIL: the three resolvers do not answer the record of $name"
  fi
else
  row_result 1 "name proof" "FAIL: the gateway did not accept the declaration (no 204, or no record string): $(head -c 1500 <<<"$declare9_out")"
fi

# --- row 2: the CAA refusal, and a name with no record is not proven
caa_out="$("$stack_dir/tenantctl" own-domain declare --wallet "$tenant_seed" --chain "$chain_rpc" \
  --mailbox "$mailbox_url" --ingress-state "$own_ingress9" --intake "$own_intake9" --lease "$lease" \
  --name "other.$zone" --gateway "$gw9_account" --genesis "$genesis9" --port 8443 --expiry "$expiry9" \
  --dns 127.0.0.1:5300 --state-dir "$own_state9" 2>&1)" && caa_rc=0 || caa_rc=$?
if [[ "$caa_rc" != 0 ]] && grep -qF -- "--allow-unrestricted-caa" <<<"$caa_out"; then
  row_result 2 "CAA refusal" "PASS: a name with no CAA record is refused without --allow-unrestricted-caa"
else
  row_result 2 "CAA refusal" "FAIL: rc=$caa_rc, output: $(head -c 1500 <<<"$caa_out")"
fi
unproven_out="$(kdig +tls +tls-ca="$own_ca_file" +tls-hostname="${own_server_names[0]}" "@${own_dot_addrs[0]%:*}" -p "${own_dot_addrs[0]#*:}" "_openinfra.other.$zone" TXT +dnssec 2>&1 || true)"
if ! grep -q 'v=oi4' <<<"$unproven_out" && grep -q 'status: NXDOMAIN\|ANSWER: 0' <<<"$unproven_out"; then
  row_result 2 "no record" "PASS: other.$zone has no record on DNS, so it is not proven"
else
  row_result 2 "no record" "FAIL: DNS answer: $(head -c 1500 <<<"$unproven_out")"
fi

# --- row 3: the customer's TLS page through the gateway, by its name (the gateway passes TLS through)
tls_sni_port=$((gateway_sni_port + 10))
tls_body=""
tls_page_ok() {
  tls_body="$(curl -s --max-time 15 --cacert "$own_ca_file" --resolve "$own_tls_name:$tls_sni_port:127.0.0.1" \
    "https://$own_tls_name:$tls_sni_port/" || true)"
  [[ "$tls_body" == "shop-tls-page" ]]
}
if wait_until 150 5 "the TLS page of $own_tls_name through the gateway" tls_page_ok; then
  row_result 3 "TLS page" "PASS: https://$own_tls_name answers through the gateway, certificate checked against the test CA, body shop-tls-page"
else
  row_result 3 "TLS page" "FAIL: body was '$tls_body'; gateway log tail: $(tail -n 3 "$gw9_log" | tr '\n' ' ')"
fi

# --- row 4: renewal. The same name with a later expiry is a new revision: its record is published, and the page
# still answers through the gateway (the gateway moves to the new declaration).
declare9() {
  "$stack_dir/tenantctl" own-domain declare --wallet "$tenant_seed" --chain "$chain_rpc" --mailbox "$mailbox_url" \
    --ingress-state "$own_ingress9" --intake "$own_intake9" --lease "$lease" --name "$name" --gateway "$gw9_account" \
    --genesis "$genesis9" --port 8443 --expiry "$1" --dns 127.0.0.1:5300 --allow-unrestricted-caa --state-dir "$own_state9" 2>&1
}
if declare_until_204 "$((expiry9 + 300))" "$lease" "$own_ingress9"; then renew_rc=0; else renew_rc=$?; fi
renew_out="$declare_last_out"
txt_renew="$(grep -o 'v=oi4 h=[0-9a-f]*' <<<"$renew_out" | head -1)"
if [[ "$renew_rc" == 0 && -n "$txt_renew" ]] && grep -q 'gateway answered 204' <<<"$renew_out"; then
  if wait_until 150 5 "the TLS page after the renewal" tls_page_ok; then
    row_result 4 renewal "PASS: renewed to a later expiry (record $txt_renew); the page still answers"
  else
    row_result 4 renewal "FAIL: the page after the renewal is '$tls_body'; gateway log tail: $(tail -n 3 "$gw9_log" | tr '\n' ' ')"
  fi
else
  row_result 4 renewal "FAIL: declare rc=$renew_rc, output: $(head -c 1500 <<<"$renew_out")"
fi

# --- row 5: two leases for one name, one customer. A second replica group of the same tenant (its own
# lease and escrow) is served by a second relay on the next port in front of the same Agent socket. The
# name is declared on both leases. Then lease 2 goes silent: its relay accepts the visitor and never
# answers, and the page must still come from lease 1 within the visitor's budget. Then lease 2
# is withdrawn, and the page still answers from lease 1. A customer who does not hold the lease cannot
# declare the name on it (tenantctl refuses a wallet that is not the lease's consumer).
relay2_port=$((relay_port + 1))
lease2_name="$name"
own_ingress9b="$stack_dir/own-ingress-lease2.json"
r5_group_out="$stack_dir/group2.out"
r5_workload="$(uuidgen)"
set +e
"$stack_dir/tenantctl" schedule-group \
  --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "$mailbox_url" \
  --image "$tls_image" --replicas 1 --workload-ids "$r5_workload" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --zone "$agent_zone" --duration-blocks 20000 --wait-secs 120 >"$r5_group_out" 2>&1
r5_group_rc=$?
set -e
lease2="$(sed -n 's/^lease: *replica 0 -> \([0-9]*\).*/\1/p' "$r5_group_out" | head -1)"
if [[ "$r5_group_rc" != 0 || ! "$lease2" =~ ^[0-9]+$ || "$lease2" == "$lease" ]]; then
  row_result 5 "two leases" "FAIL: the second lease was not scheduled (rc=$r5_group_rc): $(head -c 1500 "$r5_group_out")"
else
  "$stack_dir/tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$lease2" \
    --provider "$agent_account" --max-charge 300 --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 \
    --schema 1 --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 --yes >"$stack_dir/escrow2.out" 2>&1 \
    || row_result 5 "two leases" "FAIL: the tenant could not fund the escrow of lease $lease2 (see escrow2.out)"
  wait_until 300 5 "lease $lease2 to be Active" lease_is_active "$lease2" \
    || row_result 5 "two leases" "FAIL: lease $lease2 never became Active"
  # The second relay, on the next port, in front of the same Agent socket.
  ( relay_as "$relay_user" "$relay_bin_dir/ingressrelay" --listen "127.0.0.1:${relay2_port}" \
      --agent-socket "$relay_socket" --agent-uid "$agent_uid" ) >"$stack_dir/relay2.log" 2>&1 &
  relay2_pid=$!
  register_cleanup "relay_root kill $relay2_pid >/dev/null 2>&1 || true; wait $relay2_pid 2>/dev/null || true"
  # The name on lease 2: the same customer, its own ingress state (state is kept per lease).
  if declare_until_204 "$expiry9" "$lease2" "$own_ingress9b"; then l2_rc=0; else l2_rc=$?; fi
declare_l2_out="$declare_last_out"
  txt_l2="$(grep -o 'v=oi4 h=[0-9a-f]*' <<<"$declare_l2_out" | head -1)"
  if [[ "$l2_rc" != 0 || -z "$txt_l2" ]] || ! grep -q 'gateway answered 204' <<<"$declare_l2_out"; then
    row_result 5 "two leases" "FAIL: declare on lease $lease2 rc=$l2_rc: $(head -c 1500 <<<"$declare_l2_out")"
  else
    if ! wait_until 150 5 "the page through both leases" tls_page_ok; then
      row_result 5 "two leases" "FAIL: the page is not served with two leases: '$tls_body'; gateway log tail: $(tail -n 3 "$gw9_log" | tr '\n' ' ')"
    else
      # A silent lease: lease 2 accepts and never answers. Its relay is replaced by a listener that only accepts.
      kill "$relay2_pid" 2>/dev/null || true
      wait "$relay2_pid" 2>/dev/null || true
      python3 -c "
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', int(sys.argv[1]))); s.listen(16); held = []
while True:
    c, _ = s.accept(); held.append(c)
" "$relay2_port" >"$stack_dir/silent.log" 2>&1 &
      silent_pid=$!
      register_cleanup "kill $silent_pid >/dev/null 2>&1 || true"
      sleep 2
      silent_start=$(date +%s)
      if wait_until 40 3 "the page through lease 1 while lease 2 is silent" tls_page_ok; then
        silent_took=$(( $(date +%s) - silent_start ))
        dn113_line="a silent lease 2 does not block the visitor: page from lease 1 in ${silent_took}s"
      else
        dn113_line=""
      fi
      kill "$silent_pid" 2>/dev/null || true
      wait "$silent_pid" 2>/dev/null || true
      ( relay_as "$relay_user" "$relay_bin_dir/ingressrelay" --listen "127.0.0.1:${relay2_port}" \
          --agent-socket "$relay_socket" --agent-uid "$agent_uid" ) >>"$stack_dir/relay2.log" 2>&1 &
      relay2_pid=$!
      register_cleanup "relay_root kill $relay2_pid >/dev/null 2>&1 || true; wait $relay2_pid 2>/dev/null || true"
      # Withdraw lease 2's name, and check the page still answers from lease 1.
      wd2_out="$("$stack_dir/tenantctl" own-domain withdraw-lease --wallet "$tenant_seed" --genesis "$genesis9" \
        --chain "$chain_rpc" --lease "$lease2" --mailbox "$mailbox_url" --ingress-state "$own_ingress9b" \
        --intake "$own_intake9" --state-dir "$own_state9" 2>&1)" && wd2_rc=0 || wd2_rc=$?
      if [[ -z "$dn113_line" ]]; then
        row_result 5 "two leases" "FAIL: with lease 2 silent the page did not come from lease 1 within the budget (body '$tls_body')"
      elif [[ "$wd2_rc" != 0 ]]; then
        row_result 5 "two leases" "FAIL: withdrawing lease $lease2 failed (rc=$wd2_rc): $(head -c 1500 <<<"$wd2_out")"
      elif ! wait_until 150 5 "the page through lease 1 after lease 2 is withdrawn" tls_page_ok; then
        row_result 5 "two leases" "FAIL: after lease 2 is withdrawn the page is not served by lease 1 ('$tls_body')"
      else
        row_result 5 "two leases" "PASS: name on leases $lease and $lease2 (one customer, two records); $dn113_line; lease $lease2 withdrawn, the page still answers from lease $lease."
      fi
    fi
  fi
fi

# --- row 6: withdrawal of the lease and its names. The page is gone, and it stays gone after the gateway restarts.
tls_page_gone() {
  tls_body="$(curl -s --max-time 15 --cacert "$own_ca_file" --resolve "$own_tls_name:$tls_sni_port:127.0.0.1" \
    "https://$own_tls_name:$tls_sni_port/" || true)"
  [[ "$tls_body" != "shop-tls-page" ]]
}
wd_out="$("$stack_dir/tenantctl" own-domain withdraw-lease --wallet "$tenant_seed" --genesis "$genesis9" \
  --chain "$chain_rpc" --lease "$lease" --mailbox "$mailbox_url" --ingress-state "$own_ingress9" \
  --intake "$own_intake9" --state-dir "$own_state9" 2>&1)" && wd_rc=0 || wd_rc=$?
if [[ "$wd_rc" == 0 ]] && wait_until 150 5 "the page of $own_tls_name to be gone after the withdrawal" tls_page_gone; then
  kill "$gw9_pid" 2>/dev/null || true
  wait "$gw9_pid" 2>/dev/null || true
  gw9_start
  if ! wait_until 60 1 "the restarted own-domain gateway's intake" bash -c "exec 3<>/dev/tcp/127.0.0.1/$own_intake_port"; then
    row_result 6 withdrawal "FAIL: the restarted own-domain gateway did not listen"
  fi
  # A negative check has no condition to wait for: the page must stay gone for a window after the restart.
  sleep 60
  if tls_page_gone; then
    row_result 6 withdrawal "PASS: the lease and its name are withdrawn (page gone), and still gone after a gateway restart"
  else
    row_result 6 withdrawal "FAIL: the page is back after the gateway restart: '$tls_body'"
  fi
else
  row_result 6 withdrawal "FAIL: withdraw-lease rc=$wd_rc: $(head -c 1500 <<<"$wd_out"); the page body is '$tls_body'"
fi
# --- row 7 (last): the operator's own group is refused on the pair route. The operator schedules a replica
# group of its own, and a declaration of a name on that lease through the pair must be answered 409.
op_out="$stack_dir/op-group.out"
op_workload="$(uuidgen)"
set +e
"$stack_dir/tenantctl" schedule-group \
  --wallet "$op_seed" --chain "$chain_rpc" --mailboxes "$mailbox_url" \
  --image "$tls_image" --replicas 1 --workload-ids "$op_workload" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --zone "$agent_zone" --duration-blocks 20000 --wait-secs 120 >"$op_out" 2>&1
op_rc=$?
set -e
op_lease="$(sed -n 's/^lease: *replica 0 -> \([0-9]*\).*/\1/p' "$op_out" | head -1)"
if [[ "$op_rc" != 0 || ! "$op_lease" =~ ^[0-9]+$ ]]; then
  row_result 7 "operator group" "FAIL: the operator's group was not scheduled (rc=$op_rc): $(head -c 1500 "$op_out")"
elif ! "$stack_dir/tenantctl" escrow fund --wallet "$op_seed" --chain "$chain_rpc" --lease "$op_lease" \
    --provider "$agent_account" --max-charge 300 --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 \
    --schema 1 --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 --yes >"$stack_dir/escrow-op.out" 2>&1; then
  row_result 7 "operator group" "FAIL: the operator could not fund the escrow of lease $op_lease (see escrow-op.out)"
elif ! wait_until 300 5 "operator lease $op_lease to be Active" lease_is_active "$op_lease"; then
  row_result 7 "operator group" "FAIL: operator lease $op_lease never became Active"
else
  op_declare_out="$("$stack_dir/tenantctl" own-domain declare --wallet "$op_seed" --chain "$chain_rpc" \
    --mailbox "$mailbox_url" --ingress-state "$stack_dir/own-ingress-op.json" --intake "$own_intake9" --lease "$op_lease" \
    --name "$name" --gateway "$gw9_account" --genesis "$genesis9" --port 8443 --expiry "$expiry9" \
    --dns 127.0.0.1:5300 --allow-unrestricted-caa --state-dir "$stack_dir/own-op-state" 2>&1)" && op_decl_rc=0 || op_decl_rc=$?
  if [[ "$op_decl_rc" != 0 ]] && grep -q 'did not accept the declaration (409)' <<<"$op_declare_out"; then
    row_result 7 "operator group" "PASS: a pair for the operator's own lease $op_lease is refused with 409"
  else
    row_result 7 "operator group" "FAIL: a pair for the operator's lease $op_lease was not refused with 409 (rc=$op_decl_rc): $(head -c 1500 <<<"$op_declare_out")"
  fi
fi
# --- row 8 (last): the opposite case. A name under the gateway's own suffix is refused once its record is
# seen (the name table's suffix rule), with the reason in the gateway's log. A third group of the tenant.
r8_out="$stack_dir/group3.out"
r8_workload="$(uuidgen)"
set +e
"$stack_dir/tenantctl" schedule-group \
  --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "$mailbox_url" \
  --image "$tls_image" --replicas 1 --workload-ids "$r8_workload" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --zone "$agent_zone" --duration-blocks 20000 --wait-secs 120 >"$r8_out" 2>&1
r8_rc=$?
set -e
lease3="$(sed -n 's/^lease: *replica 0 -> \([0-9]*\).*/\1/p' "$r8_out" | head -1)"
r8_name="under.gateway.$zone"
r8_state="$stack_dir/own-ingress-r8.json"
r8_declare() {
  "$stack_dir/tenantctl" own-domain declare --wallet "$tenant_seed" --chain "$chain_rpc" \
    --mailbox "$mailbox_url" --ingress-state "$r8_state" --intake "$own_intake9" --lease "$lease3" \
    --name "$r8_name" --gateway "$gw9_account" --genesis "$genesis9" --port 8443 --expiry "$expiry9" \
    --dns 127.0.0.1:5300 --allow-unrestricted-caa --state-dir "$stack_dir/own-r8-state" 2>&1
}
if [[ "$r8_rc" != 0 || ! "$lease3" =~ ^[0-9]+$ ]]; then
  row_result 8 "suffix refusal" "FAIL: the third group was not scheduled (rc=$r8_rc): $(head -c 1500 "$r8_out")"
elif ! "$stack_dir/tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$lease3" \
    --provider "$agent_account" --max-charge 300 --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 \
    --schema 1 --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 --yes >"$stack_dir/escrow3.out" 2>&1; then
  row_result 8 "suffix refusal" "FAIL: the tenant could not fund the escrow of lease $lease3 (see escrow3.out)"
elif ! wait_until 300 5 "lease $lease3 to be Active" lease_is_active "$lease3"; then
  row_result 8 "suffix refusal" "FAIL: lease $lease3 never became Active"
else
  r8_1="$(r8_declare)" && r8_rc1=0 || r8_rc1=$?
  r8_txt="$(grep -o 'v=oi4 h=[0-9a-f]*' <<<"$r8_1" | head -1)"
  if [[ "$r8_rc1" == 8 || "$r8_rc1" == 0 ]] && grep -q 'gateway answered 202' <<<"$r8_1" && [[ -n "$r8_txt" ]]; then
    own_publish_txt "_openinfra.$r8_name." "$r8_txt" || row_result 8 "suffix refusal" "FAIL: could not publish the record of $r8_name"
    # The gateway answers 202 until it has the record of lease $lease3 (its endpoint record, then the name
    # record on the resolvers). Retry like row 1 until it is not 202; the answer must then be a 409.
    r8_tries=0
    while (( r8_tries < 10 )); do
      r8_tries=$((r8_tries + 1))
      r8_2="$(r8_declare)" && r8_rc2=0 || r8_rc2=$?
      if ! grep -q 'gateway answered 202' <<<"$r8_2"; then break; fi
      sleep 10
    done
    if [[ "$r8_rc2" != 0 ]] && grep -q 'did not accept the declaration (409)' <<<"$r8_2" \
        && grep -q "refused for lease $lease3: the name table refused the declaration: ownname: the name is under the gateway's own suffix" "$gw9_log"; then
      row_result 8 "suffix refusal" "PASS: $r8_name under the gateway's own suffix is 202, then 409 with the suffix reason in the gateway log"
    else
      row_result 8 "suffix refusal" "FAIL: second call rc=$r8_rc2, output: $(head -c 1500 <<<"$r8_2"); gateway log tail: $(tail -n 3 "$gw9_log" | tr '\n' ' ')"
    fi
  else
    row_result 8 "suffix refusal" "FAIL: first call was not 202 (rc=$r8_rc1): $(head -c 1500 <<<"$r8_1")"
  fi
fi
if [[ "${suite_rows_failed:-0}" == 1 ]]; then
  # The gateway's refusal lines (one per lease per minute) and the state of row 1's lease, for the cause.
  echo "=== gateway refusal lines (gateway9.log) ==="
  grep -iE 'refus|pair|409|floor|not served|does not exist|version 1|lease' "$gw9_log" | tail -n 60 >&2 || true
  echo "=== ingress state of row 1 (own-ingress.json) ==="
  cat "$own_ingress9" >&2 2>/dev/null || echo "(no state file)" >&2
  # Row 5 and row 8 wait (202, unlogged) until the Agent's endpoint record of their lease verifies.
  echo "=== mailbox lines for the second and third lease (mailbox.log) ===" >&2
  grep -E "$lease2|$lease3" "$stack_dir/mailbox.log" | tail -n 30 >&2 2>/dev/null || echo "(none)" >&2
  echo "=== Agent lease-record lines (agent-start.log) ===" >&2
  grep -iE 'lease.?record|endpoint' "$stack_dir/agent-start.log" | tail -n 40 >&2 2>/dev/null || echo "(none)" >&2
  fail "one or more rows failed (see the ROW lines above)"
fi
