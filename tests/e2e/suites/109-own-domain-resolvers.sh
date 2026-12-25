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
  grep -qiE ';; flags:.* ad( |$)' <<<"$good" || fail "resolver $addr:$port did not set AD for good.$zone (it does not validate): $good"
  bad="$(check_resolver "$addr" "$port" "$server" "bad.$zone")"
  grep -q 'status: SERVFAIL' <<<"$bad" || fail "resolver $addr:$port did not answer bad.$zone with SERVFAIL: $bad"
  log "resolver $addr:$port validates: good.$zone AD, bad.$zone SERVFAIL"
done

log "suite 109 step 1 passed: three DNSSEC-validating resolvers over TLS for zone $zone"

# The shared ingress stack: a pull-mode Agent with a lease of this run's consumer, the mailbox, the
# relay, and the lease active. Step 2 adds the gateway with its own-domain flags on top of it.
. "$repo_root/tests/e2e/lib/ingress-stack.sh"
log "suite 109 setup passed: the lease is active; the gateway with its own-domain flags is step 2"
