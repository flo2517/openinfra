#!/usr/bin/env bash
# Tests mdb_quota_docker_lost_rules, on two saved rule sets: no Docker, no root.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/e2e/lib/quota-docker.sh
. "$here/quota-docker.sh"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cat >"$work/before" <<'EOF'
*filter
:FORWARD DROP [0:0]
:DOCKER - [0:0]
-A FORWARD -j DOCKER-FORWARD
-A INPUT -p tcp -j ACCEPT
-A DOCKER ! -i docker0 -o docker0 -j DROP
-A DOCKER -d 172.18.0.2/32 ! -i br-stack -o br-stack -p tcp --dport 5432 -j ACCEPT
-A DOCKER ! -i br-stack -o br-stack -j DROP
-A DOCKER-FORWARD -i br-stack -j ACCEPT
COMMIT
*nat
-A POSTROUTING -s 172.18.0.0/16 ! -o br-stack -j MASQUERADE
-A PREROUTING -j DOCKER
COMMIT
EOF
cat >"$work/after" <<'EOF'
*filter
:DOCKER - [0:0]
-A FORWARD -j DOCKER-FORWARD
-A DOCKER ! -i docker0 -o docker0 -j DROP
COMMIT
*nat
-A DOCKER-FORWARD -i br-stack -j ACCEPT
COMMIT
EOF
# The lost rules of Docker's chains come back in their order, per table. Rules that are still there, and
# rules that are not Docker's (INPUT, PREROUTING), do not.
cat >"$work/want" <<'EOF'
*filter
-A DOCKER -d 172.18.0.2/32 ! -i br-stack -o br-stack -p tcp --dport 5432 -j ACCEPT
-A DOCKER ! -i br-stack -o br-stack -j DROP
-A DOCKER-FORWARD -i br-stack -j ACCEPT
COMMIT
*nat
-A POSTROUTING -s 172.18.0.0/16 ! -o br-stack -j MASQUERADE
COMMIT
EOF
mdb_quota_docker_lost_rules "$work/before" "$work/after" >"$work/got"
diff -u "$work/want" "$work/got"
[[ "$(mdb_quota_docker_lost_rules "$work/before" "$work/before" | grep -c '^-A' || true)" == 0 ]]
echo "quota_docker_rules_test: ok"
