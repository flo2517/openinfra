#!/usr/bin/env bash
# Suite 87: replica routing through the loopback gateway (ADR-056 Phase 2
# shape, ADR-069 slice 1, issue #348 / #54). Runs with NO Docker, NO Control
# Plane and NO chain: the replicas are in-process fake echo servers inside the
# gateway package's Go tests, over real loopback sockets.
#
# The rows, reported one by one at the end (a partial result is never a single
# pass):
#
#   row 1  the gateway is off by default and refuses a non-loopback listen
#          address (ADR-069 slice 1 scope).
#   row 2  new connections spread round-robin over routable replicas.
#   row 3  one replica is killed: its health is reported down, and traffic
#          moves to the surviving replica with no failed request.
#   row 4  a replica whose last healthy observation has expired is never
#          dialed after the health deadline.
#   row 5  a connection bound refuses extra clients from one source, and an
#          idle connection is closed.
#   row 6  the hardening rules (ADR-069 GW1 to GW4): endpoints are literal and
#          public, IPv6 sources share a /64 bound, the new-connection and route
#          bounds hold, the lifetime bound ends a talking connection, only
#          group leases and allowed observers are recorded, and a half-closed
#          client still gets its response.
#
# Not covered, by design: Docker replicas and real Agents (the E2E stack, run
# on the owner's machine), the chain reader against a live node, and the
# per-run placement zone of suite 70, which applies once replicas are placed
# by the chain. Those belong to the stack suites.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

cd "$repo_root/control-plane"
log "suite 87: replica routing through the loopback gateway"

run_row() {
  local row="$1" pattern="$2"
  if go test -race -count=1 -run "$pattern" ./internal/gateway/ >/tmp/e2e-87-"$row".log 2>&1; then
    log "row $row: PASS"
  else
    cat /tmp/e2e-87-"$row".log >&2
    fail "row $row: FAIL (see output above)"
  fi
}

run_row 1 'TestDisabledByDefaultRefusesToServe|TestRefusesNonLoopbackListen'
run_row 2 'TestNewConnectionsSpreadRoundRobinAcrossRoutableReplicas'
run_row 3 'TestTrafficMovesWhenReplicaDiesAndStopsAfterHealthDeadline'
run_row 4 'TestUnhealthyReplicaIsNeverDialed'
run_row 5 'TestConnectionBoundRefusesExtraClients|TestIdleConnectionIsClosed'
run_row 6 'TestEndpointPolicy|TestRefusesEndpointPolicy|TestNewRefusesAnEndpoint|TestIPv6Sources|TestNewConnectionRate|TestRouteBound|TestLifetimeBound|TestRecordRefuses|TestNoAllowedObservers|TestRefusesAnIdle|TestHalfClosing|TestOneWayUpload'

log "suite 87: all six rows passed"
