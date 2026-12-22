#!/usr/bin/env bash
# Suite 85: ADR-061 Stage 1 serverless functions (one function = one reserved lease)
# against the real stack. Scenario, all on the tenant port kept on loopback inside
# this suite:
#   1. the owner deploys one digest-pinned function under its own lease and calls it
#      through the tenant listener; the call returns the function's output;
#   2. a second tenant calling the same function and lease is refused;
#   3. the first call after a deploy is a cold start, the next one a warm start;
#   4. the Agent is killed with SIGKILL and restarted: the stored function is
#      registered again from local state, and the owner's next call succeeds;
#   5. the suite stops the lease and checks the function is no longer served.
#
# Gate: the suite is skipped (exit 0, with a SKIP line) unless E2E_FUNCTIONS=1. With
# that flag set, the provider Agent must run with functions.enabled and
# tenant_listener.enabled on 127.0.0.1. The feature is off by default.
#
# Status: the gate and the precondition checks run. The deploy step cannot run yet:
# the tenant tooling has no way to build DeployRequest field 18 (the function block)
# and `tenantctl submit` has no function flag, so the suite fails at that step, loudly,
# and does not pretend to pass. Not in CI; needs the full Compose stack and a
# digest-pinned function image built on the host.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# The gate runs before common.sh is sourced: that file needs the stack's .env, and a
# skipped suite must not need one.
if [[ "${E2E_FUNCTIONS:-0}" != "1" ]]; then
  echo "SKIP 85-serverless-functions: the functions feature is off. Set E2E_FUNCTIONS=1 with a provider Agent that has functions.enabled and tenant_listener.enabled on 127.0.0.1 to run it."
  exit 0
fi

# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres control-plane blockchain-node docker-socket-proxy

tenant_listener="127.0.0.1:${E2E_TENANT_LISTENER_PORT:-9444}"
log "functions suite: tenant listener on loopback at $tenant_listener"

# The function block cannot be built by the tenant tooling yet (no DeployRequest
# field 18 builder, and `tenantctl submit` has no function flag), so the deploy step
# is not implemented here. Fail at that step; do not stub it.
fail "85-serverless-functions: cannot deploy a function yet: tenantctl has no way to submit a DeployRequest with the function block (field 18). Implement the tenant-side builder, then the five steps in this file's header."
