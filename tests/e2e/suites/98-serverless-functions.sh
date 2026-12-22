#!/usr/bin/env bash
# Suite 98: ADR-061 Stage 1 serverless functions (one function = one reserved lease)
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
# tenant_listener.enabled on 127.0.0.1, and delivered functions need the caps
# (functions.max_delivered and functions.max_delivered_memory_mb above zero) because
# this suite has no static reserved lease. The feature is off by default.
#
# The function image (E2E_FUNCTION_IMAGE, digest-pinned) is built in a throwaway
# container against a throwaway local registry. Verified in the sandbox: the image is
# 6,758,147 bytes (busybox 1.36 base); run with no network it echoes "ok:" followed by
# OI_INVOKE_BODY (the hex input). Commands:
#   docker run -d --rm --name e2e-fn-registry -p 127.0.0.1:5000:5000 registry:2
#   mkdir -p /tmp/fnimage && cd /tmp/fnimage
#   printf '%s\n' 'FROM busybox:1.36' 'ENTRYPOINT ["/bin/sh","-c","printf ok:%s \"$OI_INVOKE_BODY\""]' > Dockerfile
#   docker build -q -t 127.0.0.1:5000/e2e-function:local .
#   docker push 127.0.0.1:5000/e2e-function:local
#   docker image inspect 127.0.0.1:5000/e2e-function:local --format '{{.Size}}'
#   docker image inspect 127.0.0.1:5000/e2e-function:local --format '{{index .RepoDigests 0}}'
#   docker stop e2e-fn-registry
# The last line is the digest-pinned reference to pass as E2E_FUNCTION_IMAGE.
#
# Status: the gate runs, and the suite starts a real Agent with functions on and the
# tenant listener on loopback (write_functions_section + start_provider_agent's extra
# section). The five steps are not implemented, so the suite fails loudly after the
# Agent starts rather than passing. Nothing here has run against a live stack yet.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"

if [[ "${E2E_FUNCTIONS:-0}" != "1" ]]; then
  echo "SKIP 98-serverless-functions: the functions feature is off. Set E2E_FUNCTIONS=1 with a provider Agent that has functions.enabled and tenant_listener.enabled on 127.0.0.1 to run it."
  exit 0
fi

# The gate runs before common.sh is sourced: that file needs the stack's .env, and a
# skipped suite must not need one.
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres control-plane blockchain-node docker-socket-proxy

: "${E2E_FUNCTION_IMAGE:?E2E_FUNCTION_IMAGE must be the digest-pinned function image (see the header)}"
tenant_listener="127.0.0.1:${E2E_TENANT_LISTENER_PORT:-9444}"
log "functions suite: image $E2E_FUNCTION_IMAGE, tenant listener on loopback at $tenant_listener"

# The Agent with functions on and the tenant listener on loopback (the fixture in
# lib/common.sh). Only this suite passes the extra section.
work_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$work_dir\""
section="$(mktemp)"
register_cleanup "rm -f \"$section\""
write_functions_section "$section" "${E2E_TENANT_LISTENER_PORT:-9444}"
start_provider_agent "$work_dir" "${E2E_FUNCTIONS_AGENT_PORT:-9443}" "" "$section"

fail "98-serverless-functions: the Agent starts with functions on, but the five steps are not implemented yet (see the Status block in this file's header)."
