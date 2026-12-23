#!/usr/bin/env bash
# Suite 99: ADR-049 Amendment 6 -- a provider that changed its key is still paid.
#
# Suite 70 with E2E_SUITE70_ROTATE_KEY=1: an Agent changes its key, then deploys
# a tenant's workload and is charged for it, above zero, by a partial statement
# and by its closing statement, both signed by the new key (the chain refuses
# the old one). Not waited for: the 30 minutes after which a charge is moved to
# the provider's balance; that step reads no key.
#
# Suite 88 covers the rotation commands and a rotated validator's score.
#
# Precondition: as suite 70, the full Compose stack with on-chain scheduling.
# About 15 minutes.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
E2E_SUITE70_ROTATE_KEY=1 exec bash "$repo_root/tests/e2e/suites/70-agent-spec-delivery.sh"
