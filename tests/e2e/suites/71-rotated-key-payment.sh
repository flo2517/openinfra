#!/usr/bin/env bash
# Suite 71: ADR-049 Amendment 6 -- a provider that changed its key is still paid.
#
# Suite 70 with E2E_SUITE70_ROTATE_KEY=1: an Agent changes its key, then deploys
# a tenant's workload. A partial statement charges it above zero, and the
# Agent's closing statement ends the escrow; both are signed by the new key (the
# chain refuses the old one). The closing may add nothing to the total. Not
# waited for: the 30 minutes after which a charge is moved to the provider's
# balance; that step reads no key.
#
# The provider's published encryption key changes with it (checked on chain).
# ADR-045 test 9: a lease whose spec was sealed to the old key before the
# rotation still deploys after it, and a new lease deploys from a spec sealed to
# the new key. Once the replaced seed is erased, a spec sealed to it is refused
# (rows E3 and E4 of suite 70; the erasure logic itself is also a library test).
# Suite 88 covers the rotation commands and a rotated validator's score.
#
# Precondition: the full Compose stack is up (`make dev-up`).
# About 15 minutes.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
E2E_SUITE70_ROTATE_KEY=1 exec bash "$repo_root/tests/e2e/suites/70-agent-spec-delivery.sh"
