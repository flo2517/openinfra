#!/usr/bin/env bash
# Suite 100: the tenant log path (ADR-053 OW1b, ADR-068 Amendment 2). NOT RUN: the plan is in
# /mnt/project-files/observability/e2e-100-tenant-logs-plan.md (rows R1 to R6, with their blockers).
#
# Off by default. Set E2E_TENANT_LOGS=1 to run it. The suite does not yet drive the log path: three
# rows are blocked (R1: no tenantctl command for a granted put; R3 and R4: the Agent does not send
# observation batches to storage yet). When enabled, the suite fails and names those blockers, so a
# run can never report the log path as proven.
set -euo pipefail

if [[ "${E2E_TENANT_LOGS:-0}" != "1" ]]; then
  echo "suite 100-tenant-logs: NOT RUN (set E2E_TENANT_LOGS=1 to run it; see the plan in the observability folder)"
  exit 0
fi

echo "suite 100-tenant-logs: the log path cannot be proven yet. Blocked rows:" >&2
echo "  R1 a granted put: no tenantctl command for it (Store.PutGranted exists, no CLI)" >&2
echo "  R3 a rotated writer key: needs the Agent writer" >&2
echo "  R4 a silent stream (start head): needs the Agent to send observation batches to storage" >&2
echo "  R2, R5, R6 wait for R1." >&2
exit 1
