#!/usr/bin/env bash
# Suite 76: ADR-051 stage 2 -- signed SecretUpdate with live rotation.
#
# STATUS: DRAFT, UNRUN. This suite has never executed. It exits 2 on purpose so
# that nothing reads it as a pass. Remove the guard below only after the steps
# have run once on a real stack and the result has been reported.
#
# Intended rows, reported row by row (ADR-043 §2):
#
#   row 1  a pull-mode Agent with secret_sync.enabled=true and a deployed
#          workload whose spec carries one secret (tenantctl submit --secret
#          NAME=FILE --tsi-seed FILE). The mounted value equals the file.
#   row 2  tenantctl secret-update with version 2 writes a new value. Within
#          two sync intervals the mount holds the new value, and the Agent's
#          version store records 2.
#   row 3  a replayed update at version 2, and a lower version, are refused.
#          The mount keeps the value from row 2.
#   row 4  an update whose PUT is authenticated by a wrong wallet is refused by
#          the mailbox (403). Nothing changes on the Agent.
#   row 5  a Control Plane-less rotation: the Agent restarts, reads its stored
#          rotation binding, and applies the next update.
#
# Preconditions not yet covered by this draft:
#   - the compose stack must mount a shared host tmpfs for the secrets dir;
#   - a helper to read the mounted file from the workload's container;
#   - the Agent must be started with secret_sync.enabled: true.
#
# Suite 70 is the setup reference: a disposable pull-mode Agent, the mailbox,
# and tenantctl. Reuse its helpers rather than copying them here.

set -euo pipefail

echo "suite 76 (secret rotation) is a DRAFT and has not run; refusing to report a pass." >&2
exit 2
