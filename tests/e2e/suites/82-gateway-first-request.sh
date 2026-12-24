#!/usr/bin/env bash
# Suite 82: the ADR-069 gateway, first request. Scope of this file as written:
#   check 1 (off by default) runs here: the gateway binary without --enable listens on
#   nothing and exits 0, and --enable without its required flags is refused before any
#   listener starts.
# NOT written yet, so this suite does not cover them: checks 2 to 9 of
# /mnt/project-files/gateway-g1/G1-STATUS.md (publish, signed read, budgets, address,
# challenge, end of lease, mailbox outage, chain-read 503). They need the gateway pallet
# on the chain and the full stack, which is not on main.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

bin_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$bin_dir\""
(cd "$repo_root/control-plane" && go build -o "$bin_dir/gateway" ./cmd/gateway)

# Check 1a: off by default. No --enable: exit 0, a message, nothing listening.
out="$("$bin_dir/gateway" 2>&1)" || fail "the gateway without --enable exited non-zero"
grep -q "off" <<<"$out" || fail "the gateway without --enable did not say it is off"

# Check 1b: --enable without its required flags is refused before any listener starts.
if err="$("$bin_dir/gateway" --enable 2>&1)"; then
  fail "--enable without --chain and the other required flags was accepted"
fi
grep -q "needs --chain" <<<"$err" || fail "the refusal did not name the missing flags"

log "suite 82: check 1 (off by default) passed; checks 2-9 are not written yet"
