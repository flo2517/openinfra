#!/usr/bin/env bash
# K9 attested-log check for suite 70 (issue #339, ADR-039 Amendment 3).
#
# Runs only when suite 70 is started with E2E_K9_ATTESTATION=1, after row 1's
# tenant-signed stop (the Control Plane is down, the pull Agent is still up,
# and its attestation switch is on -- test stack only).
#
# What it proves, and nothing more:
#   1. the Agent's own signed entries for the workload (RUNNING at the deploy,
#      STOPPED at the completion) were accepted by the Control Plane once it
#      came back, and were exported from the Control Plane's database;
#   2. the tenant-call export for the STOPPED entry's anchor reads the lease as
#      completed, with the terminal block at or before that anchor;
#   3. observe, run with the Control Plane STOPPED again, joins them and says
#      verified: LEASE_COMPLETED, consumer-signed, provider-signed entries.
# It does not prove the whole of K9: the lease's detailed history cannot be read
# elsewhere while its Control Plane is down, the RUNNING anchors are not checked,
# and the time of the stop is not proved (observe prints these as its limits).
#
# Inputs (from suite 70): E2E_HOOK_LEASE, E2E_HOOK_PROVIDER (chain account, hex),
# E2E_HOOK_WORKLOAD, E2E_HOOK_CHAIN_RPC, E2E_HOOK_REPO_ROOT, E2E_HOOK_BRIDGE (the
# configured custodial account, 32 bytes of hex), E2E_BIN_DIR, and E2E_HOOK_TEST_DIR. Exits non-zero with the reason on any failure.

set -euo pipefail

log() { echo "[k9-attested] $*" >&2; }
fail() { log "FAIL: $*"; exit 1; }

: "${E2E_HOOK_LEASE:?}" "${E2E_HOOK_PROVIDER:?}" "${E2E_HOOK_WORKLOAD:?}"
: "${E2E_HOOK_CHAIN_RPC:?}" "${E2E_HOOK_REPO_ROOT:?}" "${E2E_BIN_DIR:?}" "${E2E_HOOK_TEST_DIR:?}" "${E2E_HOOK_BRIDGE:?}"
[[ "$E2E_HOOK_BRIDGE" =~ ^(0x)?[0-9a-fA-F]{64}$ ]] || fail "E2E_HOOK_BRIDGE is not a 32-byte account: pass the configured bridge account"

repo_root="$E2E_HOOK_REPO_ROOT"
work="$E2E_HOOK_TEST_DIR/k9-attested"
mkdir -p "$work"
compose() { docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml" "$@"; }

set -a
. "$repo_root/.env"
set +a
[[ -n "${DATABASE_URL:-}" ]] || fail "DATABASE_URL is not set in $repo_root/.env"

account="$(printf '%s' "$E2E_HOOK_PROVIDER" | tr -d '[:space:]' | sed 's/^0x//')"
[[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "E2E_HOOK_PROVIDER is not a 32-byte account: $E2E_HOOK_PROVIDER"

# The Control Plane's provider id is sha256 of the Agent's public key (join id).
provider_id="$(python3 -c 'import hashlib,binascii,sys;print(hashlib.sha256(binascii.unhexlify(sys.argv[1])).hexdigest())' "$account")"
subject="$provider_id:$E2E_HOOK_WORKLOAD"
log "subject $subject (lease $E2E_HOOK_LEASE)"

# Build the two tools this check uses, once, into the suite's bin dir.
for tool in controlplane-admin k9export observe; do
  if [[ ! -x "$E2E_BIN_DIR/$tool" ]]; then
    ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/$tool" "./cmd/$tool" ) || fail "could not build $tool"
  fi
done

# 1. The Control Plane must be up to accept the Agent's entries. They waited in
#    the Agent's outbox while it was down; a restart delivers them.
compose start control-plane >/dev/null || fail "could not start control-plane for the attested export"
log_file="$work/attested.log.json"
exported=0
for _ in $(seq 1 48); do
  if "$E2E_BIN_DIR/controlplane-admin" export-attested-log "$provider_id" "$E2E_HOOK_WORKLOAD" "$log_file" >/dev/null 2>&1; then
    if python3 - "$log_file" <<'PY'
import json, sys
types = [e["event_type"] for e in json.load(open(sys.argv[1]))["entries"]]
sys.exit(0 if "RUNNING" in types and "STOPPED" in types else 1)
PY
    then
      exported=1
      break
    fi
  fi
  sleep 5
done
[[ "$exported" == "1" ]] || fail "the Control Plane did not hold the Agent's RUNNING and STOPPED entries within 240s (see the Agent's log)"
log "the Control Plane holds the Agent's RUNNING and STOPPED entries for $subject"

# The export names the anchor of the STOPPED entry shown: the first STOPPED after
# the last RUNNING (a late Stop RPC can add a second one). With no STOPPED, it is
# the last entry's anchor.
anchor="$(python3 - "$log_file" <<'PY'
import json, sys
entries = json.load(open(sys.argv[1]))["entries"]
last_running = max((i for i, e in enumerate(entries) if e["event_type"] == "RUNNING"), default=-1)
stops = [e for i, e in enumerate(entries) if i > last_running and e["event_type"] == "STOPPED"]
shown = stops[0] if stops else entries[-1]
print("0x" + shown["chain_anchor"]["block_hash"].removeprefix("0x").lower())
PY
)"
[[ "$anchor" =~ ^0x[0-9a-f]{64}$ ]] || fail "the last entry names no anchor hash"

# 2. The tenant-call export at that anchor, read from the chain node.
export_file="$work/tenant-export.json"
"$E2E_BIN_DIR/k9export" -rpc "$E2E_HOOK_CHAIN_RPC" -lease "$E2E_HOOK_LEASE" -anchor "$anchor" -bridge "$E2E_HOOK_BRIDGE" >"$export_file" \
  || fail "k9export refused lease $E2E_HOOK_LEASE at anchor $anchor"

# The genesis the operator expects comes from the chain node itself, not from the export.
genesis="$(curl -fsS -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[0]}' "$E2E_HOOK_CHAIN_RPC" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["result"])')"
[[ "$genesis" =~ ^0x[0-9a-fA-F]{64}$ ]] || fail "could not read the chain's genesis hash"

# 3. Stop the Control Plane again: observe must join the two without it.
compose stop control-plane >/dev/null || fail "could not stop control-plane again before observe"
log "control-plane stopped again: observe runs without it"

observe_out="$work/observe.json"
rc=0
"$E2E_BIN_DIR/observe" -log "$log_file" -export "$export_file" -provider "$account" \
  -genesis "$genesis" -subject "$subject" >"$observe_out" || rc=$?
if [[ "$rc" != "0" ]]; then
  cat "$observe_out" >&2 || true
  fail "observe did not verify the attested log (exit $rc)"
fi
python3 - "$observe_out" <<'PY' || fail "observe's result does not match the expected shape (see $observe_out)"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["verdict"] == "verified", r["verdict"]
assert r["stop_reason"] == "LEASE_COMPLETED", r.get("stop_reason")
assert r["who_asked"] == "consumer-signed", r["who_asked"]
assert r["subject"] and r["as_of"].startswith("as of block "), r
assert r["tenant_calls"]["source"] == "read by the exporter, not checked here", r["tenant_calls"]
assert r["limits"], "observe must print its limits"
PY
log "observe: verified (LEASE_COMPLETED, consumer-signed, $subject, as of the finalized head)"
echo "K9_ATTESTED_STATUS=pass"
