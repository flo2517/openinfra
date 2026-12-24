#!/usr/bin/env bash
# Suite 106: a managed database on the dev stack (ADR-058, issue #350). Test-only build.
#
# What this suite does, in order:
#   1. builds the Agent with the test-only short retention (60 seconds, feature
#      `test-short-retention`) in a debug build, which is the only build that accepts it;
#   2. submits a managed database with `tenantctl database create` and `tenantctl submit
#      --database-dir`, which sets OPENINFRA_AGENT_MANAGED_DATABASES on the throwaway runner's
#      test Agent only (never in Compose defaults or in the images).
#
# Then it must stop: the customer's connection is not built yet. The steps that would follow
# (a customer container on the tenant's private network connecting with the printed connection
# string, data kept across an Agent and a database restart, a normal end, the deletion after the
# short delay) need the missing pieces named in the fail() below. The suite fails there on purpose;
# it never passes by skipping that step.
#
# Needs: the dev stack (make dev-up) and a runner that can run a debug cargo build.

set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
source "$repo_root/tests/e2e/lib/common.sh"

log "106: a managed database on the stack, test-only short retention build"

# A debug build of the Agent with the test feature: a release build refuses the feature by design.
bin_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$bin_dir\""
cargo build --quiet --manifest-path "$repo_root/provider-agent/Cargo.toml" -p agent-cli --features test-short-retention
install -m 0755 "$repo_root/provider-agent/target/debug/agent-cli" "$bin_dir/agent-cli"
( cd "$repo_root/control-plane" && go build -o "$bin_dir/tenantctl" ./cmd/tenantctl )
log "built the test-only agent-cli and tenantctl into $bin_dir"

work_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$work_dir\""
db_dir="$work_dir/database"

log "1. Create the database's keys on the tenant side and submit it"
"$bin_dir/tenantctl" database create --dir "$db_dir" --workload-id "$(python3 -c 'import uuid; print(uuid.uuid4())')" \
  || fail "tenantctl database create failed"

log "2. Stop: the customer's connection is not built yet"
# Missing product pieces, as found by reading the code (not by a run):
#   a. tenantctl prints no connection string. tenantdbkeys.ConnectionString exists and has no caller.
#   b. the database's private address is not printed for a customer; the mesh prints overlay
#      addresses only for the tenant's own leases.
#   c. no customer container connects to a managed database: the server pin and the password reach
#      the customer's container through no tool yet.
fail "missing product piece: tenantctl has no command that prints a managed database's connection string with its private address (tenantdbkeys.ConnectionString has no caller); the customer connection, restart, normal end and deletion steps cannot run until it exists"
