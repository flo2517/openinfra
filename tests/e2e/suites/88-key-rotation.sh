#!/usr/bin/env bash
# Suite 88: ADR-049 Amendment 6 -- a provider and a validator each change their
# signing key on a live chain and keep their account.
#
# Provider, with the Control Plane stopped (rotate-key refuses to run behind one):
#   1. a fresh Agent identity: funded, registered, verified by governance,
#      bonded and activated, as in suite 85;
#   2. `agent-cli rotate-key` -- it returns only once the finalized chain shows
#      the new key;
#   3. a second `agent-cli rotate-key` -- this one is submitted by the first new
#      key, through Keys.act_as, so it proves that key acts for the account.
#
# Validator:
#   4. a fresh validator key: funded, registered;
#   5. `networkvalidator rotate-key`;
#   6. `status` and `request-exit` signed with the new key: the chain answers for
#      the first account, and takes a call from the new key on its behalf.
#
# The exit in step 6 takes the fresh validator out of the active set again, so
# the dev stack keeps its three validators.
#
# Precondition: the dev chain is up (`make dev-up`).
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up blockchain-node

if "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx control-plane; then
  "${compose[@]}" stop control-plane >/dev/null \
    || fail "could not stop control-plane"
  register_cleanup "${compose[*]} start control-plane >/dev/null 2>&1 || true"
fi

work_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$work_dir\""
agent_dir="$work_dir/agent"
mkdir -p "$agent_dir"

# -- provider ----------------------------------------------------------------

(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" init >/dev/null) \
  || fail "agent-cli init failed"
prepare_agent_for_bonded_join "$agent_dir" "rotation-agent" \
  || fail "could not fund, register and verify the rotating provider"

# Runs one agent-cli step in the provider's directory. Sets last_out.
agent_step() {
  if ! last_out="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" "$@" 2>&1)"; then
    fail "agent-cli $* failed: $last_out"
  fi
  log "agent-cli $*: $last_out"
}

agent_step bond
agent_step activate

agent_step account
account="$(tail -n 1 <<<"$last_out")"
[[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "agent-cli account printed no 64-hex account: '$account'"

# Rotates once and sets new_key to the key that now signs for the account.
rotate_provider() {
  agent_step rotate-key
  new_key="$(sed -n "s/^Rotated: the provider account $account is now signed for by the key \([0-9a-f]\{64\}\)\$/\1/p" <<<"$last_out")"
  [[ -n "$new_key" ]] || fail "rotate-key did not report a new key for account $account: $last_out"
}

rotate_provider
first_key="$new_key"
[[ "$first_key" != "$account" ]] || fail "the first rotation kept the account's own key"

rotate_provider
[[ "$new_key" != "$first_key" && "$new_key" != "$account" ]] \
  || fail "the second rotation did not move to a new key"

agent_step account
[[ "$(tail -n 1 <<<"$last_out")" == "$account" ]] || fail "the account changed with the key"
# The commands still read the account's records, not the new key's.
agent_step bond
grep -q 'Already bonded' <<<"$last_out" || fail "bond did not find the account's bond after the rotations: $last_out"
log "provider pass: account $account kept, signed for by $new_key after two rotations"

# -- validator ---------------------------------------------------------------

validator_bin="$work_dir/networkvalidator"
go build -C "$repo_root/control-plane" -o "$validator_bin" ./cmd/networkvalidator \
  || fail "could not build networkvalidator"

old_key_file="$work_dir/validator-old.pem"
new_key_file="$work_dir/validator-new.pem"
(umask 077 && openssl genpkey -algorithm ed25519 -out "$old_key_file" \
  && openssl genpkey -algorithm ed25519 -out "$new_key_file") \
  || fail "could not generate the validator keys"
validator_account="$(openssl pkey -in "$old_key_file" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')"
[[ "$validator_account" =~ ^[0-9a-f]{64}$ ]] || fail "could not derive the validator account"

rpc_url="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
SUBSTRATE_RPC_URL="$rpc_url" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "$validator_account:rotation-validator" >/dev/null \
  || fail "could not fund the rotating validator"

# Runs one networkvalidator command with the key in $1. Sets last_out.
validator_step() {
  local key_file="$1"
  shift
  if ! last_out="$(SUBSTRATE_RPC_URL="$rpc_url" VALIDATOR_SIGNER_KEY_FILE="$key_file" \
      "$validator_bin" "$@" 2>&1)"; then
    fail "networkvalidator $1 failed: $last_out"
  fi
  log "networkvalidator $1: $last_out"
}

# Waits until `status`, signed with the key in $1, shows the line $2.
wait_validator_status() {
  local deadline=$((SECONDS + 90)) status
  while true; do
    # Read whole before matching: `status` prints more lines after further
    # reads, and a pipe closed by grep would fail it under pipefail.
    status="$(SUBSTRATE_RPC_URL="$rpc_url" VALIDATOR_SIGNER_KEY_FILE="$1" \
      "$validator_bin" status 2>&1)" || true
    grep -qx "$2" <<<"$status" && return 0
    ((SECONDS < deadline)) || fail "the validator status never showed '$2': $status"
    sleep 3
  done
}

validator_step "$old_key_file" register 1000
wait_validator_status "$old_key_file" "status: ACTIVE"
validator_step "$old_key_file" rotate-key "$new_key_file"
wait_validator_status "$new_key_file" "status: ACTIVE"
validator_step "$new_key_file" request-exit
wait_validator_status "$new_key_file" "status: EXITING"
log "validator pass: account $validator_account kept, its new key asked to exit for it"
