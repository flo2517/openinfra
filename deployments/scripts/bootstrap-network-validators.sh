#!/usr/bin/env bash
set -euo pipefail

# Funds and registers EACH of the three Network Validator signing keys that
# generate-dev-certs.sh generated (ADR-011/013), whether or not its daemon
# container runs. ADR-049 Amendment 3: provider verification is a governance
# proposal that needs >= 3 ACTIVE validators (GovernanceMinActiveValidators =
# ValidatorMinQuorum = 3), and `controlplane-admin verify-provider` plays the
# dev validators with those keys. register_validator is a plain signed
# extrinsic from the key (stake reserved from a funded balance) -- it needs
# only the key and the chain, never a running daemon -- so the default stack
# (a single `networkvalidator` daemon; `networkvalidator-2`/`-3` are in the
# opt-in "multi-node" Compose profile, COMPOSE_PROFILES=multi-node) registers
# all three. The two extra registrations are keys without a daemon: they vote
# only through verify-provider, and (no liveness slashing exists, only
# ADR-018's dispute-driven slashing of round submitters) cost nothing. Run by `make dev-up` after
# `docker compose ... up -d --wait`, i.e. only once the chain and
# Control Plane are already healthy -- unlike cert/key generation, this
# step needs a live chain to submit extrinsics against, so it cannot run
# alongside generate-dev-certs.sh.
#
# Every extrinsic here runs on the host, over the Compose stack's
# host-exposed ports (127.0.0.1:9944), the same convention this repo's
# other dev bootstrap steps already use (see README.md's Provider Join
# development flow running agent-cli directly on the host). Idempotent:
# safe to re-run on every `make dev-up`, including against an
# already-bootstrapped stack -- see is_registered below.

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repo_root"

GO=${GO:-go}
SUBSTRATE_RPC_URL=${SUBSTRATE_RPC_URL:-http://127.0.0.1:${BLOCKCHAIN_RPC_PORT:-9944}}
# Twice pallet-network-validator's MinStake (blockchain/runtime/src/
# lib.rs: MinValidatorStake=1_000). The stake is reserved; what is left of
# FUND_AMOUNT below is the fee float (ADR-046 wired transaction payment, so
# every extrinsic costs a few units).
VALIDATOR_STAKE=${VALIDATOR_STAKE:-2000}
# The free balance left after the stake reservation pays the fees of the
# validator's own register/evidence/close_round calls and, since ADR-049
# Amendment 3, the governance propose/vote/execute extrinsics `controlplane-admin
# verify-provider` signs with these keys (a few units each). 500 is a generous
# float against the funder's 1,000,000-unit genesis balance.
VALIDATOR_FEE_FLOAT=${VALIDATOR_FEE_FLOAT:-500}
FUND_AMOUNT=$((VALIDATOR_STAKE + VALIDATOR_FEE_FLOAT))

# Issue #312 (bridge-signer nonce contention): the funding transfers below
# sign with the dev FUNDER key -- the dedicated genesis-endowed account
# generate-dev-certs.sh generates next to the bridge key -- not with the
# bridge key, so funding no longer races the Control Plane's own
# bridge-key submissions for one account's nonce sequence. The funder is
# an ordinary account (no sudo, no pallet origin); the chain spec endows
# its public half at genesis (OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE).
funder_key="$repo_root/deployments/local/certs/funder-key.pem"
validator_dir="$repo_root/deployments/local/validators"
compose_args=(--env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml")

if [[ ! -f "$funder_key" ]]; then
  echo "bootstrap-network-validators: $funder_key does not exist -- run generate-dev-certs.sh (or make dev-up) first" >&2
  exit 1
fi

echo "bootstrap-network-validators: waiting for $SUBSTRATE_RPC_URL to answer system_health..."
chain_ready=0
for _ in $(seq 1 60); do
  if curl --fail --silent --show-error -H 'content-type: application/json' \
      --data '{"jsonrpc":"2.0","id":1,"method":"system_health","params":[]}' \
      "$SUBSTRATE_RPC_URL/" 2>/dev/null | grep -q '"result"'; then
    chain_ready=1
    break
  fi
  sleep 2
done
if [[ "$chain_ready" -ne 1 ]]; then
  echo "bootstrap-network-validators: $SUBSTRATE_RPC_URL never became healthy" >&2
  exit 1
fi

# All three generated validator keys are bootstrapped regardless of which
# daemon containers run (see the header): governance needs the whole set Active.
running_services=$(docker compose "${compose_args[@]}" ps --status running --services)

# go_status runs `networkvalidator status` for key_file and prints its
# combined stdout+stderr, preserving its exit status -- split out of
# is_registered so a caller that needs the actual diagnostic text (e.g.
# bootstrap_one's final-failure report below) doesn't have to re-derive
# it, and so is_registered itself stays a plain predicate.
go_status() {
  local key_file=$1
  SUBSTRATE_RPC_URL="$SUBSTRATE_RPC_URL" VALIDATOR_SIGNER_KEY_FILE="$key_file" \
    "$GO" run ./cmd/networkvalidator status 2>&1
}

# is_registered reads the exit code of the built networkvalidator binary (see
# build_networkvalidator), not the text it prints: 0 means this signer has a
# validator record on the finalized chain, 3 means it does not (exitNotRegistered
# in cmd/networkvalidator). Any other failure, including a transient RPC error,
# counts as not registered. That is the safe direction to be wrong in: it
# under-reports registration and re-attempts funding or registration, which is
# harmless (a repeat transfer costs the funder a negligible amount, and a repeat
# register_validator fails as AlreadyRegistered, see pallet-network-validator's
# register_validator).

build_networkvalidator() {
  if [[ -n "${NETWORKVALIDATOR_BIN:-}" ]]; then
    return 0
  fi
  local bin
  bin=$(mktemp -d)/networkvalidator || return 1
  "$GO" build -o "$bin" ./cmd/networkvalidator || return 1
  NETWORKVALIDATOR_BIN=$bin
}

is_registered() {
  local key_file=$1 rc=0
  build_networkvalidator || return 1
  SUBSTRATE_RPC_URL="$SUBSTRATE_RPC_URL" VALIDATOR_SIGNER_KEY_FILE="$key_file" \
    "$NETWORKVALIDATOR_BIN" status >/dev/null 2>&1 || rc=$?
  [[ $rc -eq 0 ]]
}

bootstrap_one() {
  local service=$1 key_name=$2
  local key_file="$validator_dir/$key_name-key.pem"
  local public_file="$validator_dir/$key_name-public.hex"

  if [[ ! -f "$key_file" || ! -f "$public_file" ]]; then
    echo "bootstrap-network-validators: $key_file/$public_file missing -- run generate-dev-certs.sh (or make dev-up) first" >&2
    exit 1
  fi

  (
    cd "$repo_root/control-plane"
    if is_registered "$key_file"; then
      echo "bootstrap-network-validators: $service already registered, skipping"
      return
    fi

    local account
    account=$(tr -d '[:space:]' < "$public_file")
    echo "bootstrap-network-validators: funding $service (account=$account, amount=$FUND_AMOUNT)"
    # Retried and failure-tolerant for the same reason the register loop
    # below is (PR #135 review): a bare, unretried call here would let a
    # single transient chain-RPC hiccup on the funding transfer abort
    # this whole script under `set -e`, even though the very next step
    # (register_validator) is explicitly designed to tolerate exactly
    # that class of failure. fund_output is kept so the *last* attempt's
    # output can be surfaced if funding never succeeds -- distinguishing
    # a permanent misconfiguration (bad SUBSTRATE_SIGNER_KEY_FILE, wrong
    # SUBSTRATE_RPC_URL) from a transient one, instead of both looking
    # identical the way a fully discarded/never-retried failure would.
    local fund_output="" attempt funded=0
    for attempt in $(seq 1 10); do
      if fund_output=$(SUBSTRATE_RPC_URL="$SUBSTRATE_RPC_URL" SUBSTRATE_SIGNER_KEY_FILE="$funder_key" \
          "$GO" run ./cmd/controlplane-admin fund-account "$account" "$FUND_AMOUNT" 2>&1); then
        funded=1
        break
      fi
      sleep 3
    done
    if [[ "$funded" -ne 1 ]]; then
      # Name the actual error, not just the attempt count: the last
      # matching line is the RPC or runtime reason; the full output follows
      # for anything the pattern misses. The runtime version is printed
      # too, because a spec/transaction version mismatch between the
      # Control Plane and the running runtime fails every attempt the same
      # way.
      local last_error runtime_version
      last_error=$(grep -iE 'error|unsupported|refus|inability|banned|priority|invalid|failed' <<<"$fund_output" | tail -n 1 || true)
      runtime_version=$(curl --silent --max-time 5 -H 'content-type: application/json' \
        --data '{"jsonrpc":"2.0","id":1,"method":"state_getRuntimeVersion","params":[]}' \
        "$SUBSTRATE_RPC_URL/" 2>/dev/null | grep -oE '"specVersion":[0-9]+|"transactionVersion":[0-9]+' | tr '\n' ' ' || true)
      echo "bootstrap-network-validators: $service funding failed after $attempt attempts" >&2
      echo "bootstrap-network-validators: last error: ${last_error:-<no matching line; see full output below>}" >&2
      echo "bootstrap-network-validators: chain runtime: ${runtime_version:-<state_getRuntimeVersion unavailable>}" >&2
      echo "bootstrap-network-validators: full last \`fund-account\` output:" >&2
      echo "$fund_output" >&2
      exit 1
    fi

    # Wait for the funding transfer to actually finalize before the
    # *first* register_validator attempt, rather than racing it in
    # immediately. Confirmed live: register_validator on a still-zero
    # balance is rejected at the transaction-pool validity stage (RPC
    # error 1010, "Inability to pay some fees"), not just at dispatch --
    # and because this account's every register_validator submission is
    # byte-identical (same nonce=0, same call, an immortal era), the pool
    # then *bans* that exact extrinsic hash (RPC error 1012, "Transaction
    # is temporarily banned") for a long, fixed cooldown. Once that
    # happens, every retry in the loop below keeps resubmitting the same
    # banned bytes and cannot succeed until the ban itself expires -- no
    # amount of retrying works around it, so avoiding a premature first
    # attempt matters far more here than for most retry loops. 15s
    # comfortably clears this chain's observed finality lag (block time
    # ~3s; finalized trails best by a couple of blocks in practice).
    sleep 15

    echo "bootstrap-network-validators: registering $service (stake=$VALIDATOR_STAKE)"
    local register_output="" registered=0
    for attempt in $(seq 1 20); do
      # register_validator can legitimately fail transiently here (most
      # often: the funding transfer above hasn't finalized yet, so free
      # balance doesn't yet cover the stake reservation) -- `|| true`
      # keeps this retry loop alive on that failure instead of `set -e`
      # aborting the whole bootstrap on the first attempt; is_registered
      # below is what actually decides whether to keep retrying.
      # register_output is kept (not discarded to /dev/null) so the last
      # attempt's text can be surfaced below if registration never
      # succeeds.
      register_output=$(SUBSTRATE_RPC_URL="$SUBSTRATE_RPC_URL" VALIDATOR_SIGNER_KEY_FILE="$key_file" \
        "$GO" run ./cmd/networkvalidator register "$VALIDATOR_STAKE" 2>&1) || true
      sleep 3
      if is_registered "$key_file"; then
        registered=1
        break
      fi
    done
    if [[ "$registered" -ne 1 ]]; then
      echo "bootstrap-network-validators: $service did not become registered after $attempt attempts" >&2
      echo "bootstrap-network-validators: last \`register $VALIDATOR_STAKE\` output:" >&2
      echo "$register_output" >&2
      echo "bootstrap-network-validators: last \`status\` output:" >&2
      go_status "$key_file" >&2 || true
      exit 1
    fi
    echo "bootstrap-network-validators: $service registered"
  )
}

for entry in "networkvalidator:validator" "networkvalidator-2:validator-2" "networkvalidator-3:validator-3"; do
  service=${entry%%:*}
  key_name=${entry#*:}
  if ! echo "$running_services" | grep -qx "$service"; then
    echo "bootstrap-network-validators: $service has no running daemon (opt-in multi-node profile) -- registering its key anyway: ADR-049 governance needs >= 3 active validators"
  fi
  bootstrap_one "$service" "$key_name"
done

echo "bootstrap-network-validators: done"
