#!/usr/bin/env bash
set -euo pipefail

# ADR-044 Amendment 1 rule 5 -- DEV/E2E-ONLY provider funding.
#
# Transfers MinProviderStake plus the ADR-046 §2 fee float from the dev
# genesis account (the Control Plane's bridge/sudo account -- the only
# account endowed at genesis, blockchain/node/src/chain_spec.rs) to each dev
# provider account named on the command line. This is NOT custody: the
# genesis account transfers its OWN funds, and the provider still bonds with
# its OWN key (pallet-provider-registry's bond_stake is ensure_signed --
# ADR-036 §1's self-service rule holds; no Control Plane code path ever
# transfers funds to a provider, Amendment 1 rule 5). The script lives in
# deployments/, never in a Control Plane binary.
#
# CHAIN-SPEC GUARD (Amendment 1 required test 7): the script refuses to run
# against any chain whose chain spec is not `openinfra-dev` or
# `openinfra-local`. The spec `id` itself is not exposed over JSON-RPC, so
# the live identity signal is `system_chain` -- the spec's `name` -- checked
# against the two dev specs' names ("OpenInfra Development" = openinfra-dev,
# "OpenInfra Local Testnet" = openinfra-local; the name<->id table is
# blockchain/node/src/chain_spec.rs, and both names are unique to their id
# there). The check runs BEFORE any funds move; an unknown chain is a hard
# refusal, never a warning.
#
# Usage:
#   deployments/scripts/fund-dev-providers.sh <account-hex>[:label] [<account-hex>[:label] ...]
#
# Each <account-hex> is a 32-byte (64 hex char) chain account -- the
# provider Agent's identity public key. Get one with:
#   (cd <agent work dir> && cargo run -p agent-cli -- account)   # or the built binary
# <label> is optional and only names the account in the log lines.
#
# Environment overrides (the bootstrap-network-validators.sh idiom):
#   SUBSTRATE_RPC_URL  default http://127.0.0.1:9944 (the Compose stack's
#                      host-exposed node port)
#   PROVIDER_STAKE     default 1000 -- mirrors the runtime's
#                      MinProviderStake (blockchain/runtime/src/lib.rs);
#                      the amount the provider must be able to bond
#   FEE_FLOAT          default 100 -- ADR-046 §2's operational float on top
#                      of the bond (Amendment 1 rule 2's third condition;
#                      the runtime is feeless until #230, so today this is a
#                      forward-looking guard)
#
# Idempotent in the bootstrap script's sense: re-running costs the genesis
# account one more transfer per provider (negligible against its 1,000,000
# genesis balance) and is always safe -- the provider's bond decision reads
# the finalized state first and never bonds an already-bonded provider.
#
# After funding, the script waits 15 s for the transfers to finalize before
# exiting -- the bootstrap-network-validators.sh precedent: a next step that
# reads balances (the provider Agent's bond decision) must not race the
# transfer's finality.

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

GO=${GO:-go}
SUBSTRATE_RPC_URL=${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}
# Mirrors the runtime's MinProviderStake (blockchain/runtime/src/lib.rs) --
# the same mirror discipline control-plane's registrar.go applies to its own
# copy: the runtime's gate remains authoritative, a stale mirror here can
# only under-fund (loudly, at the provider's bond step), never over-fund.
PROVIDER_STAKE=${PROVIDER_STAKE:-1000}
FEE_FLOAT=${FEE_FLOAT:-100}
FUND_AMOUNT=$((PROVIDER_STAKE + FEE_FLOAT))

bridge_key="$repo_root/deployments/local/certs/bridge-key.pem"

# The two dev chain specs' names, the live signal for the chain-spec guard
# (system_chain returns the spec's `name`; the id is not exposed over RPC).
# Keep in sync with blockchain/node/src/chain_spec.rs.
dev_chain_names=("OpenInfra Development" "OpenInfra Local Testnet")

usage() {
  echo "usage: fund-dev-providers.sh <account-hex>[:label] [<account-hex>[:label] ...]" >&2
  echo "  dev/E2E-only (ADR-044 Amendment 1 rule 5): funds each provider account with" >&2
  echo "  MinProviderStake + fee float from the dev genesis account. Refuses any chain" >&2
  echo "  whose spec is not openinfra-dev / openinfra-local." >&2
  exit 2
}

# --- arguments: at least one account, each a 32-byte hex (optional :label) --
[[ $# -ge 1 ]] || usage
accounts=()
labels=()
for arg in "$@"; do
  account="${arg%%:*}"
  label="${arg#*:}"
  [[ "$label" == "$arg" ]] && label="$account"
  if [[ ! "$account" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "fund-dev-providers: '$account' is not a 64-hex-char (32-byte) chain account" >&2
    exit 1
  fi
  # The all-zero account is never a valid provider account (the pallet
  # rejects it at registration; fund it and it is dust moved for nothing).
  if [[ "$account" =~ ^0{64}$ ]]; then
    echo "fund-dev-providers: refusing the all-zero account" >&2
    exit 1
  fi
  accounts+=("$(tr '[:upper:]' '[:lower:]' <<<"$account")")
  labels+=("$label")
done

if [[ ! -f "$bridge_key" ]]; then
  echo "fund-dev-providers: $bridge_key does not exist -- the dev stack's genesis account key is generated with the stack (run 'make dev-up' once, or generate-dev-certs.sh)" >&2
  exit 1
fi

# --- wait for the chain to answer system_health (bootstrap idiom) -----------
echo "fund-dev-providers: waiting for $SUBSTRATE_RPC_URL to answer system_health..."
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
  echo "fund-dev-providers: $SUBSTRATE_RPC_URL never became healthy" >&2
  exit 1
fi

# --- the chain-spec guard (required test 7): refuse before any funds move ---
# system_chain returns the chain spec's name. Anything other than the two
# dev specs' names is a hard refusal: this script moves real (dev) funds from
# the genesis account, and running it against an unknown -- or production --
# chain is exactly the threat Amendment 1's threat table names ("Dev funding
# script run against a real network").
chain_name=$(curl --fail --silent --show-error -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"system_chain","params":[]}' \
  "$SUBSTRATE_RPC_URL/" 2>/dev/null \
  | sed -n 's/.*"result"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' || true)
if [[ -z "$chain_name" ]]; then
  echo "fund-dev-providers: REFUSING to run -- could not read the chain spec name from $SUBSTRATE_RPC_URL" >&2
  echo "fund-dev-providers: (system_chain returned no result); no funds were moved." >&2
  exit 1
fi
spec_ok=0
for name in "${dev_chain_names[@]}"; do
  if [[ "$chain_name" == "$name" ]]; then
    spec_ok=1
    break
  fi
done
if [[ "$spec_ok" -ne 1 ]]; then
  echo "fund-dev-providers: REFUSING to run -- chain at $SUBSTRATE_RPC_URL reports spec name '$chain_name'," >&2
  echo "fund-dev-providers: which is neither dev spec (openinfra-dev / openinfra-local --" >&2
  echo "fund-dev-providers: blockchain/node/src/chain_spec.rs). This script is dev/E2E-only" >&2
  echo "fund-dev-providers: (ADR-044 Amendment 1 rule 5); no funds were moved." >&2
  exit 1
fi
echo "fund-dev-providers: chain spec guard passed ('$chain_name' is a dev spec)"

# --- fund each account from the genesis account (bootstrap idiom) -----------
# `go run ./cmd/controlplane-admin` resolves against the control-plane
# module, so the funding loop runs from there (the bootstrap script's exact
# shape: cd into control-plane/, SUBSTRATE_RPC_URL + SUBSTRATE_SIGNER_KEY_FILE
# from the environment).
for i in "${!accounts[@]}"; do
  account="${accounts[$i]}"
  label="${labels[$i]}"
  echo "fund-dev-providers: funding $label (account=$account, amount=$FUND_AMOUNT = MinProviderStake $PROVIDER_STAKE + fee float $FEE_FLOAT)"
  # Retried and failure-tolerant for the same reason bootstrap-network-
  # validators.sh is (PR #135 review): a bare, unretried call would let a
  # single transient chain-RPC hiccup abort the whole script under `set -e`.
  # fund_output is kept so the LAST attempt's output can be surfaced if
  # funding never succeeds -- distinguishing a permanent misconfiguration
  # (wrong signer key, wrong RPC endpoint) from a transient one.
  fund_output=""; attempt=0; funded=0
  for attempt in $(seq 1 10); do
    if fund_output=$(
      cd "$repo_root/control-plane"
      SUBSTRATE_RPC_URL="$SUBSTRATE_RPC_URL" SUBSTRATE_SIGNER_KEY_FILE="$bridge_key" \
        "$GO" run ./cmd/controlplane-admin fund-account "$account" "$FUND_AMOUNT" 2>&1
    ); then
      funded=1
      break
    fi
    sleep 3
  done
  if [[ "$funded" -ne 1 ]]; then
    echo "fund-dev-providers: $label funding failed after $attempt attempts; last \`fund-account\` output:" >&2
    echo "$fund_output" >&2
    exit 1
  fi
  echo "fund-dev-providers: $label funded"
done

# Wait for the transfers to finalize before exiting (the bootstrap
# precedent's 15 s): the next step -- the provider Agent's bond decision --
# reads FINALIZED state, and a balance read that races the transfer's
# finality sees the pre-funding balance (a named shortfall, retried -- never
# wrong, but pointlessly degraded for one tick).
echo "fund-dev-providers: waiting 15s for the transfers to finalize..."
sleep 15

echo "fund-dev-providers: done -- each provider now bonds with its OWN key (bond_stake, ADR-036 §1 self-service); the Control Plane never fronts collateral"
