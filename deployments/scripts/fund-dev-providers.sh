#!/usr/bin/env bash
set -euo pipefail

# ADR-044 Amendment 1 rule 5 -- DEV/E2E-ONLY provider funding.
#
# Transfers MinProviderStake plus the ADR-046 §2 fee float from the dev
# FUNDER account to each dev provider account named on the command line
# -- and, under --tenant, to the dev tenant's account (see below). The
# funder is the dedicated genesis-endowed account this script signs with
# (issue #312: funding used to sign with the Control Plane's
# bridge key, the other genesis-endowed account, and raced the
# Control Plane's own bridge-key submissions for that one account's
# nonce sequence -- a lost transfer per collision; the funder is an
# ordinary account, no sudo and no pallet origin, endowed at genesis
# alongside the bridge account, blockchain/node/src/chain_spec.rs,
# from the funder-public.hex generate-dev-certs.sh generates next to the
# bridge key). This is NOT custody: the funder account transfers its OWN
# funds, and the provider still bonds with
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
#   deployments/scripts/fund-dev-providers.sh [--tenant] <account-hex>[:label] [<account-hex>[:label] ...]
#
# Each <account-hex> is a 32-byte (64 hex char) chain account -- the
# provider Agent's identity public key. Get one with:
#   (cd <agent work dir> && cargo run -p agent-cli -- account)   # or the built binary
# <label> is optional and only names the account in the log lines.
#
# --tenant (issue #305's scope-widening comment): also funds the DEV TENANT's
# account -- the wallet `control-plane/cmd/tenantctl` signs schedule_workload
# with (ADR-045 §1: the tenant's own Ed25519 seed, never the bridge's). The
# seed lives at deployments/local/tenant/tenant.key and is generated there on
# first use (32 bytes from /dev/urandom, mode 0600 -- the entrypoint's
# identity-key idiom); the funded account IS the seed's public key, derived
# with `tenantctl account` (#298's canonical tool -- the very derivation
# tenantctl submit signs with), the same contract as `agent-cli account` for
# a provider. The amount is the same dev float as a provider's: ADR-046
# fees (#298, merged) are charged up front on every extrinsic and
# schedule_workload holds its SchedulingDeposit, so this float is what the
# tenant pays them from -- re-running the script tops it up. The chain-spec
# guard, the health wait, and the finality wait apply unchanged. `make
# dev-up` calls the script with the compose Provider Agent's account AND
# --tenant (issue #305's wiring); --tenant may also be combined with
# positional accounts by hand.
#
# Environment overrides (the bootstrap-network-validators.sh idiom):
#   SUBSTRATE_RPC_URL  default http://127.0.0.1:9944 (the Compose stack's
#                      host-exposed node port)
#   PROVIDER_STAKE     default 1000 -- mirrors the runtime's
#                      MinProviderStake (blockchain/runtime/src/lib.rs);
#                      the amount the provider must be able to bond
#   REGISTRATION_HEADROOM default 20 -- ADR-049 stage D: the provider pays its
#                      own register_provider fee before bonding, on top of the
#                      bond and the float below.
#   FEE_FLOAT          default 100 -- ADR-046 §2's operational float on top
#                      of the bond (Amendment 1 rule 2's third condition).
#                      #298 (ADR-046) is merged: fees are charged up front on
#                      every extrinsic, so this float is what the bond's fee
#                      -- and the dev tenant's schedule_workload fee +
#                      SchedulingDeposit (10, --tenant mode) -- is paid from.
#                      A tenant bonds nothing, so its whole amount is free: an
#                      order needs 225 units free at signing (ADR-046
#                      Amendment 3), and costs about 10 on a small network.
#
# Idempotent in the bootstrap script's sense: re-running costs the funder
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
SUBSTRATE_RPC_URL=${SUBSTRATE_RPC_URL:-http://127.0.0.1:${BLOCKCHAIN_RPC_PORT:-9944}}
# Mirrors the runtime's MinProviderStake (blockchain/runtime/src/lib.rs) --
# the same mirror discipline control-plane's registrar.go applies to its own
# copy: the runtime's gate remains authoritative, a stale mirror here can
# only under-fund (loudly, at the provider's bond step), never over-fund.
PROVIDER_STAKE=${PROVIDER_STAKE:-1000}
FEE_FLOAT=${FEE_FLOAT:-100}
# ADR-049 stage D (issue #337): the provider now pays its OWN registration fee
# (register_provider, a few units) BEFORE its bond, so the account must hold
# bond + fee float AFTER that fee, or the bond step refuses "free balance does
# not cover the bond ... missing N". The headroom covers the registration and
# a few retried submissions; it is spendable float, not part of the bond.
REGISTRATION_HEADROOM=${REGISTRATION_HEADROOM:-20}
FUND_AMOUNT=${FUND_AMOUNT:-$((PROVIDER_STAKE + FEE_FLOAT + REGISTRATION_HEADROOM))}

# The dev FUNDER key (issue #312): this script's own signing identity for
# the funding transfers -- never the bridge key (the Control Plane's;
# sharing it is what made funding and CP submissions race on one nonce
# sequence). generate-dev-certs.sh generates the pair; the chain spec
# endows the public half at genesis (OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE).
funder_key="$repo_root/deployments/local/certs/funder-key.pem"
funder_public="$repo_root/deployments/local/certs/funder-public.hex"

# The two dev chain specs' names, the live signal for the chain-spec guard
# (system_chain returns the spec's `name`; the id is not exposed over RPC).
# Keep in sync with blockchain/node/src/chain_spec.rs.
dev_chain_names=("OpenInfra Development" "OpenInfra Local Testnet")

usage() {
  echo "usage: fund-dev-providers.sh [--tenant] <account-hex>[:label] [<account-hex>[:label] ...]" >&2
  echo "  dev/E2E-only (ADR-044 Amendment 1 rule 5): funds each provider account with" >&2
  echo "  MinProviderStake + fee float from the dev funder account. --tenant also funds" >&2
  echo "  the dev tenant's account (seed generated at deployments/local/tenant/tenant.key" >&2
  echo "  on first use). Refuses any chain whose spec is not openinfra-dev / openinfra-local." >&2
  exit 2
}

# --- arguments: --tenant flag plus at least one account (or --tenant alone),
# each account a 32-byte hex (optional :label) --------------------------------
[[ $# -ge 1 ]] || usage
tenant_mode=0
accounts=()
labels=()
for arg in "$@"; do
  if [[ "$arg" == "--tenant" ]]; then
    tenant_mode=1
    continue
  fi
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

# --- --tenant: the dev tenant's wallet seed and its account ------------------
if [[ "$tenant_mode" -eq 1 ]]; then
  tenant_seed="$repo_root/deployments/local/tenant/tenant.key"
  if [[ ! -f "$tenant_seed" ]]; then
    echo "fund-dev-providers: generating the dev tenant seed at $tenant_seed (first --tenant run)"
    mkdir -p "$(dirname "$tenant_seed")"
    temporary_seed="$tenant_seed.tmp"
    ( umask 077; head -c 32 /dev/urandom >"$temporary_seed" )
    chmod 600 "$temporary_seed"
    mv "$temporary_seed" "$tenant_seed"
  fi
  seed_bytes="$(stat -c %s "$tenant_seed")"
  if [[ "$seed_bytes" -ne 32 ]]; then
    echo "fund-dev-providers: $tenant_seed is $seed_bytes bytes -- the tenant wallet seed must be exactly 32 (Ed25519); refusing to fund an account derived from a corrupt seed" >&2
    exit 1
  fi
  # The account IS the seed's public key -- derived with `tenantctl account`
  # (#298's canonical tool: the very derivation tenantctl submit signs with,
  # tenantclient.AccountFromSeed over ed25519.NewKeyFromSeed), the same
  # contract as `agent-cli account` for a provider. One tool, one
  # derivation, no drift -- and the funded account is byte-identical to the
  # wallet tenantctl will sign with.
  if ! tenant_account="$(
    cd "$repo_root/control-plane"
    "$GO" run ./cmd/tenantctl account --wallet "$tenant_seed"
  )"; then
    echo "fund-dev-providers: deriving the dev tenant account from $tenant_seed failed (tenantctl account)" >&2
    exit 1
  fi
  if [[ ! "$tenant_account" =~ ^[0-9a-f]{64}$ ]]; then
    echo "fund-dev-providers: the seed derivation did not print a 64-hex account: '$tenant_account'" >&2
    exit 1
  fi
  echo "fund-dev-providers: dev tenant account derived from $tenant_seed: $tenant_account"
  accounts+=("$tenant_account")
  labels+=("dev-tenant")
fi

if [[ ! -f "$funder_key" || ! -f "$funder_public" ]]; then
  echo "fund-dev-providers: $funder_key/$funder_public do not both exist -- the dev funder keypair (issue #312's dedicated funding signer) is generated with the stack (run 'make dev-up' once, or generate-dev-certs.sh)" >&2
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

# --- fund one account from the dev funder account (bootstrap idiom) ----------
# `go run ./cmd/controlplane-admin` resolves against the control-plane
# module, so the funding runs from there (the bootstrap script's exact
# shape: cd into control-plane/, SUBSTRATE_RPC_URL + SUBSTRATE_SIGNER_KEY_FILE
# from the environment). Retried and failure-tolerant for the same reason
# bootstrap-network-validators.sh is (PR #135 review): a bare, unretried call
# would let a single transient chain-RPC hiccup abort the whole script under
# `set -e`. fund_output is kept so the LAST attempt's output can be surfaced
# if funding never succeeds -- distinguishing a permanent misconfiguration
# (wrong signer key, wrong RPC endpoint) from a transient one.
#
# NOTE: a zero exit status proves the TRANSACTION POOL accepted the
# extrinsic -- controlplane-admin's submitSigned returns on pool acceptance,
# not inclusion -- NOT that the transfer landed. verify_landed below is what
# makes "funded" an honest claim.
fund_one() {
  local account="$1" label="$2"
  echo "fund-dev-providers: funding $label (account=$account, amount=$FUND_AMOUNT = MinProviderStake $PROVIDER_STAKE + fee float $FEE_FLOAT + registration headroom $REGISTRATION_HEADROOM)"
  local fund_output="" attempt=0 funded=0
  for attempt in $(seq 1 10); do
    if fund_output=$(
      cd "$repo_root/control-plane"
      SUBSTRATE_RPC_URL="$SUBSTRATE_RPC_URL" SUBSTRATE_SIGNER_KEY_FILE="$funder_key" \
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
  echo "fund-dev-providers: $label funded (pool-accepted; landing verified below)"
}

# --- the account's free balance in FINALIZED state ----------------------------
# System::Account's storage key: twox128("System") ++ twox128("Account") ++
# blake2b-128(account) ++ account -- the twox128 halves are universal
# Substrate constants (xxhash64 of the fixed pallet/item names; identical on
# every chain -- that is the point of the storage layout), and the blake2b +
# raw tail is exactly control-plane's blockchainbridge MapStorageKey
# construction. The free balance is the u64 LE at offset 16 of the AccountInfo
# (#298's empirical note -- the same offset agent-cli's float monitor reads).
# Prints the balance, or -1 on any read/parse error (never a silent 0).
free_balance() {
  python3 - "$SUBSTRATE_RPC_URL" "$1" <<'PY'
import hashlib, json, sys, urllib.request

rpc, account = sys.argv[1], sys.argv[2]
key = (
    "0x26aa394eea5630e07c48ae0c9558cef7"  # twox128("System")
    "b99d880ec681799c0cf30e8886371da9"    # twox128("Account")
    + hashlib.blake2b(bytes.fromhex(account), digest_size=16).hexdigest()
    + account
)
request = urllib.request.Request(
    rpc,
    data=json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "state_getStorage", "params": [key]}
    ).encode(),
    headers={"Content-Type": "application/json"},
)
try:
    with urllib.request.urlopen(request, timeout=10) as response:
        result = json.loads(response.read()).get("result")
except Exception:
    result = None
if not result:
    print(-1)
else:
    print(int.from_bytes(bytes.fromhex(result[2:])[16:24], "little"))
PY
}

# --- the funder account must actually be endowed on this chain ----------------
# Issue #312 gave the dev funding path its own genesis-endowed account.
# Substrate writes a chain spec's genesis only into an EMPTY database (the
# genesis builder is skipped once the database carries finalized state),
# so a stack whose substrate-data volume predates this change still runs
# the bridge-only genesis: no funder account exists there, and every
# funding transfer from it would be refused by the transaction pool (a
# zero balance cannot pay) only after fund_one's bounded attempts -- loud,
# but after ~30s and naming a pool error rather than the cause. Read the
# funder's own balance first and refuse up front with the actual remedy.
# Bounded reads (3, 2s apart): a transient state_getStorage failure must
# not be mistaken for "not endowed" -- only three consecutive no-data reads
# refuse. An account that EXISTS but holds less than FUND_AMOUNT is not
# refused here: that is a drained funder, and the bounded verify/re-fund
# loop below is the honest arbiter of it.
funder_account="$(tr -d '[:space:]' < "$funder_public")"
if [[ ! "$funder_account" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "fund-dev-providers: $funder_public is not a 64-hex-char (32-byte) account: '$funder_account'" >&2
  exit 1
fi
funder_endowed=0
funder_balance=-1
for _ in $(seq 1 3); do
  funder_balance="$(free_balance "$funder_account")"
  if [[ "$funder_balance" -ge 0 ]]; then
    funder_endowed=1
    break
  fi
  sleep 2
done
if [[ "$funder_endowed" -ne 1 ]]; then
  echo "fund-dev-providers: REFUSING to run -- the funder account ($funder_account) has no data on the chain at $SUBSTRATE_RPC_URL:" >&2
  echo "fund-dev-providers: its genesis does not endow it. Either the chain's data predates issue #312's funder" >&2
  echo "fund-dev-providers: endowment (Substrate only writes a chain spec's genesis into an empty database, so" >&2
  echo "fund-dev-providers: an existing substrate-data volume keeps the old bridge-only genesis), or that chain's" >&2
  echo "fund-dev-providers: spec was built without OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE. No funds were moved." >&2
  echo "fund-dev-providers: for the Compose dev stack: 'make dev-clean && make dev-up' rebuilds the chain once" >&2
  echo "fund-dev-providers: with the funder endowed; after that this script runs unchanged." >&2
  exit 1
fi
echo "fund-dev-providers: funder account $funder_account is endowed (balance $funder_balance)"

# --- fund every account -------------------------------------------------------
for i in "${!accounts[@]}"; do
  fund_one "${accounts[$i]}" "${labels[$i]}"
done

# Wait for the transfers to finalize before verifying (the bootstrap
# precedent's 15 s): the verification reads FINALIZED state, and a balance
# read that races the transfer's finality sees the pre-funding balance.
echo "fund-dev-providers: waiting 15s for the transfers to finalize..."
sleep 15

# --- verify the transfers LANDED, re-funding whatever is short (bounded) -----
# A pool-accepted transfer can still be dropped before inclusion -- seen live
# in #305's first run: the funding submission then raced the Control Plane's
# own bridge-key submissions for the genesis account's same sequential nonce
# (issue #312 -- the dedicated funder key this script signs with since #312
# removes that known contention source), the funding extrinsic was lost from
# the pool, and the Agent's bond step then reported a shortfall on a balance
# the script had already "funded". The loop stays regardless: "funded" must
# mean landed, so every account's free balance is read back from finalized
# state and any shortfall is re-funded, bounded (3 rounds) -- the bounded
# self-heal for whatever pool drop a run finds, not just the one #312
# removed.
verify_round=0
while true; do
  short_indices=()
  for i in "${!accounts[@]}"; do
    balance="$(free_balance "${accounts[$i]}")"
    if [[ "$balance" -lt "$FUND_AMOUNT" ]]; then
      short_indices+=("$i")
    fi
  done
  if [[ ${#short_indices[@]} -eq 0 ]]; then
    break
  fi
  verify_round=$((verify_round + 1))
  if [[ "$verify_round" -gt 3 ]]; then
    echo "fund-dev-providers: REFUSING to report success -- after 3 verification rounds these accounts' finalized free balances still do not cover $FUND_AMOUNT:" >&2
    for i in "${short_indices[@]}"; do
      echo "fund-dev-providers:   ${labels[$i]} (${accounts[$i]}): balance $(free_balance "${accounts[$i]}")" >&2
    done
    echo "fund-dev-providers: the chain at $SUBSTRATE_RPC_URL is not accepting the funding transfers -- investigate before bonding (the Agent's bond step stays DEGRADED on a shortfall)." >&2
    exit 1
  fi
  echo "fund-dev-providers: verification round $verify_round: ${#short_indices[@]} account(s) short of $FUND_AMOUNT in finalized state -- re-funding"
  for i in "${short_indices[@]}"; do
    fund_one "${accounts[$i]}" "${labels[$i]}"
  done
  echo "fund-dev-providers: waiting 15s for the re-funds to finalize..."
  sleep 15
done
echo "fund-dev-providers: verification passed -- every funded account's finalized free balance covers $FUND_AMOUNT"

echo "fund-dev-providers: done -- each provider now bonds with its OWN key (bond_stake, ADR-036 §1 self-service); the Control Plane never fronts collateral"
