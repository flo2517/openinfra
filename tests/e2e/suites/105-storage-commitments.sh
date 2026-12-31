#!/usr/bin/env bash
# Suite 105: storage commitments and possession challenges (ADR-080, issue #58).
#
# Three disposable Provider Agents join the real chain with their storage node
# on, and five validators run on this host. A tenant stores an object on the
# three nodes and commits two of them to it.
#
# Asserted: both nodes accept, and their wallet's deposits are held; a day of
# each counts passed rounds (the commitment is kept); the node that then loses
# its copy gets failed rounds, the other none, and neither bond moves; ending
# the commitments returns the commitment deposits and says what history deposit
# is still held and from when; once due, `tenantctl object claim` returns the
# rest, so that nothing stays held. The third node, committed to nothing, has no
# day record.
#
# A release's clock makes this take 90 days, so the suite needs a chain built
# with `fast-challenges` (1-minute rounds, every node challenged, 6-round days,
# 1 day of history), and builds its Agent, validators and tenantctl for it:
#
#   make dev-clean
#   make dev-up COMPOSE_EXTRA="-f deployments/docker-compose.fast-challenges.yml"
#   E2E_SUITE_TIMEOUT_SECONDS=3600 tests/e2e/run.sh 105-storage-commitments
#
# The validators reach the Agents at host.docker.internal, so this host must
# resolve it (`127.0.0.1 host.docker.internal` in /etc/hosts). Takes about half
# an hour. Skips cleanly (exit 0, a SKIPPED line) on a chain without
# `fast-challenges`. In CI: the manual E2E workflow, alone on its stack.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

# Binaries of its own: this suite's are built for the fast clock.
unset E2E_BIN_DIR
ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane
getent hosts host.docker.internal >/dev/null \
  || fail "this host does not resolve host.docker.internal: add '127.0.0.1 host.docker.internal' to /etc/hosts"

chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}"
dashboard="http://127.0.0.1:$(e2e_port CONTROL_PLANE_HTTP_PORT 8080)"
chain_spec="$repo_root/deployments/local/chain/chain-spec-agent.json"
[[ -s "$chain_spec" ]] || fail "$chain_spec is missing: run make dev-up first"

# The key only a `fast-challenges` runtime writes (FAST_CHALLENGES_KEY).
marker="0x$(printf ':openinfra:fast-challenges' | od -An -v -tx1 | tr -d ' \n')"
answer="$(curl --fail --silent -H 'content-type: application/json' \
  --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"state_getStorage\",\"params\":[\"$marker\"]}" "$chain")" \
  || fail "the chain at $chain does not answer"
if ! grep -q '"result":"0x01"' <<<"$answer"; then
  log "SKIPPED: the chain at $chain is not built with fast-challenges (see the header of this suite)"
  exit 0
fi

log "building the Agent, the validator and tenantctl for the fast clock"
cargo build --quiet --manifest-path "$repo_root/provider-agent/Cargo.toml" -p agent-cli --features fast-challenges
install -m 0755 "$repo_root/provider-agent/target/debug/agent-cli" "$E2E_BIN_DIR/agent-cli"
for tool in tenantctl networkvalidator; do
  go build -C "$repo_root/control-plane" -tags fastchallenges -o "$E2E_BIN_DIR/$tool" "./cmd/$tool"
done
go build -C "$repo_root/tests/e2e/tools/chainverify" -o "$E2E_BIN_DIR/chainverify" .
tenantctl="$E2E_BIN_DIR/tenantctl"

work="$(mktemp -d)"
register_cleanup "rm -rf \"$work\""

# The tenant: a storage client key, a secrets root and a funded wallet.
for name in storage wallet; do
  (umask 077 && head -c 32 /dev/urandom >"$work/$name.key")
done
tenant_key="$("$tenantctl" object key --key "$work/storage.key" 2>/dev/null)"
head -c 32 /dev/urandom >"$work/root.seed" && chmod 600 "$work/root.seed" # a plain 32-byte root: secrets init now seals it under a passphrase, which these suites do not use
wallet="$("$tenantctl" account --wallet "$work/wallet.key")"
[[ "$tenant_key" =~ ^[0-9a-f]{64}$ && "$wallet" =~ ^[0-9a-f]{64}$ ]] || fail "no tenant keys"
SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$wallet:suite105-tenant" \
  >/dev/null 2>&1 || fail "could not fund the tenant"

nodes=()
accounts=()
for i in 1 2 3; do
  cat >"$work/storage-$i.yaml" <<YAML
storage:
  enabled: true
  listen_address: 127.0.0.1:$((50290 + i))
  advertised_address: 127.0.0.1:$((50290 + i))
  allow_private_address: true
  quota_bytes: 1000000000
  challenges: true
  challenge_round_blocks: 20
  commitment_min_bytes: 4096
  tenants:
    - public_key: "$tenant_key"
      quota_bytes: 500000000
      account: "$wallet"
YAML
  provider_id="$(E2E_AGENT_CHAIN_MODE=verify E2E_AGENT_CHAIN_SPEC="$chain_spec" \
    start_provider_agent "$work/node-$i" "$((50293 + i))" "$work/storage-$i.yaml")" \
    || fail "storage node $i did not join: $provider_id"
  account="$(cd "$work/node-$i" && "$E2E_BIN_DIR/agent-cli" account)"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for node $i"
  accounts+=("$account")
  nodes+=("$account@127.0.0.1:$((50290 + i))")
done
node_list="$(IFS=,; echo "${nodes[*]}")"
committed="${nodes[0]},${nodes[1]}"
log "three storage nodes are ACTIVE"

# Five validators, a whole committee: the three dev keys and two more. A day
# counts a round only with 4 submissions.
running="$("${compose[@]}" ps --status running --services | grep '^networkvalidator' || true)"
if [[ -n "$running" ]]; then
  # shellcheck disable=SC2086
  "${compose[@]}" stop $running >/dev/null 2>&1
  register_cleanup "\"${compose[0]}\" compose --env-file \"$repo_root/.env\" -f \"$repo_root/deployments/docker-compose.yml\" start $(echo $running) >/dev/null 2>&1 || true"
fi
keys=()
for name in validator validator-2 validator-3; do
  keys+=("$repo_root/deployments/local/validators/$name-key.pem")
done
for name in extra-1 extra-2; do
  key="$work/$name-key.pem"
  (umask 077 && openssl genpkey -algorithm ED25519 -out "$key")
  account="$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')"
  SUBSTRATE_RPC_URL="$chain" SUBSTRATE_SIGNER_KEY_FILE="$repo_root/deployments/local/certs/funder-key.pem" \
    "$E2E_BIN_DIR/controlplane-admin" fund-account "$account" 2500 >/dev/null || fail "could not fund $name"
  # Registered before the transfer is finalized, the call is refused and then
  # banned for a while (see bootstrap-network-validators.sh).
  sleep 15
  SUBSTRATE_RPC_URL="$chain" VALIDATOR_SIGNER_KEY_FILE="$key" \
    "$E2E_BIN_DIR/networkvalidator" register 2000 >/dev/null || fail "could not register $name"
  # So that later suites' committees do not hold a validator with no daemon.
  register_cleanup "SUBSTRATE_RPC_URL=\"$chain\" VALIDATOR_SIGNER_KEY_FILE=\"$key\" \"$E2E_BIN_DIR/networkvalidator\" request-exit >/dev/null 2>&1 || true; sleep 10"
  keys+=("$key")
done
for i in "${!keys[@]}"; do
  mkdir -p "$work/validator-$i"
  SUBSTRATE_RPC_URL="$chain" VALIDATOR_SIGNER_KEY_FILE="${keys[$i]}" DASHBOARD_BASE_URL="$dashboard" \
    AGENT_SERVER_CA_FILE="$repo_root/deployments/local/certs/ca.crt" VALIDATOR_ALLOW_PRIVATE_ENDPOINTS=true \
    VALIDATOR_STORAGE_LISTEN="127.0.0.1:$((50300 + i))" \
    VALIDATOR_STORAGE_SERVICE_ADDRESS="127.0.0.1:$((50300 + i))" POLL_INTERVAL_SECONDS=2 \
    "$E2E_BIN_DIR/networkvalidator" run >"$work/validator-$i/run.log" 2>&1 &
  pid=$!
  remember_work_log "$work/validator-$i/run.log"
  register_cleanup "kill $pid >/dev/null 2>&1 || true; wait $pid 2>/dev/null || true"
done
for i in "${!keys[@]}"; do
  wait_until 120 2 "validator $i to listen for storage nodes" grep -q "storage challenge on" "$work/validator-$i/run.log" \
    || fail "validator $i did not start: $(tail -n 5 "$work/validator-$i/run.log")"
done
log "five validators are running"

# object <command> [flags...] -- as the tenant.
object() {
  local command="$1"
  shift
  local flags=(--chain "$chain")
  case "$command" in
    put | commit | audit) flags+=(--index "$work/index.json" --root "$work/root.seed" --key "$work/storage.key") ;;
    uncommit) flags+=(--key "$work/storage.key") ;;
  esac
  case "$command" in commit | uncommit | claim) flags+=(--wallet "$work/wallet.key") ;; esac
  "$tenantctl" object "$command" "${flags[@]}" "$@"
}

# state <node index> -- the node's bond, the tenant's held deposits and the
# node's day records, from the finalized chain.
state() {
  "$E2E_BIN_DIR/chainverify" storage-commitments --rpc "$chain" --node "${accounts[$1]}" --tenant "$wallet"
}
held() { state 0 | sed -n 's/^HELD //p'; }
bond() { state "$1" | sed -n 's/^BOND //p'; }
# rounds <node index> <passed|failed> -- summed over the node's days.
rounds() {
  state "$1" | sed -n "s/^DAY .* $2=\([0-9]*\).*/\1/p" | awk '{ n += $1 } END { print n + 0 }'
}
held_is() { [[ "$(held)" == "$1" ]]; }
has_rounds() { [[ "$(rounds "$1" "$2")" -ge "$3" ]]; }

head -c $((3 * 1024 * 1024 + 777)) /dev/urandom >"$work/data"
object put --nodes "$node_list" --name data --file "$work/data" | grep -q "3/3 copies" || fail "put"
bonds=("$(bond 0)" "$(bond 1)")
[[ "${bonds[0]}" =~ ^[1-9][0-9]*$ && "${bonds[1]}" =~ ^[1-9][0-9]*$ ]] || fail "the nodes have no bond: ${bonds[*]}"
[[ "$(held)" == 0 ]] || fail "something is held before any commitment"

object commit --nodes "$committed" --max-deposit 16 || fail "commit"
# 10 for the commitment and 3 for each of its start and its end, per node.
wait_until 60 2 "the deposits to be held" held_is 32 || fail "held $(held), expected 32"
for i in 0 1; do
  wait_until 900 10 "a passed round of node $((i + 1))" has_rounds "$i" passed 1 \
    || fail "node $((i + 1)) has no passed round: $(state "$i")"
done
[[ "$(rounds 0 failed)" == 0 && "$(rounds 1 failed)" == 0 ]] || fail "an honest node failed a round"
log "both commitments are kept: passed rounds, none failed"

# Node 2 loses every blob it holds, with their leaf caches and recorded answers.
find "$work/node-2" \( -path '*/blobs/*' -o -path '*/answers/*' \) -type f -delete
[[ -z "$(find "$work/node-2" -path '*/blobs/*' -type f)" ]] || fail "node 2 still holds blobs"
passed_before="$(rounds 0 passed)"
wait_until 900 10 "a failed round of node 2" has_rounds 1 failed 1 || fail "node 2 has no failed round: $(state 1)"
wait_until 900 10 "another passed round of node 1" has_rounds 0 passed $((passed_before + 1)) \
  || fail "node 1 stopped passing: $(state 0)"
[[ "$(rounds 0 failed)" == 0 ]] || fail "node 1 failed a round"
[[ "$(bond 0)" == "${bonds[0]}" && "$(bond 1)" == "${bonds[1]}" ]] \
  || fail "a bond moved: was ${bonds[*]}, is $(bond 0) $(bond 1)"
[[ -z "$(state 2 | grep '^DAY' || true)" ]] || fail "node 3, committed to nothing, has a day record"
log "the lost copy costs node 2 its rounds, and no bond moved"

output="$(object uncommit --nodes "$committed")" || fail "uncommit: $output"
grep -q "ended from the next window" <<<"$output" || fail "uncommit did not end: $output"
grep -q "units of history deposit still held, claimable from " <<<"$output" \
  || fail "uncommit did not say what is still held and from when: $output"
# The ended commitments are cleared once their window is over.
cleared() {
  object uncommit --nodes "$committed" >"$work/uncommit.log" 2>&1
  [[ "$(held)" == 12 ]]
}
wait_until 600 20 "the commitment deposits to come back" cleared \
  || fail "held $(held), expected the 12 of the history: $(cat "$work/uncommit.log")"
grep -q "still held, claimable from " "$work/uncommit.log" || fail "no date: $(cat "$work/uncommit.log")"
log "the commitment deposits are back; 12 units of history are held, with a date"

# The history is due a day or two later: 6 rounds of 1 minute each.
claimed() {
  object claim >>"$work/claim.log" 2>&1
  [[ "$(held)" == 0 ]]
}
wait_until 1200 30 "the history deposits to be due" claimed \
  || fail "held $(held) after the history was due: $(cat "$work/claim.log")"
grep -q "units of history deposit returned" "$work/claim.log" || fail "claim said nothing: $(cat "$work/claim.log")"
log "tenantctl object claim returned the history deposits: nothing is held"
[[ "$(bond 0)" == "${bonds[0]}" && "$(bond 1)" == "${bonds[1]}" ]] || fail "a bond moved by the end"

log "PASS"
