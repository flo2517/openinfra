#!/usr/bin/env bash
# tests/e2e/finality-recovery.sh -- rehearses docs/blockchain/finality-recovery.md
# on a throwaway chain: four block authors that are also the four finality
# voters, two of the four voter keys destroyed, then the guide's steps in order.
# Both lists are replaced: four new voters and four new authors.
# On top of the guide it follows three nodes that hold no key: one that was
# running all along, one that joins while finality is stalled, and one that joins
# after the recovery. With E2E_FR_READER it also follows the Agent's two chain
# sources: the light client, which must stay behind, and the operator's node.
#
# It is not a suite of run.sh: it uses no Compose stack, only processes and a
# temporary directory of its own, and it needs a node built with the short
# governance windows:
#
#   (cd blockchain && cargo build --release --locked -p openinfra-node --features fast-governance)
#   tests/e2e/finality-recovery.sh blockchain/target/release/openinfra-node
#
# Docker (BuildKit) builds the emergency runtime, with `make runtime-recovery`,
# from this checkout: the node has to come from the same commit. About 20
# minutes with that build. Needs go, openssl, python3 and curl.
#
# Env: E2E_FR_DIR (work directory, kept; default: a temporary one, removed),
# E2E_FR_PORT (first of 20 ports, default 19950).
# E2E_FR_STALL: blocks to leave without finality before the repair (default 70,
# about 3.5 minutes; with the release windows a repair takes about 32,400).
# E2E_FR_READER: the Agent's reader, built by
#   (cd provider-agent && cargo build -p agent-chain --example finalized_heads)
#
# Not covered: the release governance windows, several machines, the
# console, a workload that runs through the recovery.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ $# -eq 1 && -x "$1" ]] || { echo "usage: $0 <openinfra-node built with fast-governance>" >&2; exit 2; }
node_bin="$(realpath "$1")"
port="${E2E_FR_PORT:-19950}"

if [[ -n "${E2E_FR_DIR:-}" ]]; then
  work="$E2E_FR_DIR"
  mkdir -p "$work"
  [[ -z "$(ls -A "$work")" ]] || { echo "$work is not empty" >&2; exit 2; }
else
  work="$(mktemp -d)"
fi
[[ -z "${E2E_FR_READER:-}" || -x "$E2E_FR_READER" ]] || { echo "E2E_FR_READER is no program" >&2; exit 2; }
keep_work="${E2E_FR_DIR:-}" reader_bin="${E2E_FR_READER:-}"
declare -A index=([a]=1 [b]=2 [c]=3 [d]=4 [running]=5 [stalled]=6 [late]=7)
# shellcheck source=tests/e2e/lib/native-chain.sh
source "$repo_root/tests/e2e/lib/native-chain.sh"

make_chain
start_chain
old_version="$(spec_version a)"
log "the chain runs spec_version $old_version and finalizes"
start_validators

# -- the failure --------------------------------------------------------------

if [[ -n "${E2E_FR_READER:-}" ]]; then
  wait_for 120 "the Agent's light client to follow the chain" reads_at_least reader light 5
  log "the Agent's light client is at block $(reads reader light), its node source at $(reads reader node)"
fi
log "destroying the finality keys of nodes b and c"
for name in b c; do
  stop_node "$name"
  rm "$(keystore "$name")"/6772616e*
  start_node "$name"
done
finality_stalled() {
  local before
  before="$(finalized a)"
  sleep 30
  [[ "$(finalized a)" == "$before" ]]
}
wait_for 120 "finality to stop" finality_stalled

# -- step 1: diagnose ----------------------------------------------------------

stalled_at=0
for name in a b c d running; do
  head="$(finalized "$name")"
  ((head > stalled_at)) && stalled_at="$head"
done
log "step 1: finality stopped, F = $stalled_at"
stall="${E2E_FR_STALL:-70}"
wait_for $((200 + stall * 4)) "a stall of $stall blocks" best_at_least a $((stalled_at + stall))
heads a b c d running
same_block "$stalled_at" a b c d running

# -- step 2: pause the escrows -------------------------------------------------

"$work/controlplane-admin" set-escrow-pause --pause --finality-stalled >&2 || fail "step 2: could not pause the escrows"
log "step 2: escrows paused"

log "a new full node joins while finality is stalled"
start_node stalled
wait_for 300 "the new node to reach the head" best_at_least stalled "$(best a)"
heads a stalled
same_block "$stalled_at" a stalled
same_block $(($(best a) - 5)) a b c d running stalled

# -- step 4: retire the surviving old key ---------------------------------------

for name in a d; do
  old_key="$(basename "$(keystore "$name")"/6772616e*)"
  old_key="${old_key#6772616e}"
  stop_node "$name"
  mv "$(keystore "$name")/6772616e$old_key" "$work/$name.retired-key"
  start_node "$name"
  [[ "$(rpc "$name" author_hasKey "[\"0x$old_key\",\"gran\"]")" == false ]] \
    || fail "step 4: node $name still holds its old finality key"
  log "step 4: node $name no longer holds its old finality key"
done

# -- step 5: new keys -----------------------------------------------------------

# new_keys <scheme> <file suffix>: one new key per authority, as the comma-separated list the build takes.
new_keys() {
  local name key list=""
  for name in a b c d; do
    "$node_bin" key generate --scheme "$1" --output-type json >"$work/$name.$2.json"
    key="$(json_field publicKey <"$work/$name.$2.json")"
    list+="${list:+,}${key#0x}"
  done
  echo "$list"
}
new_voters="$(new_keys ed25519 new-voter)"
new_authors="$(new_keys sr25519 new-author)"
new_version=$((old_version + 1))

# -- step 6: the emergency runtime -----------------------------------------------

log "step 6: building the emergency runtime, spec_version $new_version, finalized $stalled_at"
make -C "$repo_root" runtime-recovery SPEC_VERSION="$new_version" FINALIZED="$stalled_at" GRANDPA_KEYS="$new_voters" \
  AURA_KEYS="$new_authors" \
  RUNTIME_RECOVERY_OUT="$work/runtime-recovery" >"$work/runtime-build.log" 2>&1 \
  || { tail -n 40 "$work/runtime-build.log" >&2; fail "step 6: the emergency runtime did not build"; }
grep -qx "spec_version $new_version" "$work/runtime-recovery/openinfra_runtime.hashes" || fail "step 6: wrong spec_version"
cat "$work/runtime-recovery/openinfra_runtime.hashes" >&2
runtime="$work/runtime-recovery/openinfra_runtime.compact.compressed.wasm"

# -- step 7: governance -----------------------------------------------------------

tool v1 propose-upgrade "$runtime" --finality-stalled || fail "step 7: could not propose"
proposal="$(sed -n 's/^proposal \([0-9]*\) opened$/\1/p' "$work/tools.log" | tail -n 1)"
[[ -n "$proposal" ]] || fail "step 7: no proposal number"
wait_for 90 "8 blocks on the proposal" best_at_least a $(($(best a) + 9))
tool v1 approve-upgrade "$proposal" "$runtime" --finality-stalled || fail "step 7: v1 could not approve"
tool v2 approve-upgrade "$proposal" "$runtime" --finality-stalled || fail "step 7: v2 could not approve"
wait_for 600 "the timelock" tool v3 execute-upgrade "$proposal" "$runtime" --finality-stalled

log "step 7: the new authors' keys go into the nodes, which keep running"
for name in a b c d; do
  "$node_bin" key insert --base-path "$work/$name" --chain "$work/spec-raw.json" --key-type aura --scheme sr25519 \
    --suri "$(json_field secretPhrase <"$work/$name.new-author.json")" || fail "step 7: could not insert a new author key"
done

log "step 7: checks before the apply"
heads a b c d running stalled
for name in a b c d running; do
  (($(finalized "$name") <= stalled_at)) || fail "step 7: node $name finalized past F: the guide says stop"
done
same_block $(($(best a) - 5)) a b c d running stalled
tool v3 apply-upgrade "$runtime" --finality-stalled || fail "step 7: could not apply"

pending_key=0x5f9cc45b7a00c5899361e1c6099678dc2ff65991b1c915dd6cc8d4825eacfcb4
voters_key=0x5f9cc45b7a00c5899361e1c6099678dc5e0621c4869aa60c02be9adcc98a0d1d
[[ "$(storage a "$pending_key")" == 0x* ]] || log "WARNING: no change in storage after the apply (it may already be applied)"
voters_expected=0x10
for key in ${new_voters//,/ }; do voters_expected+="${key}0100000000000000"; done
authors_key=0x57f8dc2f5ab09467896f47300f0424385e0621c4869aa60c02be9adcc98a0d1d
authors_expected="0x10${new_authors//,/}"
voters_replaced() { [[ "$(storage a "$voters_key")" == "$voters_expected" ]]; }
wait_for 120 "the new voters in storage" voters_replaced
[[ "$(spec_version a)" == "$new_version" ]] || fail "step 7: spec_version is $(spec_version a), expected $new_version"
log "step 7: spec_version $new_version, the voters are the four new keys"
[[ "$(storage a "$authors_key")" == "$authors_expected" ]] || fail "step 7: the authors were not replaced"
applied_at="$(best a)"
wait_for 120 "blocks from every new author" best_at_least a $((applied_at + 12))
log "step 7: the four new authors produce blocks (block $(best a))"

# -- step 8: start the new voters --------------------------------------------------

for name in a b c d; do
  stop_node "$name"
  "$node_bin" key insert --base-path "$work/$name" --chain "$work/spec-raw.json" --key-type gran --scheme ed25519 \
    --suri "$(json_field secretPhrase <"$work/$name.new-voter.json")" || fail "step 8: could not insert a new key"
  start_node "$name"
done
resumed="$(best a)"
for name in a b c d running stalled; do
  wait_for 300 "node $name to finalize block $resumed" finalized_at_least "$name" "$resumed"
done
log "step 8: finality is back on every node, and caught up past block $resumed"
heads a b c d running stalled

# -- step 9 and 10: new nodes follow, and the chain goes on --------------------------

log "a new full node joins after the recovery"
sync_started="$(date +%s)"
start_node late
wait_for 300 "node late to finalize block $resumed" finalized_at_least late "$resumed"
synced_in=$(($(date +%s) - sync_started))
later=$((resumed + 30))
for name in a b c d running stalled late; do
  wait_for 300 "node $name to finalize block $later" finalized_at_least "$name" "$later"
done
same_block "$stalled_at" a b c d running stalled late
same_block "$later" a b c d running stalled late
# The operator's own full node (docs/blockchain/finality-recovery.md, section 9): it must hold the block the
# voters applied the change in, and the time it took to finalize the block after it is recorded.
[[ "$(hash_at late "$resumed")" == "$(hash_at a "$resumed")" ]] \
  || fail "step 9: the operator's full node has another block $resumed than the voters"
log "step 9: the operator's full node finalized block $resumed $synced_in s after it started"

if [[ -n "${E2E_FR_READER:-}" ]]; then
  # A client that was running all along, and one that starts now with the network's chain spec.
  start_reader late-reader
  wait_for 120 "the Agent's node source to follow the new voters" reads_at_least late-reader node "$later"
  wait_for 60 "the older reader's node source to follow too" reads_at_least reader node "$later"
  sleep 60
  for name in reader late-reader; do
    light="$(reads "$name" light)"
    [[ -z "$light" ]] || ((light <= stalled_at)) || fail "step 9: the light client of $name went past block $stalled_at, to $light: the guide says it cannot"
    log "step 9: $name: the light client is at ${light:-nothing}, the operator's node source at $(reads "$name" node)"
  done
fi

log "a restart of the nodes that hold no key"
for name in running stalled late; do
  stop_node "$name"
  start_node "$name"
done
last=$((later + 30))
for name in a b c d running stalled late; do
  wait_for 300 "node $name to finalize block $last" finalized_at_least "$name" "$last"
done
same_block "$last" a b c d running stalled late
heads a b c d running stalled late

# The tools released for the new spec_version: the same sources, one number higher.
cp -r "$repo_root/control-plane" "$repo_root/protocol" "$work/"
sed -i -E "s/^(\tsupportedSpecVersion += )$old_version\$/\1$new_version/" "$work/control-plane/internal/blockchainbridge/registrar.go"
(cd "$work/control-plane" && go build -buildvcs=false -o "$work/controlplane-admin-new" ./cmd/controlplane-admin) \
  || fail "step 10: could not build the tools for the new version"
if "$work/controlplane-admin" set-escrow-pause --resume >&2; then fail "step 10: a tool of the old version signed a call"; fi
fund "$work/controlplane-admin-new" v1 || fail "step 10: a transfer was refused"
"$work/controlplane-admin-new" set-escrow-pause --resume >&2 || fail "step 10: could not lift the pause"
log "step 10: calls are finalized again and the pause is lifted"
log "PASS: finality stopped at block $stalled_at, came back with new voters, and seven nodes hold one chain at block $last"
