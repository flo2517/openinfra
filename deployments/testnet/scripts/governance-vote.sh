#!/usr/bin/env bash
# One governance step for one member, signed with that member's own key on that member's
# machine. The chain is reached through an SSH tunnel to the VM's RPC port.
#
#   SUBSTRATE_RPC_URL=http://127.0.0.1:9944 \
#   governance-vote.sh <member-key.pem> <expected-genesis-0x> <step...>
#
# Steps (the networkvalidator `governance` command):
#   propose-scheduling on|off | propose-verify <provider-hex> | vote <id> approve|reject |
#   execute <id> | show <id> [provider-hex]
#
# It prints what would be signed (chain, genesis, signer, call and its effect) with --dry-run
# first, then asks for the word "yes" before it signs. The key never leaves this machine and
# is never printed. `show` only reads, so it asks nothing. Refuses a key inside a git working tree or
# readable by others, an RPC that is neither on this machine nor https, and a genesis other than the
# one given.
set -euo pipefail
umask 077

key="${1:-}"; genesis="${2:-}"
[[ -n "$key" && -n "$genesis" && $# -ge 3 ]] || {
  echo "usage: governance-vote.sh <member-key.pem> <expected-genesis-0x> <step...>" >&2; exit 2; }
shift 2
[[ -f "$key" ]] || { echo "no such key file: $key" >&2; exit 1; }
[[ ! -L "$key" ]] || { echo "refusing: $key is a link; give the key file itself" >&2; exit 1; }
[[ "$(ls -l "$key" | cut -c5-10)" == "------" ]] || { echo "refusing: others can read $key; run chmod 400 on it" >&2; exit 1; }
[[ "$genesis" =~ ^0x[0-9a-fA-F]{64}$ ]] || { echo "the genesis must be 0x and 64 hex digits" >&2; exit 2; }
if git -C "$(dirname "$key")" rev-parse --show-toplevel >/dev/null 2>&1; then
  echo "refusing: the key is inside a git working tree; move it out first" >&2
  exit 1
fi
bin="${NETWORKVALIDATOR:-networkvalidator}"
command -v "$bin" >/dev/null || { echo "networkvalidator not found (set NETWORKVALIDATOR=<path>)" >&2; exit 1; }
rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
[[ "$rpc" =~ ^http://(127\.0\.0\.1|localhost)(:[0-9]+)?/?$ || "$rpc" == https://* ]] || {
  echo "refusing: $rpc is not on this machine: open the SSH tunnel and use http://127.0.0.1:9944" >&2; exit 1; }

env_for_key=(env "VALIDATOR_SIGNER_KEY_FILE=$key" "SUBSTRATE_RPC_URL=$rpc")

if [[ "$1" == "show" ]]; then
  exec "${env_for_key[@]}" "$bin" governance "$@" --expect-genesis "$genesis"
fi

echo "--- what would be signed ---"
"${env_for_key[@]}" "$bin" governance "$@" --expect-genesis "$genesis" --dry-run

echo
read -r -p "sign this with your own key? type yes: " answer
[[ "$answer" == "yes" ]] || { echo "nothing signed" >&2; exit 1; }

"${env_for_key[@]}" "$bin" governance "$@" --expect-genesis "$genesis"
