#!/usr/bin/env bash
# export-spec.sh -- exports this network's chain spec, with its mailbox list,
# and gives it a genesis no earlier chain had. Fails with a clear message when
# an input is missing, so nobody has to add the mailbox list by hand.
#
#   deployments/testnet/scripts/export-spec.sh
#
# Reads, from $MATERIAL_DIR (default deployments/testnet/material):
#   authorities.txt, governance-members.txt, allocation.txt   (see README step 1)
#   mailboxes.json   the published mailbox list: an array of
#                    {"url": "https://host[:port][/prefix]", "ca": "<PEM>", "operator": "<name>"}
#                    at least two entries, from at least two operators, with
#                    different hosts and different CA keys (ADR-013 Amendment 2)
# Writes $MATERIAL_DIR/chain-spec.json and prints its SHA-256 (publish it).
#
# Env: NODE (default blockchain/target/release/openinfra-node), BOOTNODES (comma-separated
# multiaddrs, required), TREASURY (32-byte hex,
# required), ALLOCATION_CAP (required: the most units the genesis may create, written by
# hand so that a slip in the allocation file is refused).
#
# Refuses to replace a chain-spec.json: each export is another chain.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
testnet_dir=$(cd "$script_dir/.." && pwd)
repo_root=$(cd "$testnet_dir/../.." && pwd)
material="${MATERIAL_DIR:-$testnet_dir/material}"
node_bin="${NODE:-$repo_root/blockchain/target/release/openinfra-node}"

die() { echo "export-spec: $*" >&2; exit 1; }

for f in authorities.txt governance-members.txt allocation.txt; do
  [[ -s "$material/$f" ]] || die "$material/$f is missing or empty (README step 1)"
done
[[ -s "$material/mailboxes.json" ]] || die "$material/mailboxes.json is missing: the published mailbox list is required. Write two or more entries, from two operators, as the header of this script says. Without it the spec is refused, not written."
[[ -n "${BOOTNODES:-}" ]] || die "BOOTNODES is required: the boot node's multiaddr(s), comma-separated, e.g. /ip4/<host>/tcp/30333/ws/p2p/<peer id>. Without them no Agent can sync the chain (its light client finds no peer)."
[[ "$BOOTNODES" != *quic* && "$BOOTNODES" != *webrtc* ]] || die "BOOTNODES may use TCP or WebSocket only (ADR-048): no quic, no webrtc"
IFS=, read -ra boot_list <<< "$BOOTNODES"
for b in "${boot_list[@]}"; do
  [[ "$b" =~ ^/[^/]+/[^/]+/tcp/[0-9]+/wss?/p2p/[A-Za-z0-9]+$ ]] || die "BOOTNODES: '$b' is not a WebSocket address with its peer id (/ip4/<host>/tcp/<port>/ws/p2p/<peer id>): the Agent's light client dials WebSocket only, and the boot node must listen on it (--listen-addr=/ip4/<host>/tcp/<port>/ws)"
done
[[ "${ALLOCATION_CAP:-}" =~ ^[1-9][0-9]*$ ]] || die "ALLOCATION_CAP is required: the most units the genesis may create"
[[ ! -e "$material/chain-spec.json" ]] || die "$material/chain-spec.json exists: a new export is another chain, which the nodes of the first one cannot join. Remove it on purpose first."
[[ -n "${TREASURY:-}" ]] || die "TREASURY is required: the 32-byte hex account that receives the protocol fees"
[[ -x "$node_bin" ]] || die "node binary not found at $node_bin: build it with cargo build --release -p openinfra-node in blockchain/"

# The list: at least two entries, two operators, two hosts, two CA keys.
python3 - "$material/mailboxes.json" <<'PY' || die "the mailbox list does not meet the rules above"
import json, sys, urllib.parse
entries = json.load(open(sys.argv[1]))
if not isinstance(entries, list) or len(entries) < 2:
    sys.exit("at least two mailboxes are required")
for e in entries:
    if set(e) != {"url", "ca", "operator"}:
        sys.exit("each entry has exactly the fields url, ca and operator")
operators = {e["operator"] for e in entries}
hosts = {urllib.parse.urlsplit(e["url"]).hostname for e in entries}
if len(operators) < 2 or len(hosts) < 2:
    sys.exit("the mailboxes must come from at least two operators, on two hosts")
if any(urllib.parse.urlsplit(e["url"]).scheme != "https" for e in entries):
    sys.exit("a mailbox url starts with https://")
if len({e["ca"].strip() for e in entries}) < 2:
    sys.exit("the mailboxes must not all share one CA")
PY

tmp=$(mktemp) listed=$(mktemp) marked=$(mktemp)
trap 'rm -f "$tmp" "$listed" "$marked"' EXIT
OPENINFRA_PUBLIC_TESTNET_AUTHORITIES_FILE="$material/authorities.txt" \
OPENINFRA_PUBLIC_TESTNET_GOVERNANCE_MEMBERS_FILE="$material/governance-members.txt" \
OPENINFRA_PUBLIC_TESTNET_ALLOCATION_FILE="$material/allocation.txt" \
OPENINFRA_PUBLIC_TESTNET_ALLOCATION_CAP="$ALLOCATION_CAP" \
OPENINFRA_PUBLIC_TESTNET_TREASURY="$TREASURY" \
  "$node_bin" export-chain-spec --chain public-testnet --raw > "$tmp" \
  || die "the node refused to export the spec (see its message above)"

python3 - "$tmp" "$material/mailboxes.json" "$listed" "$BOOTNODES" <<'PY'
import json, sys
spec = json.load(open(sys.argv[1]))
spec.setdefault("properties", {})["endpointMailboxes"] = json.load(open(sys.argv[2]))
spec["bootNodes"] = [b for b in sys.argv[4].split(",") if b]
json.dump(spec, open(sys.argv[3], "w"), indent=2)
PY

"$script_dir/../mark-new-chain.py" < "$listed" > "$marked" \
  || die "the spec could not be marked as a new chain; nothing was written"
# Written only now, whole. The file is public, and the nodes' own account reads it.
chmod 0644 "$marked"
mv "$marked" "$material/chain-spec.json"

echo "wrote $material/chain-spec.json"
echo "sha256: $(sha256sum "$material/chain-spec.json" | cut -d' ' -f1)"
echo "Check the list and read its hash with: networkvalidator mailboxes $material/chain-spec.json"
echo "Publish this hash and the mailbox list's hash before any operator joins."
