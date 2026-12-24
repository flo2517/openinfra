#!/usr/bin/env bash
# Exports the Provider Agent's chain spec for a local chain (issue #228 Phase
# A, design §2.1 "chain spec management" / §7.2): `openinfra-local` (the
# standalone blockchain-testnet, the default) or `openinfra-dev` (the Compose
# dev stack's chain -- slice 3's dev-stack verify rollout, design §7.4).
#
# The Agent's light-client source is configured with a chain spec JSON
# exported from the node's chain spec of the target chain (`openinfra-local`
# from `local_testnet_chain_spec`, `openinfra-dev` from `development_chain_spec`
# -- blockchain/node/src/chain_spec.rs). Two facts make this a script rather
# than a committed file:
#
#   1. The export needs the node binary (`export-chain-spec --chain
#      openinfra-local --raw`) -- the runtime WASM is embedded in it, so the
#      spec is runtime-version-specific and must be regenerated whenever the
#      runtime changes.
#   2. The genesis depends on the dev sudo key (OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE)
#      and, for openinfra-dev, on the Control Plane's key
#      (OPENINFRA_DEV_BRIDGE_PUBLIC_KEY_FILE), on the issue #312 funder key
#      (OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE -- the Compose stack endows it
#      at genesis) and on the governance members
#      (OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE, ADR-049 Amendment 4), all
#      generated per-environment by
#      deployments/scripts/generate-dev-certs.sh, so the exported spec is
#      environment-specific and must not be committed.
#
# The node's own spec carries NO boot nodes (the compose stack passes them
# per-node via --bootnodes); the Agent's spec needs them (they are its
# reachability trust anchor, ADR-044 §1 / design §6), so this script injects
# the boot-node multiaddrs you pass and validates every one against ADR-048
# §3 (TCP/WebSocket + Noise only -- no /quic*, no /webrtc*: those transports
# authenticate with P-256 certificates). A boot node failing that check is an
# error here, not a warning: the Agent's own loader would drop it, and an
# Agent whose spec silently loses its boot list is a misconfiguration this
# script exists to prevent.
#
# Usage:
#   deployments/scripts/export-agent-chain-spec.sh \
#     --boot-node /dns4/alice/tcp/30333/p2p/12D3KooW... \
#     [--chain openinfra-local|openinfra-dev] \
#     [--boot-node ...] [--out deployments/local/blockchain-testnet/chain-spec-agent.json] \
#     [--node-bin PATH | --node-image IMAGE] [--rpc-endpoint http://127.0.0.1:9954]
#
#   --chain         the chain to export: `openinfra-local` (the standalone
#                   blockchain-testnet, the default) or `openinfra-dev` (the
#                   Compose dev stack's own chain -- the one its Control
#                   Plane writes leases to, which is what a verify-mode
#                   Agent in the dev stack must see; issue #228 Phase A
#                   slice 3). The spec is runtime-version-specific either
#                   way, so export it from the same node build that runs the
#                   chain.
#   --node-bin      a built openinfra-node binary (defaults to
#                   blockchain/target/debug/openinfra-node, then .../release/...)
#   --node-image    a built container image carrying /usr/local/bin/openinfra-node
#                   (used via `docker run --rm --entrypoint openinfra-node ...`)
#   --rpc-endpoint  a RUNNING node's JSON-RPC endpoint (loopback): the script
#                   reads `chain_getHeader(0).stateRoot` and injects it as the
#                   spec's `genesis.stateRootHash`. The node's current
#                   `export-chain-spec --raw` emits genesis.raw WITHOUT a
#                   precomputed state root (the legacy build-spec did); smoldot
#                   computes it from genesis.raw itself, so the injection is
#                   optional -- but a spec carrying it is self-describing, and
#                   it is the value smoldot verifies the synced chain against.
#
#                   WARNING (issue #274, investigated 2026-12-09): the
#                   `--rpc-endpoint` form REPLACES genesis.raw, and a
#                   stateRootHash-only spec is REFUSED by smoldot unless the
#                   spec also carries a `lightSyncState` checkpoint -- which
#                   no openinfra node can produce: smoldot's checkpoint format
#                   is BABE-only in every smoldot version (0.17.2 through
#                   6.0.0) and this chain is Aura + GRANDPA (see
#                   provider-agent/crates/agent-chain/tests/
#                   light_sync_state_checkpoint.rs for the executable pin).
#                   For the Agent's light-client spec, keep the default RAW
#                   genesis export (no --rpc-endpoint): smoldot warp-syncs
#                   from the boot peers' GRANDPA proofs on its own, and a
#                   long chain needs no node-exported checkpoint.
#
# Environment:
#   OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE  the dev sudo public key (hex file);
#                                       defaults to
#                                       deployments/local/chain/sudo-public.hex
#   OPENINFRA_DEV_BRIDGE_PUBLIC_KEY_FILE  the Control Plane's public key (hex
#                                       file; issue #336); defaults to
#                                       deployments/local/chain/bridge-public.hex.
#                                       Passed like the funder key, for
#                                       --chain openinfra-dev only.
#   OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE  the dev funder public key (hex
#                                       file; issue #312); defaults to
#                                       deployments/local/chain/funder-public.hex.
#                                       Passed to the export only for
#                                       --chain openinfra-dev (the Compose
#                                       dev stack's chain spec endows the
#                                       funder at genesis -- docker-compose.yml
#                                       sets the variable); --chain openinfra-
#                                       local (the standalone blockchain-testnet)
#                                       runs without it and exports a
#                                       genesis with the sudo key alone, matching
#                                       that stack. An export whose genesis does
#                                       not match the chain it points at is a
#                                       different genesis state root -- the spec
#                                       the Agent's light client would sync with
#                                       must carry the same endowments.
#   OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE
#                                       the accounts admitted to governance at
#                                       genesis; defaults to
#                                       deployments/local/chain/governance-members.hex.
#                                       Passed like the funder key, for
#                                       --chain openinfra-dev only, and for
#                                       the same reason.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="$repo_root/deployments/local/blockchain-testnet/chain-spec-agent.json"
chain="openinfra-local"
node_bin=""
node_image=""
rpc_endpoint=""
boot_nodes=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --boot-node) boot_nodes+=("$2"); shift 2 ;;
    --chain) chain="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --node-bin) node_bin="$2"; shift 2 ;;
    --node-image) node_image="$2"; shift 2 ;;
    --rpc-endpoint) rpc_endpoint="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "$chain" in
  openinfra-local|openinfra-dev) ;;
  *) echo "unknown --chain '$chain' (known local chains: openinfra-local, openinfra-dev)" >&2; exit 2 ;;
esac

if [[ ${#boot_nodes[@]} -eq 0 ]]; then
  echo "at least one --boot-node is required (the Agent's reachability trust anchor)" >&2
  exit 2
fi

sudo_key_file="${OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE:-$repo_root/deployments/local/chain/sudo-public.hex}"
if [[ ! -f "$sudo_key_file" ]]; then
  echo "sudo public key file not found: $sudo_key_file (run deployments/scripts/generate-dev-certs.sh first, or set OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE)" >&2
  exit 1
fi

# Issue #312: the Compose dev stack's chain (openinfra-dev) endows the
# dedicated funder account at genesis (deployments/docker-compose.yml sets
# OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE); an exported spec must carry the
# same endowment or its genesis state root will not match the chain the
# Agent's light client syncs against. The standalone openinfra-local
# testnet (deployments/local/blockchain-testnet) runs without the variable
# -- its genesis, and so its export, has the sudo key alone.
funder_key_file=""
if [[ "$chain" == "openinfra-dev" ]]; then
  funder_key_file="${OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE:-$repo_root/deployments/local/chain/funder-public.hex}"
  if [[ ! -f "$funder_key_file" ]]; then
    echo "funder public key file not found: $funder_key_file (run deployments/scripts/generate-dev-certs.sh first, or set OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE)" >&2
    exit 1
  fi
fi

# ADR-049 §7 (issue #336): the same for the Control Plane's account, which is not
# the sudo key.
bridge_key_file=""
if [[ "$chain" == "openinfra-dev" ]]; then
  bridge_key_file="${OPENINFRA_DEV_BRIDGE_PUBLIC_KEY_FILE:-$repo_root/deployments/local/chain/bridge-public.hex}"
  if [[ ! -f "$bridge_key_file" ]]; then
    echo "bridge public key file not found: $bridge_key_file (run deployments/scripts/generate-dev-certs.sh first, or set OPENINFRA_DEV_BRIDGE_PUBLIC_KEY_FILE)" >&2
    exit 1
  fi
fi

# ADR-049 Amendment 4: the same for the accounts the Compose chain admits to
# governance at genesis. Leaving them out changes the genesis hash, and the
# Agent's light client then finds no peer of its chain.
members_file=""
if [[ "$chain" == "openinfra-dev" ]]; then
  members_file="${OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE:-$repo_root/deployments/local/chain/governance-members.hex}"
  if [[ ! -f "$members_file" ]]; then
    echo "governance members file not found: $members_file (run deployments/scripts/generate-dev-certs.sh first, or set OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE)" >&2
    exit 1
  fi
fi

# The spec-building environment and the container-image equivalents, built
# once so the --node-bin and --node-image forms below cannot drift apart.
spec_env=(OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE="$sudo_key_file")
docker_env=(-e OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE=/run/key.hex)
docker_mounts=(-v "$sudo_key_file:/run/key.hex:ro")
if [[ -n "$funder_key_file" ]]; then
  spec_env+=(OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE="$funder_key_file")
  docker_env+=(-e OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE=/run/funder-key.hex)
  docker_mounts+=(-v "$funder_key_file:/run/funder-key.hex:ro")
fi
if [[ -n "$bridge_key_file" ]]; then
  spec_env+=(OPENINFRA_DEV_BRIDGE_PUBLIC_KEY_FILE="$bridge_key_file")
  docker_env+=(-e OPENINFRA_DEV_BRIDGE_PUBLIC_KEY_FILE=/run/bridge-key.hex)
  docker_mounts+=(-v "$bridge_key_file:/run/bridge-key.hex:ro")
fi
if [[ -n "$members_file" ]]; then
  spec_env+=(OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE="$members_file")
  docker_env+=(-e OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE=/run/governance-members.hex)
  docker_mounts+=(-v "$members_file:/run/governance-members.hex:ro")
fi

if [[ -z "$node_bin" && -z "$node_image" ]]; then
  for candidate in \
    "$repo_root/blockchain/target/debug/openinfra-node" \
    "$repo_root/blockchain/target/release/openinfra-node"; do
    if [[ -x "$candidate" ]]; then node_bin="$candidate"; break; fi
  done
fi

raw_spec=""
if [[ -n "$node_bin" ]]; then
  raw_spec="$(env "${spec_env[@]}" "$node_bin" export-chain-spec --chain "$chain" --raw)"
elif [[ -n "$node_image" ]]; then
  raw_spec="$(docker run --rm "${docker_env[@]}" "${docker_mounts[@]}" \
    --entrypoint openinfra-node "$node_image" \
    export-chain-spec --chain "$chain" --raw)"
else
  echo "no openinfra-node binary found -- build it (blockchain workspace, -p openinfra-node), or pass --node-bin/--node-image" >&2
  exit 1
fi

# Inject the boot nodes and validate the result (the repo's e2e scripts
# already require python3). The raw spec carries the runtime WASM in its
# genesis storage -- megabytes -- so it travels through a temp file, never
# argv (E2BIG).
tmp_raw="$(mktemp)"
tmp_out="$(mktemp)"
trap 'rm -f "$tmp_raw" "$tmp_out"' EXIT
printf '%s' "$raw_spec" > "$tmp_raw"
python3 - "$tmp_raw" "$tmp_out" "$chain" "$rpc_endpoint" "${boot_nodes[@]}" <<'PY'
import json, sys, urllib.request

raw_path, out_path, chain, rpc_endpoint = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
boot_nodes = sys.argv[5:]

with open(raw_path) as fh:
    spec = json.load(fh)

# ADR-048 §3: the Agent only ever dials TCP/WebSocket + Noise. QUIC and
# WebRTC transports authenticate with ECDSA P-256 certificates -- prohibited.
for multiaddr in boot_nodes:
    lowered = multiaddr.lower()
    if "/quic" in lowered or "/webrtc" in lowered:
        sys.exit(
            f"boot node {multiaddr!r} uses a QUIC/WebRTC transport: ADR-048 §3 prohibits it "
            "(P-256 certificate auth); the Agent would drop it at config load"
        )
    if not multiaddr.startswith("/"):
        sys.exit(f"boot node {multiaddr!r} is not a multiaddr")

if spec.get("id") != chain:
    sys.exit(f"exported spec id is {spec.get('id')!r}, expected {chain!r}")

existing = spec.get("bootNodes") or []
for multiaddr in boot_nodes:
    if multiaddr not in existing:
        existing.append(multiaddr)
spec["bootNodes"] = existing

# Optional genesis binding injection from a running node: the raw export
# carries genesis.raw only; smoldot computes the state root itself, but a
# spec carrying `genesis.stateRootHash` is self-describing (and is the value
# smoldot verifies the synced chain against). NOTE: this is the state ROOT
# (chain_getHeader(0).stateRoot), NOT the genesis block hash -- slice 2's
# extrinsic signing binds the block hash, which the sources read themselves.
if rpc_endpoint:
    def rpc_call(method, params):
        request = urllib.request.Request(
            rpc_endpoint,
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            body = json.load(response)
        if "error" in body:
            sys.exit(f"{method} from {rpc_endpoint} failed: {body['error']}")
        return body.get("result")

    header = rpc_call("chain_getHeader", [rpc_call("chain_getBlockHash", [0])])
    state_root = (header or {}).get("stateRoot")
    if not state_root or len(state_root) != 66 or not state_root.startswith("0x"):
        sys.exit(f"chain_getHeader(0) from {rpc_endpoint} returned no 32-byte stateRoot: {state_root!r}")
    # smoldot's Genesis is an externally-tagged enum: `raw` and
    # `stateRootHash` are MUTUALLY EXCLUSIVE variants -- injecting the state
    # root means replacing the raw storage (the state-root variant is the
    # small, self-describing spec; smoldot verifies the sync against the
    # given root instead of computing it from the raw storage).
    genesis = spec.setdefault("genesis", {})
    genesis.pop("raw", None)
    genesis["stateRootHash"] = state_root

with open(out_path, "w") as fh:
    json.dump(spec, fh)
PY

mkdir -p "$(dirname "$out")"
mv "$tmp_out" "$out"
chmod 644 "$out"
trap - EXIT

echo "chain spec exported to $out"
python3 - "$out" <<'PY'
import json, sys
spec = json.load(open(sys.argv[1]))
print(f"  id:           {spec['id']}")
print(f"  stateRootHash: {spec.get('genesis', {}).get('stateRootHash', '(none -- raw genesis only; smoldot computes the state root)')}")
print(f"  boot nodes:   {len(spec.get('bootNodes', []))}")
# Issue #274: a stateRootHash-only spec without a lightSyncState checkpoint
# is refused by smoldot (ChainSpecNeitherGenesisStorageNorCheckpoint), and no
# openinfra node can produce a checkpoint smoldot would accept (the format is
# BABE-only; this chain is Aura + GRANDPA). Warn -- never silently ship a
# spec the Agent's light client cannot use.
genesis = spec.get('genesis', {})
if genesis.get('stateRootHash') and not genesis.get('raw') and 'lightSyncState' not in spec:
    print("  WARNING:       stateRootHash-only spec without a lightSyncState checkpoint:")
    print("                 smoldot will REFUSE it (issue #274 -- no node-producible")
    print("                 checkpoint exists for this Aura chain). Re-export WITHOUT")
    print("                 --rpc-endpoint to keep the usable RAW genesis form.")
PY
echo
echo "Point the Agent at it with (config.yaml):"
echo "  chain:"
echo "    source: light_client"
echo "    chain_spec_path: $out"
echo "    # chain_mode stays 'off' until you opt in (deployments/scripts/"
echo "    # enable-agent-chain-verify.sh for the dev stack; issue #228 Phase A,"
echo "    # ADR-044 §8's rollout posture: off by default, verify is opt-in)."
