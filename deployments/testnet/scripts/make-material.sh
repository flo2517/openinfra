#!/usr/bin/env bash
# make-material.sh -- creates the keys and certificates of ONE public test
# network, under deployments/testnet/material/ (git-ignored), or under
# $MATERIAL_DIR. Non-interactive; fails fast; never overwrites.
#
# Everything here is Ed25519 (ADR-048: no NIST curves) and is new for this
# network. Nothing is read from deployments/local/ (the dev stack), so the
# dev seeds, dev CA and dev keys never end up on a test network.
#
# Run once per network, on the machine that will run it:
#   deployments/testnet/scripts/make-material.sh
#
# Env (all optional):
#   MATERIAL_DIR        default: deployments/testnet/material
#   CA_NAME             default: openinfra-testnet (goes into the CA's subject)
#   CA_DAYS             default: 1095 (the CA itself)
#   LEAF_DAYS           default: 365 (certificates the CA signs)
#   AGENT_SAN           default: DNS:provider-agent,DNS:host.docker.internal,DNS:localhost,IP:127.0.0.1
#                       the names an Agent is dialled at by the Control Plane
#   AUTHORITIES         default: 3 (one node key each)
#
# Afterwards, the keystore of each authority (aura and grandpa session keys)
# is made with the node binary, not here: see docs/testnet/install-plan.md.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
testnet_dir=$(cd "$script_dir/.." && pwd -P)
repo_root=$(cd "$testnet_dir/../.." && pwd -P)
default_material="$testnet_dir/material"
material=$(realpath -m -- "${MATERIAL_DIR:-$default_material}")
ca_name="${CA_NAME:-openinfra-testnet}"
ca_days="${CA_DAYS:-1095}"
leaf_days="${LEAF_DAYS:-365}"
agent_san="${AGENT_SAN:-DNS:provider-agent,DNS:host.docker.internal,DNS:localhost,IP:127.0.0.1}"
authorities="${AUTHORITIES:-3}"

die() { echo "make-material: $*" >&2; exit 1; }

command -v openssl >/dev/null || die "openssl is required"
[[ "$ca_name" =~ ^[A-Za-z0-9._-]+$ ]] || die "CA_NAME may contain only letters, digits, dot, dash and underscore"
[[ "$authorities" =~ ^[1-9][0-9]*$ ]] || die "AUTHORITIES must be a positive integer"

# Refuse a material directory that already holds anything: keys are made once.
if [[ -d "$material" ]] && [[ -n "$(ls -A "$material" 2>/dev/null)" ]]; then
  die "$material is not empty; keys are created once per network. Remove it on purpose first."
fi
# Inside the repository only the default directory is git-ignored: anywhere else
# the keys could be committed, or land in the dev stack's tree.
case "$material" in
  "$default_material") ;;
  "$repo_root" | "$repo_root"/*) die "refusing to write keys into the repository outside $default_material" ;;
esac

umask 077
mkdir -p "$material/control-plane/tls" "$material/faucet" "$material/agent"
chmod 0700 "$material"
for i in $(seq 1 "$authorities"); do mkdir -p "$material/authority-$i"; done

# Hex of the 32-byte public key of an Ed25519 PEM key (od, not xxd: not always installed).
pub_hex() {
  openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'
  echo
}

# 1. Signing keys: faucet, Control Plane bridge (funded in the allocation file).
openssl genpkey -algorithm ED25519 -out "$material/faucet/signer.pem"
openssl genpkey -algorithm ED25519 -out "$material/control-plane/bridge-key.pem"
# The ML-DSA half of the event log's signing key (ADR-050): 32 random bytes. The
# Control Plane reads it beside the bridge key and cannot create it there.
openssl rand 32 > "$material/control-plane/bridge-key.pem.mldsa"
pub_hex "$material/faucet/signer.pem" > "$material/faucet/signer-public.hex"
pub_hex "$material/control-plane/bridge-key.pem" > "$material/control-plane/bridge-public.hex"

# 2. Libp2p node keys: 32 random bytes each, as 64 hex digits and nothing else.
# With a line end after them the node takes the file for a raw key and stops.
node_key() { openssl rand -hex 32 | tr -d '\n' > "$1"; }
node_key "$material/bootnode.key"
for i in $(seq 1 "$authorities"); do
  node_key "$material/authority-$i/node.key"
done

# 3. The network's own CA and the Control Plane's identities.
tls="$material/control-plane/tls"
openssl req -x509 -newkey ed25519 -nodes -days "$ca_days" \
  -subj "/CN=OpenInfra ${ca_name} CA" \
  -keyout "$tls/ca.key" -out "$tls/ca.crt" 2>/dev/null

# Server certificate: the name the Control Plane's health probe and the Agents use.
openssl req -newkey ed25519 -nodes -subj "/CN=control-plane" \
  -keyout "$tls/server.key" -out "$tls/server.csr" 2>/dev/null
openssl x509 -req -days "$leaf_days" -in "$tls/server.csr" \
  -CA "$tls/ca.crt" -CAkey "$tls/ca.key" -CAcreateserial -out "$tls/server.crt" \
  -extfile <(printf 'subjectAltName=DNS:control-plane,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') 2>/dev/null

# Client certificate: the Control Plane's identity when it dials an Agent.
openssl req -newkey ed25519 -nodes -subj "/CN=control-plane-client" \
  -keyout "$tls/client.key" -out "$tls/client.csr" 2>/dev/null
openssl x509 -req -days "$leaf_days" -in "$tls/client.csr" \
  -CA "$tls/ca.crt" -CAkey "$tls/ca.key" -CAcreateserial -out "$tls/client.crt" \
  -extfile <(printf 'extendedKeyUsage=clientAuth\n') 2>/dev/null

# Agent server certificate: the Agent's TLS identity, signed by this CA. Its key
# stays out of the directory that the Control Plane's container mounts.
agent="$material/agent"
openssl req -newkey ed25519 -nodes -subj "/CN=provider-agent" \
  -keyout "$agent/server.key" -out "$agent/server.csr" 2>/dev/null
openssl x509 -req -days "$leaf_days" -in "$agent/server.csr" \
  -CA "$tls/ca.crt" -CAkey "$tls/ca.key" -CAcreateserial -out "$agent/server.crt" \
  -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$agent_san") 2>/dev/null

# Portal key (ADR-027 Amendment 1): the public key Agents pin to accept this
# Control Plane. It is derived from the client certificate, as the dev script does.
openssl x509 -in "$tls/client.crt" -noout -pubkey | openssl pkey -pubin -outform DER \
  | tail -c 32 | od -An -v -tx1 | tr -d ' \n' > "$material/control-plane/portal-public.hex"
echo >> "$material/control-plane/portal-public.hex"

find "$material" -type f \( -name '*.csr' -o -name '*.srl' \) -delete
find "$material" -type f \( -name '*.key' -o -name '*.pem' -o -name '*.mldsa' \) -exec chmod 0400 {} +
find "$material" -type f \( -name '*.crt' -o -name '*.hex' \) -exec chmod 0444 {} +

# 4. Self-check before anyone relies on it.
openssl verify -CAfile "$tls/ca.crt" "$tls/server.crt" "$tls/client.crt" "$agent/server.crt" >/dev/null \
  || die "certificate chain does not verify"
for k in "$tls/ca.key" "$tls/server.key" "$tls/client.key" "$agent/server.key" \
         "$material/control-plane/bridge-key.pem" "$material/faucet/signer.pem"; do
  openssl pkey -in "$k" -noout -text 2>/dev/null | grep -q 'ED25519' || die "$k is not Ed25519"
done
for k in "$material/bootnode.key" "$material"/authority-*/node.key; do
  [[ $(wc -c < "$k") -eq 64 ]] || die "$k is not 64 hex digits"
done
[[ $(wc -c < "$material/control-plane/bridge-key.pem.mldsa") -eq 32 ]] || die "the ML-DSA seed is not 32 bytes"
[[ -z "$(find "$material" -perm /077 ! -name '*.crt' ! -name '*.hex')" ]] || die "a private file or directory is open to others"

cat <<EOF
Made the material of network "${ca_name}" in $material
  control-plane/tls/        CA, server and client certificates (Ed25519)
  control-plane/bridge-key.pem  funded in the allocation file (bridge-public.hex);
                            bridge-key.pem.mldsa is its ML-DSA half
  agent/                    server certificate of a provider Agent, for later
  faucet/signer.pem         funded in the allocation file (signer-public.hex)
  control-plane/portal-public.hex   pinned by each Agent (from the client certificate)
  bootnode.key, authority-N/node.key   libp2p node keys

Next, as the operator, in $material:
  sudo chown -R 65532:65532 control-plane/tls control-plane/bridge-key.pem control-plane/bridge-key.pem.mldsa faucet/signer.pem
  sudo chown 10001:10001 bootnode.key authority-*/node.key
and, once the session keys are inserted:
  sudo chown -R 10001:10001 authority-*/keystore
Then back up the material, encrypted, and never commit it.
EOF
