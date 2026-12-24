#!/usr/bin/env bash
# generate-dev-certs.sh -- (re)generates the development mTLS PKI and the
# blockchain bridge/funder/validator identities under deployments/local/.
# Convergence contract (issue #260 item 4, review #258 S5): every run
# leaves the directory in a state the Compose stack can use -- a fresh
# tree is generated whole; an all-Ed25519, current, mutually-consistent
# PKI is a no-op; and any mixed/inconsistent state (stale, expired, RSA
# or key-mismatched certificates) regenerates either the affected
# certificate alone (agent-server) or the whole PKI.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cert_dir="$repo_root/deployments/local/certs"
chain_dir="$repo_root/deployments/local/chain"
agent_dir="$repo_root/deployments/local/agent${OPENINFRA_AGENT_STATE_SUFFIX:-}"
validator_dir="$repo_root/deployments/local/validators"
sudo_dir="$repo_root/deployments/local/sudo"
mkdir -p "$cert_dir"
mkdir -p "$chain_dir"
mkdir -p "$agent_dir"
mkdir -p "$repo_root/deployments/local/agent-2${OPENINFRA_AGENT_STATE_SUFFIX:-}"
mkdir -p "$repo_root/deployments/local/agent-3${OPENINFRA_AGENT_STATE_SUFFIX:-}"
mkdir -p "$validator_dir"
mkdir -p "$sudo_dir"
chmod 700 "$cert_dir"
chmod 755 "$chain_dir"
chmod 700 "$agent_dir"
chmod 700 "$repo_root/deployments/local/agent-2${OPENINFRA_AGENT_STATE_SUFFIX:-}"
chmod 700 "$repo_root/deployments/local/agent-3${OPENINFRA_AGENT_STATE_SUFFIX:-}"
chmod 700 "$validator_dir"
chmod 700 "$sudo_dir"

# Every provider-agent instance the Compose file can start (the default
# provider-agent plus the opt-in multi-node profile's provider-agent-2/
# provider-agent-3, deployments/docker-compose.yml) shares this one
# agent-server certificate rather than each getting its own: the Control
# Plane's outbound TLS verification sets ServerName to the dialed
# hostname (control-plane/internal/agentmanager/client.go), so the SAN
# list below must cover every hostname any Agent could be reached at,
# whether or not that instance's Compose profile is actually enabled --
# an unused extra SAN entry is harmless, unlike a missing one, which
# breaks that Agent's TLS handshake outright.
agent_server_san="subjectAltName=DNS:provider-agent,DNS:provider-agent-2,DNS:provider-agent-3,DNS:host.docker.internal,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
"

if [[ ! -f "$cert_dir/bridge-key.pem" || ! -f "$cert_dir/bridge-public.hex" ]]; then
  openssl genpkey -algorithm ED25519 -out "$cert_dir/bridge-key.pem"
  openssl pkey -in "$cert_dir/bridge-key.pem" -pubout -outform DER \
    | tail -c 32 | xxd -p -c 64 > "$cert_dir/bridge-public.hex"
  chmod 600 "$cert_dir/bridge-key.pem"
  chmod 644 "$cert_dir/bridge-public.hex"
fi
# ADR-050 stage 1: the bridge's event-log signer pairs its Ed25519 key with an
# ML-DSA seed stored next to it (`<key>.mldsa`: exactly 32 random bytes, mode
# 0600). The Control Plane mounts this directory read-only, so it cannot create
# the seed itself and would fall back to Ed25519-only signatures with a
# warning; generate it here, once, so the dev stack signs composite.
if [[ ! -f "$cert_dir/bridge-key.pem.mldsa" ]]; then
  head -c 32 /dev/urandom > "$cert_dir/bridge-key.pem.mldsa"
  chmod 600 "$cert_dir/bridge-key.pem.mldsa"
fi
cp "$cert_dir/bridge-public.hex" "$chain_dir/bridge-public.hex"
chmod 644 "$chain_dir/bridge-public.hex"

# ADR-049 §7 (issue #336): the emergency key, the genesis sudo key of the dev
# chain. It pauses and resumes the escrows and nothing else. It has a directory
# of its own because the Control Plane mounts $cert_dir: no service gets this
# key. An operator uses it from the host, with
# SUBSTRATE_SIGNER_KEY_FILE=deployments/local/sudo/sudo-key.pem and
# `controlplane-admin set-escrow-pause`. A chain volume created before this key
# keeps its old genesis: `make dev-clean` starts over.
if [[ ! -f "$sudo_dir/sudo-key.pem" || ! -f "$sudo_dir/sudo-public.hex" ]]; then
  openssl genpkey -algorithm ED25519 -out "$sudo_dir/sudo-key.pem"
  openssl pkey -in "$sudo_dir/sudo-key.pem" -pubout -outform DER \
    | tail -c 32 | xxd -p -c 64 > "$sudo_dir/sudo-public.hex"
  chmod 600 "$sudo_dir/sudo-key.pem"
fi
cp "$sudo_dir/sudo-public.hex" "$chain_dir/sudo-public.hex"
chmod 644 "$chain_dir/sudo-public.hex"

# Issue #312 (bridge-signer nonce contention): the dev funding tooling
# (fund-dev-providers.sh, bootstrap-network-validators.sh -- both via
# `controlplane-admin fund-account`) signs with THIS dedicated funder
# key instead of the bridge key above, so funding transfers no
# longer race the Control Plane's bridge-key submissions for one
# account's nonce sequence. The chain spec endows the funder's public
# key at genesis (blockchain/node/src/chain_spec.rs, via
# OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE -- docker-compose.yml mounts the
# copy below from ./local/chain) with the same 1,000,000-unit float the
# bridge key carries. The funder is an ordinary account -- no sudo, no
# pallet origin; it exists solely to hold the dev funding float. Same
# generate-if-missing idiom as the bridge key above (and like it, this
# runs before the "certificates already exist" short-circuit further
# down, so the pair survives every re-run); the public half is copied
# into the chain dir unconditionally, exactly like the bridge's, so the
# node's read-only mount always sees the current one.
if [[ ! -f "$cert_dir/funder-key.pem" || ! -f "$cert_dir/funder-public.hex" ]]; then
  openssl genpkey -algorithm ED25519 -out "$cert_dir/funder-key.pem"
  openssl pkey -in "$cert_dir/funder-key.pem" -pubout -outform DER \
    | tail -c 32 | xxd -p -c 64 > "$cert_dir/funder-public.hex"
  chmod 600 "$cert_dir/funder-key.pem"
  chmod 644 "$cert_dir/funder-public.hex"
fi
cp "$cert_dir/funder-public.hex" "$chain_dir/funder-public.hex"
chmod 644 "$chain_dir/funder-public.hex"

# Network Validator signing keys (ADR-011/013): one Ed25519 PKCS#8 key
# per validator instance the Compose file can start (the default
# networkvalidator plus the opt-in multi-node profile's
# networkvalidator-2/networkvalidator-3). Each key is a validator's one
# identity for everything it does -- signing its own chain extrinsics
# directly (never sudo-wrapped, never sharing the bridge account above)
# and, self-signed, its mTLS client certificate to a Provider Agent
# (control-plane/internal/blockchainbridge/networkvalidatortls.go: the
# Agent checks the raw public key against a heartbeat-pushed allowlist,
# not a CA chain, so no CSR/CA-signing step is needed here, unlike the
# TLS certificates below). Distinct from the bridge key and from
# each other, matching ADR-011 §2's validators-are-independent-of-the-
# bridge trust boundary. Generated unconditionally, like the bridge key
# above and unlike the TLS certificates below, so it survives whether or
# not this script's later "certificates already exist" short-circuit
# fires. deployments/scripts/bootstrap-network-validators.sh funds and
# registers whichever of these actually have a running networkvalidator*
# Compose service.
#
# Only regenerated when *both* files for a given validator are missing:
# if exactly one exists (an interrupted previous run, or one file was
# deleted by hand), minting a fresh keypair silently would orphan any
# on-chain registration the old key already has, under a public key this
# script no longer has any record of -- so that case warns loudly instead
# of silently overwriting.
for validator in validator validator-2 validator-3; do
  key_file="$validator_dir/$validator-key.pem"
  public_file="$validator_dir/$validator-public.hex"
  if [[ -f "$key_file" && -f "$public_file" ]]; then
    continue
  fi
  if [[ -f "$key_file" || -f "$public_file" ]]; then
    echo "generate-dev-certs: WARNING -- $validator_dir has only one of {$validator-key.pem, $validator-public.hex} for '$validator' (an interrupted previous run, or one file was deleted by hand). Generating a brand-new keypair now -- if the old key was already funded/registered on-chain (deployments/scripts/bootstrap-network-validators.sh), that registration is now orphaned under a public key no longer recorded anywhere. Investigate before re-running make dev-up if that matters to you." >&2
  fi
  openssl genpkey -algorithm ED25519 -out "$key_file"
  openssl pkey -in "$key_file" -pubout -outform DER \
    | tail -c 32 | xxd -p -c 64 > "$public_file"
  chmod 600 "$key_file"
  chmod 644 "$public_file"
done

# export_portal_key writes the public key of the Control Plane's Agent client
# certificate (client.crt), which the dev stack's Agents pin to take commands
# from it (ADR-027 Amendment 1, OPENINFRA_AGENT_PORTAL_KEYS_FILE). Public, and
# rewritten on every run so it always follows the current client.crt.
export_portal_key() {
  openssl x509 -in "$cert_dir/client.crt" -noout -pubkey \
    | openssl pkey -pubin -outform DER \
    | tail -c 32 | xxd -p -c 64 > "$cert_dir/portal-public.hex"
  chmod 644 "$cert_dir/portal-public.hex"
}

# ADR-049 Amendment 4: the three keys above are admitted to governance at
# genesis (OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE in docker-compose.yml). A
# chain volume created before a key was regenerated keeps its old genesis:
# `make dev-clean` starts over.
cat "$validator_dir/validator-public.hex" "$validator_dir/validator-2-public.hex" \
  "$validator_dir/validator-3-public.hex" > "$chain_dir/governance-members.hex"
chmod 644 "$chain_dir/governance-members.hex"

# generate_agent_server_cert (re)issues agent-server.crt/key from the
# existing dev CA using the current $agent_server_san. Split out so it
# can run both in the fresh-generation path below and, on its own, to
# converge an existing-but-stale certificate (see
# agent_server_san_is_current and the short-circuit below): earlier
# revisions of this script only ever created this certificate once and
# never touched it again, so widening $agent_server_san (e.g. adding
# provider-agent-2/provider-agent-3) had no effect on a stack whose certs
# already existed -- COMPOSE_PROFILES=multi-node's Agents would then
# fail their TLS handshake with a certificate whose SAN never grew to
# cover their hostnames. Confirmed live (PR #135 review): a cert set
# generated by the previous version of this script, re-run under this
# version, printed "already exist" and exited 0 without updating
# agent-server.crt.
generate_agent_server_cert() {
  # Ed25519 per ADR-048 §2 (issue #242): the Agent's dev server
  # certificate moves off RSA-3072 "so mTLS uses no signature scheme
  # other than Ed25519". Ed25519 keys take no external digest, so neither
  # this keygen nor the signing call below carries an -sha256 flag.
  openssl req -newkey ed25519 -nodes \
    -subj "/CN=provider-agent" \
    -keyout "$cert_dir/agent-server.key" -out "$cert_dir/agent-server.csr"
  openssl x509 -req -days 90 \
    -in "$cert_dir/agent-server.csr" -CA "$cert_dir/ca.crt" -CAkey "$cert_dir/ca.key" \
    -CAcreateserial -out "$cert_dir/agent-server.crt" \
    -extfile <(printf '%s' "$agent_server_san")
  chmod 600 "$cert_dir/agent-server.key"
  rm -f "$cert_dir/agent-server.csr" "$cert_dir"/*.srl
}

# cert_key_is_ed25519 reports (via exit status) whether a certificate's
# public key is Ed25519. ADR-048 (issue #242): every key and certificate
# this script generates for OpenInfra's mTLS surfaces is Ed25519. The one
# RSA allowance ADR-048 §1's table makes -- "Browser-facing HTTPS
# certificates only | RSA (>= 3072 bits), because browsers do not accept
# Ed25519 certificates" -- applies to no file here: nothing this script
# generates is ever presented to a browser (the dashboard and OpenStack
# API HTTP surfaces carry no TLS of their own in this repository;
# browser-facing TLS termination is a deployment-layer concern), so no
# certificate stays RSA.
cert_key_is_ed25519() {
  openssl x509 -in "$1" -noout -text 2>/dev/null | grep -qE 'Public Key Algorithm:.*(ED25519|id-Ed25519)'
}

# Issue #260 item 4 (review #258 S5) -- the two consistency primitives
# the convergence gate below is built from.
cert_chains_to_ca() {
  openssl verify -CAfile "$cert_dir/ca.crt" "$1" >/dev/null 2>&1
}

# key_matches_cert <cert> <key>: the private key's public key is the
# certificate's public key -- a hand-swapped or half-regenerated pair
# (new key, old certificate or vice versa) fails here even though both
# files parse cleanly on their own.
key_matches_cert() {
  local cert_pem key_pem
  cert_pem=$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null) || return 1
  key_pem=$(openssl pkey -in "$2" -pubout 2>/dev/null) || return 1
  [[ -n "$cert_pem" && "$cert_pem" == "$key_pem" ]]
}

# dev_pki_is_consistent reports (via exit status) whether the existing
# CA, Control Plane server and client identities form ONE current PKI:
# each key/cert pair matches, every certificate is Ed25519 (ADR-048 §2),
# and each certificate is unexpired and chains to the current ca.crt.
# This is the convergence gate for issue #260 item 4 (review #258 S5):
# the manual mixed state (stale certificates + partial regeneration --
# e.g. an RSA or expired server.crt left over from a pre-#242 stack, a
# certificate signed by a since-deleted CA, or a key regenerated without
# its certificate) used to sail past the "all four files exist" check and
# the script would exit 0 on a PKI no Compose service could use. Any
# inconsistency prints its reason to stderr and makes the caller
# regenerate the whole PKI, which is the one action that provably
# converges.
dev_pki_is_consistent() {
  local pair crt key
  for pair in "ca.crt:ca.key" "server.crt:server.key" "client.crt:client.key"; do
    crt=${pair%%:*}
    key=${pair##*:}
    if ! key_matches_cert "$cert_dir/$crt" "$cert_dir/$key"; then
      echo "generate-dev-certs: $crt does not match $key (a partially regenerated pair)" >&2
      return 1
    fi
  done
  for crt in server.crt client.crt; do
    if ! cert_key_is_ed25519 "$cert_dir/$crt"; then
      echo "generate-dev-certs: $crt is not Ed25519 (ADR-048 §2 -- a pre-#242 or hand-placed certificate)" >&2
      return 1
    fi
    if ! cert_chains_to_ca "$cert_dir/$crt"; then
      echo "generate-dev-certs: $crt is expired or does not chain to the current ca.crt (a stale certificate from another CA)" >&2
      return 1
    fi
  done
  return 0
}

# agent_server_san_is_current reports (via exit status) whether
# agent-server.crt already exists and its SAN already covers every
# hostname $agent_server_san currently requires. This is what lets the
# short-circuit below skip regenerating the certificate on an ordinary
# re-run (no wasted keygen/signing on every `make dev-up`) while
# still converging when this script's own SAN list has grown since the
# certificate was last (re)issued.
agent_server_san_is_current() {
  local existing
  existing=$(openssl x509 -in "$cert_dir/agent-server.crt" -noout -ext subjectAltName 2>/dev/null) || return 1
  local name
  for name in provider-agent provider-agent-2 provider-agent-3 host.docker.internal localhost; do
    grep -qE "DNS:$name(,|\$)" <<<"$existing" || return 1
  done
  grep -qE 'IP Address:127\.0\.0\.1(,|$)' <<<"$existing"
}

# agent_server_cert_is_current: exists, SAN-current, Ed25519 per
# ADR-048 §2 -- a pre-#242 stack's RSA agent-server.crt converges through
# the same path a stale-SAN one does -- AND paired with a matching
# agent-server.key (issue #260 item 4: a missing or half-regenerated key
# is the same mixed-state family; regenerating the pair below fixes it
# without touching the rest of the PKI).
agent_server_cert_is_current() {
  [[ -f "$cert_dir/agent-server.crt" ]] || return 1
  agent_server_san_is_current || return 1
  cert_key_is_ed25519 "$cert_dir/agent-server.crt" || return 1
  [[ -f "$cert_dir/agent-server.key" ]] || return 1
  key_matches_cert "$cert_dir/agent-server.crt" "$cert_dir/agent-server.key"
}

if [[ -f "$cert_dir/ca.crt" && -f "$cert_dir/ca.key" && -f "$cert_dir/server.crt" && -f "$cert_dir/client.crt" ]]; then
  if ! cert_key_is_ed25519 "$cert_dir/ca.crt"; then
    # ADR-048 §6 rollout step 2: the whole development PKI moves to
    # Ed25519 together -- a pre-#242 stack's RSA CA (and everything it
    # signed) regenerates in full below rather than mixing an Ed25519
    # leaf under an RSA root. The certificates are bind-mounted into the
    # Compose services read-only, so running services keep the old files
    # until restarted: `make dev-down && make dev-up` (or `make
    # dev-clean` first, per the issue's rollout note) picks the new PKI
    # up.
    echo "generate-dev-certs: the existing development CA is not Ed25519 (a pre-ADR-048 stack) -- regenerating the whole development PKI as Ed25519; restart the Compose stack to pick up the new certificates" >&2
  elif ! dev_pki_is_consistent; then
    # Issue #260 item 4 (review #258 S5): the manual mixed state -- a
    # stale/expired/RSA certificate, a certificate signed by a
    # since-deleted CA, or a key/cert pair regenerated only halfway --
    # used to pass this gate (all four files exist, CA Ed25519) and the
    # script would exit 0 on a PKI no service could use. The reason
    # printed above to stderr says which file broke; the whole-PKI
    # regeneration below is the one action that provably converges.
    echo "generate-dev-certs: the existing development PKI is inconsistent -- regenerating the whole development PKI; restart the Compose stack (make dev-down && make dev-up) to pick up the new certificates" >&2
  elif ! agent_server_cert_is_current; then
    echo "generate-dev-certs: agent-server.crt is missing, its SAN doesn't cover the current provider-agent hostnames, it is not Ed25519 (ADR-048 §2), or agent-server.key is missing or does not match it -- regenerating it from the existing development CA"
    generate_agent_server_cert
    export_portal_key
    echo "Development certificates and blockchain bridge identity exist in $cert_dir"
    exit 0
  else
    export_portal_key
    echo "Development certificates and blockchain bridge identity exist in $cert_dir"
    exit 0
  fi
fi

# ADR-048 (issue #242) rollout step 2: the entire development mTLS PKI
# below is Ed25519 -- CA, Control Plane server identity, Control Plane
# client identity, and the Agent's server certificate (generated at the
# bottom of this script). ADR-048 §1 prohibits the NIST curves
# P-256/P-384/P-521 (RSA is not a curve and was never the prohibited
# part), and §2 moves the Agent's dev server certificate to Ed25519 "so
# mTLS uses no signature scheme other than Ed25519" -- which the CA and
# the Control Plane's own identities follow here, since ADR-048 §1's RSA
# allowance covers browser-facing HTTPS certificates only and this script
# generates none (see cert_key_is_ed25519's comment).
openssl req -x509 -newkey ed25519 -nodes -days 365 \
  -subj "/CN=OpenInfra Development CA" \
  -keyout "$cert_dir/ca.key" -out "$cert_dir/ca.crt"

openssl req -newkey ed25519 -nodes \
  -subj "/CN=control-plane" \
  -keyout "$cert_dir/server.key" -out "$cert_dir/server.csr"
openssl x509 -req -days 90 \
  -in "$cert_dir/server.csr" -CA "$cert_dir/ca.crt" -CAkey "$cert_dir/ca.key" \
  -CAcreateserial -out "$cert_dir/server.crt" \
  -extfile <(printf 'subjectAltName=DNS:control-plane,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')

openssl req -newkey ed25519 -nodes \
  -subj "/CN=provider-agent-dev" \
  -keyout "$cert_dir/client.key" -out "$cert_dir/client.csr"
openssl x509 -req -days 90 \
  -in "$cert_dir/client.csr" -CA "$cert_dir/ca.crt" -CAkey "$cert_dir/ca.key" \
  -CAcreateserial -out "$cert_dir/client.crt" \
  -extfile <(printf 'extendedKeyUsage=clientAuth\n')

generate_agent_server_cert

chmod 600 "$cert_dir"/*.key
rm -f "$cert_dir"/*.csr "$cert_dir"/*.srl
export_portal_key
echo "Generated development mTLS certificates in $cert_dir"
