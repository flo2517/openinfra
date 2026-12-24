#!/usr/bin/env bash
# reset-generated-agent-config.sh -- issue #316: reset the generated
# Provider Agent config(s) that `make dev-clean` would otherwise leave
# behind on a fresh stack (the "stale-agent-id" wall).
#
# Why this exists. The Provider Agent's state directories
# (deployments/local/agent{,-2,-3}/) are BIND MOUNTS into the container
# (deployments/docker-compose.yml). `docker compose down --volumes` --
# what `make dev-clean` runs -- removes the NAMED volumes (Postgres,
# Redis, chain data) but never a host directory, so the config.yaml the
# Agent's entrypoint generated on the previous stack's FIRST start
# survived every dev-clean. That config carries the provider id the
# previous stack's Control Plane issued; the entrypoint only runs
# `join` while the id is null, so on the next fresh stack the Agent
# skipped join, heartbeat-looped "provider not found" against the fresh
# Control Plane (gRPC NotFound from ReportHeartbeat's provider lookup),
# and `make dev-up`'s bond step failed with "this account is not a
# registered provider on chain" -- registration only ever happens
# through CompleteJoin, which never ran.
#
# The contract (owner directive, issue #316): the IDENTITY is durable,
# the REGISTRATION is per-stack. identity.key -- and everything else in
# the state directory -- is NEVER touched: the same key re-registers
# the same chain account on the fresh chain (ADR-044 §1.2: the
# identity key IS the chain account), so the next dev-up's Agent joins
# fresh through the exact first-stack path the entrypoint already
# implements. Only the generated config.yaml is removed; the entrypoint
# regenerates it (id: null) on the next start, which is what reopens
# its join gate.
#
# Usage: reset-generated-agent-config.sh [--self-test] [repo-root]
#
# With no repo-root the repository root is derived from this script's
# location (the generate-dev-certs.sh convention). --self-test proves
# the contract in both directions on a generated fixture tree (the
# check-no-nist-curves.sh --self-test precedent): every stale generated
# config IS removed, and identity.key / the encryption key / the rest
# of the state directory stay byte-identical -- including through a
# pathological config.yaml symlinked at identity.key (removing the
# link must never reach the key). Exit status: 0 on success, 1 on any
# self-test failure.
set -euo pipefail

# The Provider Agent state directories the Compose file can start:
# provider-agent plus the opt-in multi-node profile's provider-agent-2/
# -3 -- the same three generate-dev-certs.sh prepares and
# deployments/docker-compose.yml mounts at /var/lib/openinfra-agent.
# A fourth instance would need an entry here AND in those two files
# (the coupling generate-dev-certs.sh already carries).
state_rel_dirs=(
  "deployments/local/agent${OPENINFRA_AGENT_STATE_SUFFIX:-}"
  "deployments/local/agent-2${OPENINFRA_AGENT_STATE_SUFFIX:-}"
  "deployments/local/agent-3${OPENINFRA_AGENT_STATE_SUFFIX:-}"
)

# reset_state_dir <state-dir>: remove the generated config.yaml if
# present; touch NOTHING else. A missing directory or a missing config
# is a no-op, not an error -- `make dev-clean` must stay re-runnable on
# a tree that never started an Agent. A symlinked config.yaml is
# removed as a LINK (rm never follows it to its target), so even that
# pathological shape cannot reach identity.key.
reset_state_dir() {
  local dir=$1
  local config="$dir/config.yaml"
  if [[ -e "$config" || -L "$config" ]]; then
    rm -f "$config"
    echo "reset-generated-agent-config: removed $config (the generated agent config; identity.key and the rest of the state directory preserved -- the identity is durable, the registration is per-stack, issue #316)"
  fi
}

main() {
  local repo_root=${1:-}
  if [[ -z "$repo_root" ]]; then
    repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
  fi
  local dir
  for dir in "${state_rel_dirs[@]}"; do
    reset_state_dir "$repo_root/$dir"
  done
}

self_test() {
  local tmp
  tmp=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT

  local failures=0
  note_failure() {
    echo "SELF-TEST FAIL: $1" >&2
    failures=$((failures + 1))
  }
  sha_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1 || true; }
  mode_of() { stat -c '%a' "$1" 2>/dev/null || echo MISSING; }

  local fixture_root="$tmp/repo"

  # Fixture 1 (the success direction): every instance's state directory
  # carries a stale generated config next to the durable identity, an
  # encryption key and executor state. The full main() path runs over
  # the fixture root -- this also pins the directory list above (a typo
  # there would leave a config behind and fail this fixture).
  local rel dir state identity_before encryption_before state_before identity_mode_before
  for rel in "${state_rel_dirs[@]}"; do
    state="$fixture_root/$rel"
    mkdir -p "$state/.openinfra-state"
    printf 'agent:\n  id: 4e47a287ebcf02d6a79861438a5fce8f98091408110c5f82b527285b377d864a\n  protocol_version: "1"\n' \
      > "$state/config.yaml"
    head -c 32 /dev/urandom > "$state/identity.key"
    head -c 64 /dev/urandom > "$state/encryption.key"
    printf 'executor state from the previous stack' > "$state/.openinfra-state/some-state"
    chmod 600 "$state/identity.key"
    identity_before+="$rel:$(sha_of "$state/identity.key") "
    encryption_before+="$rel:$(sha_of "$state/encryption.key") "
    state_before+="$rel:$(sha_of "$state/.openinfra-state/some-state") "
    identity_mode_before+="$rel:$(mode_of "$state/identity.key") "
  done

  main "$fixture_root"

  # Every stale generated config is gone ...
  for rel in "${state_rel_dirs[@]}"; do
    state="$fixture_root/$rel"
    [[ ! -e "$state/config.yaml" ]] || note_failure "$rel/config.yaml survived the reset"
  done
  # ... and NOTHING else moved: identity key, encryption key, executor
  # state, and the identity key's owner-only mode are byte-identical.
  local expected actual
  for expected in "identity:$identity_before" "encryption:$encryption_before" "state:$state_before" "mode:$identity_mode_before"; do
    local kind=${expected%%:*} entries=${expected#*:}
    local entry key value
    for entry in $entries; do
      key=${entry%%:*}
      value=${entry#*:}
      state="$fixture_root/$key"
      case $kind in
        identity) actual=$(sha_of "$state/identity.key") ;;
        encryption) actual=$(sha_of "$state/encryption.key") ;;
        state) actual=$(sha_of "$state/.openinfra-state/some-state") ;;
        mode) actual=$(mode_of "$state/identity.key") ;;
      esac
      [[ "$actual" == "$value" ]] || note_failure "$key $kind changed by the reset ($value -> $actual)"
    done
  done

  # Fixture 2 (the pathological shape): config.yaml symlinked at
  # identity.key. Removing the LINK must never reach the key.
  local sym_state="$fixture_root/deployments/local/agent-2"
  rm -f "$sym_state/identity.key"
  head -c 32 /dev/urandom > "$sym_state/identity.key"
  ln -s identity.key "$sym_state/config.yaml"
  local sym_before
  sym_before=$(sha_of "$sym_state/identity.key")
  reset_state_dir "$sym_state"
  [[ ! -L "$sym_state/config.yaml" && ! -e "$sym_state/config.yaml" ]] ||
    note_failure "the symlinked config.yaml survived the reset"
  [[ "$(sha_of "$sym_state/identity.key")" == "$sym_before" ]] ||
    note_failure "identity.key changed through the symlinked config"

  # Fixture 3 (independence + idempotence): a config WITHOUT an
  # identity key is still removed (the two are independent), and a
  # second run over an already-reset tree is a clean no-op -- as is a
  # state directory that never existed (a tree that never started that
  # Agent). Nothing is ever CREATED.
  local nokey_state="$fixture_root/deployments/local/agent-3"
  mkdir -p "$nokey_state"
  rm -f "$nokey_state/identity.key" "$nokey_state/encryption.key" "$nokey_state/.openinfra-state/some-state"
  printf 'agent:\n  id: stale\n' > "$nokey_state/config.yaml"
  reset_state_dir "$nokey_state"
  [[ ! -e "$nokey_state/config.yaml" ]] || note_failure "the config without an identity key survived"
  [[ ! -e "$nokey_state/identity.key" ]] || note_failure "the reset created an identity key"
  reset_state_dir "$nokey_state"
  reset_state_dir "$fixture_root/deployments/local/agent-4"
  [[ ! -e "$fixture_root/deployments/local/agent-4" ]] || note_failure "the reset created a never-started state directory"

  if ((failures > 0)); then
    echo "reset-generated-agent-config self-test: $failures failure(s) -- the contract is broken." >&2
    exit 1
  fi
  echo "reset-generated-agent-config self-test: every stale generated config removed; identity.key, encryption.key and the executor state byte-identical throughout; no-op paths clean."
}

if [[ "${1:-}" == "--self-test" ]]; then
  self_test
  exit 0
fi

main "$@"
