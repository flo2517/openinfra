#!/usr/bin/env bash
# Suite 95: the Agent's own signed attestations for one deploy and one stop
# (ADR-039 Amendment 1, issue #339). UNRUN: written in a sandbox with no
# Docker and no running stack, so nothing here has been executed. It must
# run on a full `make dev-up` stack, once the Agent-side work (#433, #438,
# #478 and the #515 Control Plane side) is merged. Run it as part of a batch.
#
# Checks, in order:
#   1. A verify-mode Agent joins and starts with a chain source, so its
#      emitter has a verifier to anchor to (chain_mode off would attest nothing).
#   2. A workload lands on that Agent, reaches RUNNING, then STOPPED.
#   3. The Control Plane holds two PROVIDER_ATTESTED entries for that
#      workload, RUNNING then STOPPED, linked, signed by the Agent's key.
#   4. The offline verifier (control-plane/cmd/attestationverify) accepts the
#      exported chain against the provider's registered public key.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# Polls one SQL scalar until it equals <expected> (psql_exec is a shell
# function, so wait_until's child bash cannot call it directly).
poll_sql() {
  local timeout="$1" expected="$2" sql="$3" deadline
  deadline=$((SECONDS + timeout))
  while (( SECONDS < deadline )); do
    if [[ "$(psql_exec "$sql" | tr -d '[:space:]')" == "$expected" ]]; then
      return 0
    fi
    sleep 2
  done
  return 1
}

# --- the chain spec and a verify-mode Agent (as suite 60 does) ------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export failed"

agent_dir="$(mktemp -d)"
provider_id="$(start_chain_verify_agent "$agent_dir" 50195 "$chain_spec_path" "$agent_dir/agent.pid")" \
  || fail "verify-mode agent did not join and start"
[[ "$provider_id" =~ ^[0-9a-f]{64}$ ]] || fail "agent did not report a valid provider_id"
log "verify-mode agent $provider_id started"

# --- a tenant and a workload (the same steps as suite 00) -----------------
create_user_output="$("$E2E_BIN_DIR/controlplane-admin" create-user "e2e-attestation")"
user_id="$(sed -n 's/^user_id: //p' <<<"$create_user_output")"
api_key="$(sed -n 's/^api_key: //p' <<<"$create_user_output" | awk '{print $1}')"
[[ "$user_id" =~ ^[0-9a-f-]{36}$ ]] || fail "create-user did not return a user_id"
register_cleanup "psql_exec \"DELETE FROM api_keys WHERE user_id='$user_id'; DELETE FROM users WHERE user_id='$user_id';\" >/dev/null 2>&1 || true"

image="registry.k8s.io/pause:3.9"
docker pull -q "$image" >/dev/null
image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$image")"

submit_output="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" submit "$image_ref" 0.1 64 0 300)"
workload_id="$(sed -n 's/^workload_id: //p' <<<"$submit_output")"
[[ "$workload_id" =~ ^[0-9a-f-]{36}$ ]] || fail "submit did not return a workload_id"

# The attestations are only meaningful for a workload this Agent runs.
poll_sql 180 RUNNING "SELECT state FROM workloads WHERE workload_id='$workload_id' AND provider_id='$provider_id';" \
  || fail "workload $workload_id did not run on $provider_id"

OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" stop "$workload_id" >/dev/null
poll_sql 120 STOPPED "SELECT state FROM workloads WHERE workload_id='$workload_id';" \
  || fail "workload $workload_id never reached STOPPED"

# --- the Control Plane holds RUNNING then STOPPED on the Agent's chain ----
subject_prefix="$provider_id:$workload_id"
poll_sql 60 2 "SELECT count(*) FROM event_log WHERE subject_type='PROVIDER_ATTESTED' AND subject_id=convert_to('$subject_prefix','UTF8');" \
  || fail "the Agent did not attest both RUNNING and STOPPED for $workload_id"
event_types="$(psql_exec "SELECT string_agg(event_type, ',' ORDER BY sequence) FROM event_log WHERE subject_type='PROVIDER_ATTESTED' AND subject_id=convert_to('$subject_prefix','UTF8');" | tr -d '[:space:]')"
[[ "$event_types" == "RUNNING,STOPPED" ]] || fail "attestations are '$event_types', want RUNNING,STOPPED"
log "attested RUNNING then STOPPED for $workload_id"

# --- the offline verifier, on an export the tenant could take themselves --
b64() { printf 'replace(encode(%s, %s), chr(10), %s)' "$1" "'base64'" "''"; }
export_json="$test_dir/attestations.json"
psql_exec "SELECT coalesce(json_agg(json_build_object(
  'event_id', encode(event_id, 'hex'),
  'event_type', event_type,
  'payload', $(b64 payload),
  'subject_type', subject_type,
  'subject_id', $(b64 subject_id),
  'sequence', sequence::text,
  'prev_event_hash', $(b64 prev_event_hash),
  'payload_hash', $(b64 payload_hash),
  'chain_anchor', json_build_object('lease_id', chain_anchor_lease_id::text, 'block_hash', $(b64 chain_anchor_block_hash)),
  'signer_public_key', $(b64 signer_public_key),
  'signature_bytes', $(b64 signature)
) ORDER BY sequence), '[]'::json) FROM event_log WHERE subject_type='PROVIDER_ATTESTED' AND subject_id=convert_to('$subject_prefix','UTF8');" > "$export_json"
pinned_key="$(psql_exec "SELECT encode(public_key, 'hex') FROM providers WHERE provider_id='$provider_id';" | tr -d '[:space:]')"
[[ "$pinned_key" =~ ^[0-9a-f]{64}$ ]] || fail "could not read the provider's registered public key"

verify_output="$(cd "$repo_root/control-plane" && go run ./cmd/attestationverify -file "$export_json" -provider-id "$provider_id" -provider-key "$pinned_key")" \
  || fail "the offline verifier refused the Agent's chain"
grep -q "2 entries" <<<"$verify_output" || fail "the verifier did not report both entries: $verify_output"
log "offline verifier accepted the chain"
log "Provider attestation passed for $provider_id / $workload_id"
