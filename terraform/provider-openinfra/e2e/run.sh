#!/usr/bin/env bash
# E2E for the Terraform apply path (ADR-062 Stage E) against the local dev stack.
#
# Builds the provider, points Terraform at it with dev_overrides (no init or
# registry download), then runs create, a state check, and destroy on one
# openinfra_workload. The chain endpoint must be loopback (ADR-062 Stage A).
#
# Required environment:
#   OPENINFRA_E2E_WALLET         path to a tenant keystore or plaintext seed
#   OPENINFRA_KEYSTORE_PASSPHRASE  passphrase of that keystore (never written to state)
#   OPENINFRA_E2E_MAILBOX        a delivery locator the dev Agent can read
# Optional:
#   OPENINFRA_E2E_CHAIN          default http://127.0.0.1:9944/
#   OPENINFRA_E2E_IMAGE          default the dev stack's test image
#   OPENINFRA_E2E_ZONE           zone constraint; empty (default) sends none
#   OPENINFRA_E2E_LEASE_FILE     if set, the lease id read from state is written here
#   OPENINFRA_E2E_BEFORE_DESTROY if set, a script run with the lease id before destroy
#
# Terraform and Go run in pinned Docker images (ADR-062 Stage E); the host needs
# only docker. Nothing is installed on the host.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
provider_dir="$(cd "$here/.." && pwd)"

: "${OPENINFRA_E2E_WALLET:?set OPENINFRA_E2E_WALLET to the tenant wallet path}"
: "${OPENINFRA_KEYSTORE_PASSPHRASE:?set OPENINFRA_KEYSTORE_PASSPHRASE (read from the environment, never from state)}"
: "${OPENINFRA_E2E_MAILBOX:?set OPENINFRA_E2E_MAILBOX to a delivery locator}"
chain="${OPENINFRA_E2E_CHAIN:-http://127.0.0.1:9944/}"
# alpine:3.20, pinned by digest (Amazon public registry copy of the official image)
image="${OPENINFRA_E2E_IMAGE:-public.ecr.aws/docker/library/alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc}"
# Both digests are pinned. The golang digest is the one the repo's Dockerfiles use;
# the Terraform digest is hashicorp/terraform:1.9.8.
GO_IMAGE="docker.io/library/golang@sha256:d1bc0f00c05a24cd683dedbfc646002be4721ad993f09ea3f3188e55c2bfe319"
TF_IMAGE="docker.io/hashicorp/terraform@sha256:18f9986038bbaf02cf49db9c09261c778161c51dcc7fb7e355ae8938459428cd"

command -v docker >/dev/null || { echo "docker is required on the host" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "the Docker daemon is not reachable" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

bin="$work/bin"
mkdir -p "$bin"
repo_root="$(cd "$provider_dir/../.." && pwd)"
docker run --rm --network host --user "$(id -u):$(id -g)" -e GOPATH=/tmp/gopath -e GOCACHE=/tmp/gocache \
  -v "$repo_root:/src:ro" -v "$bin:/out" -w /src/terraform/provider-openinfra "$GO_IMAGE" \
  sh -c 'CGO_ENABLED=0 go build -buildvcs=false -o /out/terraform-provider-openinfra .'

cat > "$work/terraformrc" <<RC
provider_installation {
  dev_overrides {
    "registry.terraform.io/openinfra/openinfra" = "$bin"
  }
  direct {}
}
RC
export TF_CLI_CONFIG_FILE="$work/terraformrc"
export TF_IN_AUTOMATION=1

# Terraform runs in its pinned image, with the work directory, the provider and the wallet's
# directory mounted at their own paths, so the paths in the config and the state are unchanged.
# The passphrase is passed by name, so its value never appears on a command line.
wallet_dir="$(cd "$(dirname "$OPENINFRA_E2E_WALLET")" && pwd)"
tf() {
  docker run --rm --network host --user "$(id -u):$(id -g)" \
    -v "$work:$work" -v "$bin:$bin:ro" -v "$wallet_dir:$wallet_dir:ro" -w "$work" \
    -e TF_CLI_CONFIG_FILE -e TF_IN_AUTOMATION -e OPENINFRA_KEYSTORE_PASSPHRASE \
    "$TF_IMAGE" "$@"
}

zone="${OPENINFRA_E2E_ZONE:-}"
zone_line=""
if [ -n "$zone" ]; then
  zone_line="  zone             = \"$zone\""
  echo "terraform e2e: required zone $zone (sent in the workload's zone field)" >&2
fi

cat > "$work/main.tf" <<TF
terraform {
  required_providers {
    openinfra = {
      source = "registry.terraform.io/openinfra/openinfra"
    }
  }
}

provider "openinfra" {}

resource "openinfra_workload" "e2e" {
  wallet_path      = "$OPENINFRA_E2E_WALLET"
  chain            = "$chain"
  mailboxes        = ["$OPENINFRA_E2E_MAILBOX"]
  image            = "$image"
  cpu_millicores   = 250
  ram_mb           = 128
  storage_gb       = 1
  duration_blocks  = 600
$zone_line
}
TF

cd "$work"
# The passphrase goes through a file, not a grep argument, so it never shows in
# the process list. An empty passphrase is refused above.
printf '%s' "$OPENINFRA_KEYSTORE_PASSPHRASE" > "$work/passphrase"

# The passphrase must be absent from every log the run writes, as well as from the state.
refuse_if_passphrase_in() {
  if grep -q -F -f "$work/passphrase" "$1"; then
    echo "E2E FAIL: the keystore passphrase is in ${1#"$work"/}" >&2
    exit 1
  fi
}

# The apply output is kept in a log, and shown as it runs. pipefail keeps a failed apply a failure.
tf apply -auto-approve -input=false -no-color 2>&1 | tee "$work/apply.log"
refuse_if_passphrase_in "$work/apply.log"
state_file="$work/terraform.tfstate"
if [ ! -s "$state_file" ]; then
  echo "E2E FAIL: no state file was written" >&2
  exit 1
fi

# ADR-062 §7: the state holds no wallet key, passphrase or spec salt. The
# passphrase is checked by value; the state must not contain it.
refuse_if_passphrase_in "$state_file"
echo "state check: passphrase not present in state"

# Read back: the lease id must be in state, and a plan right after the apply
# must show no change (exit 0; 2 means the plan wants a change).
lease_id="$(tf state show -no-color openinfra_workload.e2e | awk '$1 == "lease_id" { print $3 }')"
if [[ ! "$lease_id" =~ ^[1-9][0-9]*$ ]]; then
  echo "E2E FAIL: the state holds no lease id (got '$lease_id')" >&2
  exit 1
fi
echo "read-back: lease $lease_id in state"
if [ -n "${OPENINFRA_E2E_LEASE_FILE:-}" ]; then
  printf '%s\n' "$lease_id" > "$OPENINFRA_E2E_LEASE_FILE"
fi
plan_code=0
tf plan -detailed-exitcode -input=false -no-color >"$work/plan.log" 2>&1 || plan_code=$?
if [ "$plan_code" -ne 0 ]; then
  cat "$work/plan.log" >&2
  echo "E2E FAIL: a plan after the apply shows a change (exit $plan_code)" >&2
  exit 1
fi
refuse_if_passphrase_in "$work/plan.log"
echo "plan after apply: no change"

# Optional hook between apply and destroy: a script given the lease id. The suite uses it
# to wait until the lease is Active and the container is running, as a user would see it.
if [ -n "${OPENINFRA_E2E_BEFORE_DESTROY:-}" ]; then
  "$OPENINFRA_E2E_BEFORE_DESTROY" "$lease_id" || { echo "E2E FAIL: the wait before destroy failed for lease $lease_id" >&2; exit 1; }
fi
tf destroy -auto-approve -input=false -no-color 2>&1 | tee "$work/destroy.log"
refuse_if_passphrase_in "$work/destroy.log"
echo "canary scan: passphrase absent from plan, apply and destroy logs"
echo "E2E PASS: create, read-back, no-change plan and destroy of openinfra_workload"
