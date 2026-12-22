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
#
# Run in a throwaway container with terraform installed. Nothing is installed
# on the host.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
provider_dir="$(cd "$here/.." && pwd)"

: "${OPENINFRA_E2E_WALLET:?set OPENINFRA_E2E_WALLET to the tenant wallet path}"
: "${OPENINFRA_KEYSTORE_PASSPHRASE:?set OPENINFRA_KEYSTORE_PASSPHRASE (read from the environment, never from state)}"
: "${OPENINFRA_E2E_MAILBOX:?set OPENINFRA_E2E_MAILBOX to a delivery locator}"
chain="${OPENINFRA_E2E_CHAIN:-http://127.0.0.1:9944/}"
# alpine:3.20, pinned by digest (Amazon public registry copy of the official image)
image="${OPENINFRA_E2E_IMAGE:-public.ecr.aws/docker/library/alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc}"

command -v terraform >/dev/null || { echo "terraform is not on PATH" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

bin="$work/bin"
mkdir -p "$bin"
(cd "$provider_dir" && go build -buildvcs=false -o "$bin/terraform-provider-openinfra" .)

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
  zone             = "dev"
}
TF

cd "$work"
terraform apply -auto-approve -input=false -no-color
state_file="$work/terraform.tfstate"
if [ ! -s "$state_file" ]; then
  echo "E2E FAIL: no state file was written" >&2
  exit 1
fi

# ADR-062 §7: the state holds no wallet key, passphrase or spec salt. The
# passphrase is checked by value; the state must not contain it.
# The passphrase goes through a file, not a grep argument, so it never shows in
# the process list. An empty passphrase is refused above.
printf '%s' "$OPENINFRA_KEYSTORE_PASSPHRASE" > "$work/passphrase"
if grep -q -F -f "$work/passphrase" "$state_file"; then
  echo "E2E FAIL: the keystore passphrase is in the Terraform state" >&2
  exit 1
fi
echo "state check: passphrase not present in state"

terraform destroy -auto-approve -input=false -no-color
echo "E2E PASS: create, state check and destroy of openinfra_workload"
