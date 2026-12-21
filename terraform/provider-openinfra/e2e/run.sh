#!/usr/bin/env bash
# Self-contained E2E for the Terraform apply path (ADR-062 Stage E) against the
# dev stack. The host needs only bash and Docker. Go and Terraform run in
# containers pinned by digest; nothing is installed on the host.
#
# Steps: build the tools, start the mailbox (suite 70's delivery channel),
# create a throwaway wallet, fund its account on the dev chain, apply one
# openinfra_workload, check that the state holds no passphrase, destroy, then
# delete the wallet and stop the mailbox.
#
# Environment (optional):
#   OPENINFRA_E2E_CHAIN   chain RPC, loopback only (default http://127.0.0.1:9944/)
#   OPENINFRA_E2E_MAILBOX mailbox listen address (default 127.0.0.1:28081)
set -euo pipefail

# Both digests are pinned. The golang digest is the one the repo's Dockerfiles
# already use; the Terraform digest is hashicorp/terraform:1.9.8.
GO_IMAGE="docker.io/library/golang@sha256:d1bc0f00c05a24cd683dedbfc646002be4721ad993f09ea3f3188e55c2bfe319"
TF_IMAGE="docker.io/hashicorp/terraform@sha256:18f9986038bbaf02cf49db9c09261c778161c51dcc7fb7e355ae8938459428cd"

chain="${OPENINFRA_E2E_CHAIN:-http://127.0.0.1:9944/}"
mailbox_addr="${OPENINFRA_E2E_MAILBOX:-127.0.0.1:28081}"
case "$chain" in
  http://127.0.0.1:*|http://localhost:*|http://\[::1\]:*) ;;
  *) echo "E2E refused: the chain must be loopback (ADR-062 Stage A), got $chain" >&2; exit 2 ;;
esac

command -v docker >/dev/null || { echo "docker is required on the host" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "the Docker daemon is not reachable" >&2; exit 1; }

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
run_id="ofe2e-$(date +%s)-$RANDOM"
work="$(mktemp -d)"
bin="$work/bin"; mkdir -p "$bin"
wallet_dir="$work/wallet"; mkdir -p "$wallet_dir"
tf_dir="$work/tf"; mkdir -p "$tf_dir"

cleanup() {
  docker rm -f "$run_id-mailbox" >/dev/null 2>&1 || true
  docker run --rm -v "$work:/w" --entrypoint sh "$GO_IMAGE" -c 'rm -rf /w/wallet /w/tf' >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

passphrase="$(head -c 24 /dev/urandom | base64 | tr -d '\n=/+')"
export OPENINFRA_KEYSTORE_PASSPHRASE="$passphrase"

# 1. Build the tools in the pinned Go image: tenantctl, mailbox and the provider.
docker run --rm --network host -v "$repo_root:/src:ro" -v "$bin:/out" \
  -w /src/control-plane "$GO_IMAGE" \
  sh -c 'go build -o /out/tenantctl ./cmd/tenantctl && go build -o /out/mailbox ./cmd/mailbox'
docker run --rm --network host -v "$repo_root:/src:ro" -v "$bin:/out" \
  -w /src/terraform/provider-openinfra "$GO_IMAGE" \
  go build -o /out/terraform-provider-openinfra .

# 2. The mailbox, as a detached container on the host network (suite 70's channel).
docker run -d --name "$run_id-mailbox" --network host -v "$bin:/bin-ro:ro" "$GO_IMAGE" \
  /bin-ro/mailbox --chain "$chain" --listen "$mailbox_addr" --max-leases 64 --sweep-secs 10 >/dev/null
mailbox_url="http://$mailbox_addr"
ready=0
for _ in $(seq 1 30); do
  code="$(docker run --rm --network host "$GO_IMAGE" sh -c "wget -q -S -O /dev/null http://$mailbox_addr/envelopes/1 2>&1 | head -1 | awk '{print \$2}'" || true)"
  if [ "$code" = "404" ] || [ "$code" = "400" ]; then ready=1; break; fi
  sleep 2
done
[ "$ready" = "1" ] || { echo "E2E FAIL: the mailbox never answered" >&2; exit 1; }

# 3. A throwaway wallet: a new keystore, passphrase from stdin (never argv).
wallet="$wallet_dir/tenant.keystore"
printf '%s\n%s\n' "$passphrase" "$passphrase" | docker run --rm -i -v "$bin:/bin-ro:ro" -v "$wallet_dir:/wallet" \
  "$GO_IMAGE" sh -c '/bin-ro/tenantctl keystore new --out /wallet/tenant.keystore' >/dev/null
account="$(printf '%s\n' "$passphrase" | docker run --rm -i -v "$bin:/bin-ro:ro" -v "$wallet_dir:/wallet:ro" \
  "$GO_IMAGE" /bin-ro/tenantctl account --wallet /wallet/tenant.keystore)"
[ "${#account}" = "64" ] || { echo "E2E FAIL: the account is not 64 hex characters" >&2; exit 1; }

# 4. Fund the account on the dev chain (dev-only script; refuses non-dev chains).
# The funder key is the dev stack's own key, generated under deployments/local/
# (gitignored, so it is read from this checkout and never copied). The script
# refuses any chain that is not a dev spec, and the chain is loopback above.
docker run --rm --network host -v "$repo_root:/src:ro" -e GO=go -e SUBSTRATE_RPC_URL="$chain" \
  "$GO_IMAGE" bash /src/deployments/scripts/fund-dev-providers.sh "$account:e2e-terraform" \
  || { echo "E2E FAIL: funding the throwaway account failed" >&2; exit 1; }

# 5. Terraform with the provider built in step 1 (dev_overrides, no registry).
cat > "$tf_dir/terraformrc" <<'RC'
provider_installation {
  dev_overrides {
    "registry.terraform.io/openinfra/openinfra" = "/plugins"
  }
  direct {}
}
RC
cat > "$tf_dir/main.tf" <<TF
terraform {
  required_providers {
    openinfra = { source = "registry.terraform.io/openinfra/openinfra" }
  }
}
provider "openinfra" {}
resource "openinfra_workload" "e2e" {
  wallet_path      = "/wallet/tenant.keystore"
  chain            = "$chain"
  mailboxes        = ["$mailbox_url"]
  image            = "docker.io/library/alpine:3.20"
  cpu_millicores   = 250
  ram_mb           = 128
  storage_gb       = 1
  duration_blocks  = 600
  zone             = "dev"
}
TF
tf() {
  docker run --rm --network host -e TF_CLI_CONFIG_FILE=/tf/terraformrc -e TF_IN_AUTOMATION=1 \
    -e OPENINFRA_KEYSTORE_PASSPHRASE="$passphrase" \
    -v "$bin:/plugins:ro" -v "$tf_dir:/tf" -v "$wallet_dir:/wallet:ro" -w /tf \
    --entrypoint terraform "$TF_IMAGE" "$@"
}
tf plan -input=false -no-color > "$work/plan.log" 2>&1
tf apply -auto-approve -input=false -no-color > "$work/apply.log" 2>&1
cat "$work/apply.log"

# 6. Canary scan (ADR-062 §7): the passphrase must not appear in the plan, the
#    apply log, or the state. Checked from a file so it never reaches an argument
#    list. The seed is not on this host in plain form, so the passphrase is the
#    planted canary; the seed and salt are covered by the unit canary tests.
printf '%s' "$passphrase" > "$work/passphrase"
for artifact in "$work/plan.log" "$work/apply.log" "$tf_dir/terraform.tfstate"; do
  if grep -q -F -f "$work/passphrase" "$artifact"; then
    echo "E2E FAIL: the keystore passphrase is in ${artifact#$work/}" >&2
    exit 1
  fi
done
echo "canary scan: passphrase absent from plan, apply log and state"

tf destroy -auto-approve -input=false -no-color > "$work/destroy.log" 2>&1
if grep -q -F -f "$work/passphrase" "$work/destroy.log"; then
  echo "E2E FAIL: the keystore passphrase is in the destroy log" >&2
  exit 1
fi
echo "E2E PASS: create, state check and destroy of openinfra_workload"
