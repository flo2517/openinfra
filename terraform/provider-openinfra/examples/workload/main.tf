# One workload on the OpenInfra chain. Run with the passphrase in the
# environment, never in this file:
#   export OPENINFRA_KEYSTORE_PASSPHRASE='...'
#   terraform apply
terraform {
  required_providers {
    openinfra = {
      source = "registry.terraform.io/openinfra/openinfra"
    }
  }
}

provider "openinfra" {}

resource "openinfra_workload" "api" {
  wallet_path     = "~/.openinfra/tenant.wallet"
  chain           = "http://127.0.0.1:9944/"
  mailboxes       = ["mailbox-locator-1"]
  # nginx:1.27, pinned by digest (Amazon public registry copy of the official image)
  image           = "public.ecr.aws/docker/library/nginx@sha256:6784fb0834aa7dbbe12e3d7471e69c290df3e6ba810dc38b34ae33d3c1c05f7d"
  cpu_millicores  = 500
  ram_mb          = 256
  storage_gb      = 1
  duration_blocks = 1200
  zone            = "eu-dev"
}

output "lease_id" {
  value = openinfra_workload.api.lease_id
}
