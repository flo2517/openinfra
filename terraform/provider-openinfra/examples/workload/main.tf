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
  image           = "docker.io/library/nginx:1.27"
  cpu_millicores  = 500
  ram_mb          = 256
  storage_gb      = 1
  duration_blocks = 1200
  zone            = "eu-dev"
}

output "lease_id" {
  value = openinfra_workload.api.lease_id
}
