# A service with several replicas: one lease per replica (ADR-062 §7, Q7).
# Each openinfra_workload instance mints its own workload id, so every replica
# has its own spec, salt and lease. Run with the passphrase in the environment,
# never in this file:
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

variable "replicas" {
  type    = number
  default = 3
}

resource "openinfra_workload" "api" {
  count           = var.replicas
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

output "lease_ids" {
  value = openinfra_workload.api[*].lease_id
}
