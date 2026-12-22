# Terraform provider for OpenInfra (`openinfra_workload`)

This provider lets a tenant schedule a workload on the OpenInfra chain from
Terraform (ADR-062). It talks to the chain directly and signs with the tenant's
own key. No Control Plane is in the path.

## Resource: `openinfra_workload`

| Argument | Required | Meaning |
|---|---|---|
| `wallet_path` | yes | Tenant wallet: an encrypted keystore, or a plaintext seed (warned about). |
| `chain` | yes | Chain RPC endpoint. Must be loopback (ADR-062 Stage A). |
| `mailboxes` | yes | Delivery locators the provider Agent reads the spec from. Up to 2. |
| `image` | yes | Container image. |
| `cpu_millicores`, `ram_mb`, `storage_gb` | yes | Resources to reserve. |
| `duration_blocks` | yes | Lease length in blocks. |
| `zone` | no | Zone the workload must run in. Empty means any zone. |

Computed: `id` (the workload id, a fresh UUID), `lease_id`, `spec_hash`.

Every argument forces replacement. There is no in-place update.

## Passphrase

The keystore passphrase is read from the environment variable
`OPENINFRA_KEYSTORE_PASSPHRASE`. It is never an argument, so it is never in
configuration, plan, or state. A test in the provider checks that the state
holds no passphrase.

## What happens

- **Create** derives the spec salt from the wallet key, the chain's genesis and
  the workload id (ADR-045 Amendment 4), seals the spec, submits it, and records
  `lease_id` and `spec_hash`. If delivery fails after the submit, the lease ids
  are still recorded, so `terraform destroy` can stop the lease.
- **Read** keeps the resource while its lease is created or active. If the
  lease has completed, expired or is disputed, the resource leaves state, and
  the next apply creates a new workload (drift). **That spends money again:**
  a new lease is a new payment for the same duration. To avoid it, keep the
  lease running by setting `duration_blocks` long enough for the job, and
  check `lease_id` in the plan before you apply after a long pause.
- **Delete** asks the chain to complete the lease. If the lease has already
  ended, it does nothing and warns.
- **Import** is not supported. The spec (image, mailboxes, wallet) is not on
  chain, so an import could not fill the arguments. Destroy and create instead.

## Example

See `examples/workload/main.tf`. Run it against the loopback dev stack:

```sh
export OPENINFRA_KEYSTORE_PASSPHRASE='...'
cd examples/workload
terraform apply
terraform destroy
```

## Checks

- `go test ./...` in this directory (schema guards, derived salt, lease states).
- `e2e/run.sh` runs create, a state check and destroy against the dev stack.
  It needs `OPENINFRA_E2E_WALLET`, `OPENINFRA_KEYSTORE_PASSPHRASE` and
  `OPENINFRA_E2E_MAILBOX`, and it should run in a throwaway container.
