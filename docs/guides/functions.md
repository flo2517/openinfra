# Running a function

A function is one image, run under one reserved lease. A tenant deploys it, calls it, reads its
logs and deletes it with `tenantctl function`. Functions are off by default on a provider Agent:
the provider turns them on (`functions.enabled`, with `tenant_callers.enabled` and the tenant
listener), and an Agent without them refuses every function call.

## 1. Build and pin the image

A function's image must be pinned by digest. A tag is refused, because a tag can move after the
spec is signed.

    docker build -t my-fn:local .
    docker inspect --format '{{index .RepoDigests 0}}' my-fn:local   # name@sha256:<64 hex>

Keep the `name@sha256:<hex>` reference: it is the `--function-image` value below.

## 2. Publish the image's layers

The Agent serves an image only from layers the tenant has published, and checks each one
(ADR-077). The layers are published with `tenantctl images push-layers`, which needs the layers
as a directory and the image's index and root files:

    tenantctl images push-layers --layers <dir> --index <file> --root <file> --key <file> \
      --chain <rpc> --nodes <account>@<host>:<port> --out <list.json>

Publishing the image's part to the provider's mailbox (`publish-part`) is not on main yet, so a
function cannot be called end to end from main until it lands. This step is listed so that it is
not forgotten.

## 3. Deploy

    tenantctl function deploy --wallet <seed> --chain <rpc> --mailboxes <url> \
      --function-image <name@sha256:hex> --function-memory-mb 128 \
      --cpu-millicores 500 --ram-mb 512 --storage-gb 1 --duration-blocks 20000

The lease must cover every slot the function may run at once: four invocations, so `--ram-mb`
is at least four times `--function-memory-mb` (here 4 x 128 = 512). A smaller value is refused
before anything is sent. The memory of a function is at most 512 MB.

`deploy` prints the lease id. Keep it for the calls.

## 4. Call

    tenantctl function call --wallet <seed> --agent <host:port> --agent-key-hex <hex> \
      --genesis-hex <hex> --provider-hex <hex> --lease-id <n> --input "hello"

The Agent's key and account are the provider's: `agent-cli account` prints the account, and the
provider gives you its pinned key. Only the lease's own tenant can call it; anyone else gets the
same generic refusal.

## 5. Logs and delete

    tenantctl function logs ...      # the flags of `tenantctl logs`
    tenantctl function delete --wallet <seed> --chain <rpc> --lease-id <n>

`delete` stops the lease, and the provider removes the function with it.

## 6. Known limits

- A function is not stopped when its escrow runs out. The lease keeps running until its end
  block, as with any other lease, so top up the escrow before it ends.
- A dispute releases the function's layers before the lease's end block, not at it.
- A function is refused for good only when its image never arrives; a late image is waited for.
