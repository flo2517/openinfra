# Public testnet, Docker layout (issue #340)

This directory holds the Compose layout for a public multi-operator testnet: one
boot node, three authorities and a faucet. The control plane and its databases are in
`control-plane.yml`, an overlay (see "Control plane and data tier" below). It is **not launched by the repository**. Starting
it is a separate step that needs the project owner's go-ahead.

Nothing in this directory carries secrets. Keys and the raw chain spec go under
`material/`, which `.gitignore` excludes.

## Steps

0. Create the faucet's own Ed25519 account, which holds the reserve:
   ```bash
   scripts/make-material.sh   # first: it refuses a material/ that is not empty
   cat material/faucet/signer-public.hex
   ```
   Put the printed hex in `material/allocation.txt` as `<hex> 1000000`, and set
   `OPENINFRA_PUBLIC_TESTNET_ALLOCATION_FILE` and `OPENINFRA_PUBLIC_TESTNET_ALLOCATION_CAP=1000000`
   when you export the spec in step 2.

   Choose the account that receives the protocol fees and set it as
   `OPENINFRA_PUBLIC_TESTNET_TREASURY=<32-byte hex>`. It must be in
   `material/allocation.txt` too, with at least 1 unit (raise the cap to match).
   Without it the export is refused, because no escrow could be settled.
1. Write one authority per line into `material/authorities.txt`:
   `<aura sr25519 public key hex> <grandpa ed25519 public key hex>`, 32 bytes each.
   Lines starting with `#` are ignored.
   Write the accounts admitted to governance at genesis into
   `material/governance-members.txt`, one 32-byte account in hex per line, at
   six, each with a backed-up copy of its key (ADR-049 Amendment 4; the chain
   spec only refuses fewer than three). Choose operators you can reach: with no
   sudo key, only two thirds of them can admit anyone else. Six members tolerate
   two lost keys or suspensions.
2. Build the node and export the raw spec:
   ```bash
   cd blockchain
   OPENINFRA_PUBLIC_TESTNET_AUTHORITIES_FILE=../deployments/testnet/material/authorities.txt \
   OPENINFRA_PUBLIC_TESTNET_GOVERNANCE_MEMBERS_FILE=../deployments/testnet/material/governance-members.txt \
   OPENINFRA_PUBLIC_TESTNET_ALLOCATION_FILE=../deployments/testnet/material/allocation.txt \
   OPENINFRA_PUBLIC_TESTNET_ALLOCATION_CAP=1000001 \
   OPENINFRA_PUBLIC_TESTNET_TREASURY=<32-byte hex> \
     cargo run -p openinfra-node -- export-chain-spec --chain public-testnet --raw \
     | ../deployments/testnet/mark-new-chain.py \
     > ../deployments/testnet/material/chain-spec.json
   ```
   `mark-new-chain.py` puts a random value in the genesis state, so each export is a chain of its own with its
   own genesis hash. To reset the testnet, export a new spec. Never restart one from the old file: signed
   messages and the Agents' records of the old chain would still fit the new one.
   Add the network's mailbox list to the spec, at least two mailboxes of different
   operators, as described in "The published mailbox list" of
   `docs/provider-agent/endpoint-records.md`. Without it, each operator has to
   configure the mailboxes, and a provider that picks others than the validators
   is scored zero.
   Publish the spec's hash and the list's hash so operators can check them before
   they join.
3. The node keys are already there. Create each authority's keystore under
   `material/authority-N/keystore`. It needs the authority's aura and grandpa keys, inserted
   with `openinfra-node key insert` (`--key-type aura` and `--key-type gran`).
4. Start the boot node first, then read its peer id from its log. On a single
   VM the authorities reach the boot node by its service name, so set:
   ```bash
   cd deployments/testnet
   OPENINFRA_TESTNET_BOOTNODE=/dns4/bootnode/tcp/30333/p2p/<peer id> \
     docker compose up -d --build --wait
   ```
   Keep the peer port unpublished for this first level. A multiaddr with a
   public `/ip4/<host>` address is for level (b), when other operators join.

## Notes

- The chain spec has no sudo key and no implicit genesis balance: only what the
  allocation file lists.
- Each governance member also registers as a Network Validator once the chain
  runs, which needs a funded account.
- The boot node publishes no peer port: nothing on the host listens on 30333. Its
  JSON-RPC (9944) is on loopback only. Authorities expose no port.
  (Before this change the peer port was published on every address, and Docker
  bypasses the host firewall for published ports.)
- The faucet serves a page on http://127.0.0.1:8090 and grants 1 000 per address per UTC
  day, with 100 000 per day in total. Its account is the genesis allocation below.
  It answers once the transfer is finalized, one transfer at a time. A 504 answer means the
  transfer could not be confirmed: check the balance, since the quota stays charged.
- The existing `deployments/local/blockchain-testnet/` stack uses dev seeds and is
  for local use only. Do not reuse its keys here.

## Control plane and data tier

`control-plane.yml` adds the Control Plane, PostgreSQL and Redis, and IPFS with `--profile ipfs`. Run it with the
base file, and keep its secrets in `deployments/testnet/.env` and `material/control-plane/`
(both git-ignored; `.env.example` lists the variables):

```bash
docker compose -f docker-compose.yml -f control-plane.yml up -d --build --wait
```

- `data` is an internal network: PostgreSQL, Redis and IPFS are on it and nothing else
  is. It has no route out and nothing on it is published to the host. Only the Control
  Plane joins it (and `testnet`, to reach the boot node's RPC).
- Published on loopback only: the Control Plane's gRPC (50051) and the faucet and RPC as above.
  The dashboard (HTTP) stays on loopback inside its container, without a published port,
  so a plain SSH tunnel does not reach it. To read it from your own browser, on the VM
  (install `socat` first; `nc` comes from the Redis image that already runs there):

  ```bash
  # on the VM, in a terminal of its own (or with nohup), the forwarder:
  socat TCP-LISTEN:18080,bind=127.0.0.1,fork,reuseaddr \
    "EXEC:'docker run --rm -i --pull never --user 65534 --cap-drop ALL --read-only --security-opt no-new-privileges --network container:openinfra-public-testnet-control-plane-1 --entrypoint nc redis:8.2.1-alpine3.22@sha256:987c376c727652f99625c7d205a1cba3cb2c53b92b0b62aade2bd48ee1593232 127.0.0.1 8080'"
  # on your laptop, the tunnel:
  ssh -L 8080:127.0.0.1:18080 <operator>@<vm>
  # then open http://127.0.0.1:8080/dashboard/ on the laptop
  ```

  The forwarder runs in the Control Plane container's network namespace, so the dashboard
  stays on that container's loopback. Stop it with `pkill -f 'TCP-LISTEN:18080'`.
  Never publish its port.
- Redis requires a password; the Control Plane refuses an unauthenticated Redis off loopback.
- The full plan (keys, backups, updates, removal) is `docs/testnet/install-plan.md`.
