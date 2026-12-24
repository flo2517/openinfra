# Public testnet, Docker layout (issue #340)

This directory holds the Compose layout for a public multi-operator testnet: one
boot node and three authorities. It is **not launched by the repository**. Starting
it is a separate step that needs the project owner's go-ahead.

Nothing in this directory carries secrets. Keys and the raw chain spec go under
`material/`, which `.gitignore` excludes.

## Steps

0. Create the faucet's own Ed25519 account, which holds the reserve:
   ```bash
   mkdir -p material/faucet
   openssl genpkey -algorithm ed25519 -out material/faucet/signer.pem
   openssl pkey -in material/faucet/signer.pem -pubout -outform DER | tail -c 32 | xxd -p -c 64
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
3. Create the boot node key and each authority's node key and keystore under
   `material/`. The keystore needs the authority's aura and grandpa keys, inserted
   with `openinfra-node key insert` (`--key-type aura` and `--key-type gran`).
4. Start the boot node first, then read its multiaddr from its log. Set it as
   `OPENINFRA_TESTNET_BOOTNODE` and start the authorities:
   ```bash
   cd deployments/testnet
   OPENINFRA_TESTNET_BOOTNODE=/ip4/<host>/tcp/30333/p2p/<peer id> \
     docker compose up -d --build --wait
   ```

## Notes

- The chain spec has no sudo key and no implicit genesis balance: only what the
  allocation file lists.
- Each governance member also registers as a Network Validator once the chain
  runs, which needs a funded account.
- The boot node publishes its peer port (30333) and JSON-RPC (9944), both on the host.
  The RPC is on loopback only. Authorities expose no port.
- The faucet serves a page on http://127.0.0.1:8090 and grants 1 000 per address per UTC
  day, with 100 000 per day in total. Its account is the genesis allocation below.
  It answers once the transfer is finalized, one transfer at a time. A 504 answer means the
  transfer could not be confirmed: check the balance, since the quota stays charged.
- The existing `deployments/local/blockchain-testnet/` stack uses dev seeds and is
  for local use only. Do not reuse its keys here.
