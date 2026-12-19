# Public multi-operator testnet: gap analysis (issue #340)

Status: analysis only. No runtime, chain spec or genesis change is made by this document.
Scope: what is missing before an operator outside the maintainer's machine can join a
public testnet. Items marked **decision** need a choice from the project owner (money,
hosting, announcements or governance), not only code.

Issue #340 asks for at least 3 chain authorities, `MinQuorum` (3) network validators and
5 providers, each run on separate machines, then a K1–K9 run and a governed runtime
upgrade applied without stopping the chain. ADR-059 (Q9) sets the order: testnet, then
audit (#341), then Stage-1 exit, then mainnet genesis. Issue #340 says to start only
after step 1 of ADR-043 is finished (#333–#336, #337).

## 1. Chain spec

- `blockchain/node/src/chain_spec.rs` has two presets only: `dev` / `openinfra-dev`
  (one authority, Alice) and `local` / `openinfra-local` (Alice and Bob). Both take their
  sudo key from `OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE` and endow it with 1,000,000 units.
- Authorities are hard-coded to the `sp_keyring` Alice and Bob keys. A public spec needs
  authority keys read from files or from a generated, published set.
- No `bootNodes` are set in any preset.
- There is no genesis allocation table, no supply cap and no published genesis hash
  (ADR-059 §11). A public genesis needs these first. **Decision**: allocation categories
  and amounts, including the small governed reserve for early providers (ADR-059 Q11).
- `command.rs` accepts only the built-in ids or a JSON spec file. A public spec must be
  produced as a JSON file, and its hash published so operators can check it.

## 2. Boot nodes and networking

- The Provider Agent's light client (`deployments/provider-agent.md`, "Trust anchors")
  dials the chain spec's `bootNodes`. Its design asks for at least two independent boot
  nodes (eclipse resistance). None exist yet.
- `blockchain/node/src/network_policy.rs` refuses QUIC and WebRTC addresses (ADR-048).
  Public boot nodes must advertise TCP or WebSocket with Noise only. A CI check should
  confirm the published spec contains no `/quic` or `/webrtc` boot addresses.
- The node does not pin `--node-key`, so boot-node peer IDs are discovered from logs. A
  public testnet needs fixed node keys, stored outside the repository.
- **Decision**: where the boot nodes run, and under which DNS names.

## 3. Network validators

- `MinQuorum` is 3 (`deployments/network-validator.md`). Below quorum `close_round` is a
  silent no-op, so a testnet with fewer than three validators never closes a round.
- The only validator bootstrap is `deployments/scripts/bootstrap-network-validators.sh`.
  It funds keys from the dev funder account and is local only. Independent operators need
  a documented registration path that funds the operator's own key.
- Validator keys are Ed25519 PKCS#8 and are not CA-signed (`deployments/network-validator.md`).
  Operators need a key generation step that does not use `generate-dev-certs.sh`.

## 4. Providers

- `deployments/provider-agent.md` documents the local Compose stack only. There is no
  external operator guide covering: installing the Agent image or binary, `agent-cli init`
  and `join` against a public Control Plane, the Ed25519 identity backup, and the stake or
  bond required by ADR-046.
- `chain_mode: verify` and `pull` need a chain spec file. `export-agent-chain-spec.sh`
  exports the dev spec and must not be used for a public network. The `--rpc-endpoint`
  path is documented as wrong for the Agent. The public spec must be shipped with the
  Agent release instead.
- The Control Plane is still the scheduler for workloads (ADR-043 end state not reached).
  External providers therefore need a Control Plane endpoint that the project runs. That
  is a hosting decision.
- Funding: `deployments/scripts/fund-dev-providers.sh` is dev only. A test faucet does not
  exist. **Decision**: whether a faucet exists, who runs it, its limits, and whether it
  takes money-like assets (ADR-059 Q11, legal review before any public token).

## 5. Governance and upgrades

- The runtime still uses `pallet_sudo` and about ten `EnsureRoot` origins. ADR-049
  stages A–D (#333–#336) and the removal of transitional origins (#337) are open.
- The issue's upgrade criterion (a governed runtime upgrade applied without stopping the
  chain) cannot be tested until `set_code` is governed (#336). Until then the test would
  use sudo, which the issue does not accept.
- Key rotation is also part of #336.

## 6. Monitoring and observability

- The dashboard at `/dashboard/` is an operator view bound to `127.0.0.1:8080`, with
  tenant POST routes. It is not a public view.
- No node telemetry is configured for the public network. A minimal public view needs
  finalized height, validator count, round-close count and provider count, read from chain
  or from a public API.
- The "content-addressed dashboard" in #340 depends on ADR-037 (frontend distribution),
  which is not implemented.

## 7. Verification

- K1–K9 is not automated (#338 open; #339 open for K9). Its result has to be reported line
  by line on this network.
- The E2E suites under `tests/e2e/` run on the local stack only. Only
  `30-migrations-rollback` runs in CI (see `tests/e2e/AGENTS.md`).

## Proposed order of work

1. Finish governance step 1: #333–#336 and #337 (blocking; #340 says so).
2. Replace the hard-coded keyring authorities with a spec generator that reads authority
   and validator public keys from files, with no sudo key in the public preset. Runtime
   wasm is unchanged, so this needs no `spec_version` bump, but it is node code and needs review.
3. Add a CI check that generates the public spec and rejects QUIC or WebRTC boot nodes.
4. Write the external operator guides (validator, provider) once steps 2 and 3 exist.
5. Automate K1–K9 (#338) and run it on the testnet.

Items 2 to 4 touch no infrastructure. Items 5 and beyond, and every item under
**Decision**, need the project owner's choice.
