# Developer Guide - Blockchain Runtime v0.1

## 1. Architecture Overview
The runtime is composed of 6 independent pallets. Communication is handled via:
1. **Events**: For asynchronous notifications (e.g., `LeaseCreated`).
2. **Interfaces**: Logic defined in `blockchain/runtime/src/interfaces.rs`.

## 2. Pallet Matrix

| Pallet | Primary Extrinsic | Key Storage | Primary Event |
| :--- | :--- | :--- | :--- |
| `provider-registry` | `register_provider` | `Providers` | `ProviderRegistered` |
| `resource-market` | `announce_offer` | `Offers` | `ResourceAnnounced` |
| `lease` | `create_lease` | `Leases` | `LeaseCreated` |
| `reputation` | none (written by `network-validator` round aggregation) | `ReputationScores`, `ReputationVectors` | `VectorUpdated` |
| `rewards` | `settle_provider_reward` | `RewardBalances` | `RewardSettled` |
| `availability` | `submit_heartbeat` | `LastHeartbeat` | `HeartbeatReceived` |

## 3. Integration with Control Plane
The Control Plane should interact with the runtime via the JSON-RPC API:
- **Query**: Use `storage.get` for ranking and status.
- **Action**: Submit signed extrinsics for leases and proofs.
- **Listen**: Subscribe to the event stream to trigger deployment.

## 4. How to Test
Run the pallet tests using:
```bash
cargo test -p runtime --lib
```

## 5. The hash of a runtime upgrade

A runtime upgrade is authorized by the BLAKE2b-256 hash of the new wasm (ADR-049 §7). The wasm
depends on the directory it is built in: the same sources and lock give different hashes from two
checkouts. So only the reference build counts, which builds in a container with a fixed source path,
a pinned toolchain image and the committed lock:

```bash
make runtime-reference
```

It writes the wasm and `openinfra_runtime.hashes` to `out/runtime-reference/`. To check a proposed
upgrade, run it on the commit being proposed and compare the `blake2b-256` line with the hash in the
proposal. The `Runtime reference build` workflow runs the same build on every change to
`blockchain/` on `main`, shows the hashes in the run summary and keeps the wasm as an artifact.
A wasm from `cargo build` in your own checkout is fine for tests, but its hash proves nothing.

