# Blockchain Workspace Migration

## Scope

This additive migration turns the six non-buildable pallet sketches into independent FRAME crates. The historical files under `runtime/src/pallets/` remain unchanged and are excluded from the workspace until the replacement crates and assembled runtime are validated.

## Mapping

| Historical sketch | Compilable crate |
| --- | --- |
| `runtime/src/pallets/provider_registry/` | `pallets/provider-registry/` |
| `runtime/src/pallets/resource_market/` | `pallets/resource-market/` |
| `runtime/src/pallets/lease/` | `pallets/lease/` |
| `runtime/src/pallets/reputation/` | `pallets/reputation/` |
| `runtime/src/pallets/rewards/` | `pallets/rewards/` |
| `runtime/src/pallets/availability/` | `pallets/availability/` |

## Safety and Rollback

No deployed storage layout exists. Until Git metadata is restored, rollback is additive: remove the new crate from the workspace and continue to retain the historical sketch. After any runtime deployment, pallet `StorageVersion` and explicit runtime migrations become mandatory; binary rollback alone is forbidden.

The first workspace milestone excludes a consensus node, token economics, staking, detailed metrics, and direct Provider Agent access. Sensitive state changes use configurable runtime origins intended for the Control Plane blockchain bridge or validator governance.

## pallet-escrow storage version and the pre-#248 layout gate (issue #249)

`pallet-escrow` declares `#[pallet::storage_version] = 1`: version 1 is the post-#248 `EscrowRecord` layout, in which `last_period_end` is `u64` Unix seconds (#248 widened it from `u32`, where it held a BLOCK NUMBER). The runtime registers `MigrateEscrowStorageVersion`, a `VersionedMigration<0, 1>` whose inner migration is a GATE, not a rewrite:

- Clean state (empty, or entirely post-#248 records): the gate writes nothing, stamps storage version 1, and the upgrade proceeds. Every later upgrade no-ops at the version gate.
- Pre-#248 state (ANY `Escrows` entry still in the old layout, `None` or `Some(last_streamed_at)` alike): the gate PANICS, failing the upgrade block. The chain never reaches the new runtime while pre-#248 escrow state exists.

Why a gate and not a migration: #248 changed the widened field's UNIT (block number -> Unix seconds). A legacy record carries no chain metadata (genesis time, block time) to convert its `last_period_end` back to a timestamp, so no faithful conversion exists, and both candidate rewrites are fund-unsafe in opposite directions -- widening the block number as-is makes the overlap check vacuous (the last paid period can be re-claimed), while a sentinel blocks settlement forever and strands the provider's earned funds. With no faithful conversion and no safe default, the gate refuses rather than guesses. Reading a legacy record with the new layout is not merely wrong but SILENT for `Some(last_streamed_at)` records: the Option tag and the first value bytes land inside the widened 8-byte read, corrupting `last_period_end` with no decode error (escrow unsettled forever, premature refund possible). `None` records fail closed at the raw decode, but a `None` record can still carry a non-zero `last_period_end` from a pre-#248 `complete_and_payout`, so the gate refuses it too -- no pre-#248 state crosses the boundary.

Remedy for a chain holding pre-#248 state: reset it (the standing dev-stack remedy -- volumes reset routinely pre-MVP) or hand-migrate the records off-chain before upgrading. This is the fund-safety boundary item #255's P1 gates on: it MUST land before any stateful deployment. Today it is benign (no chain carries state to preserve); the gate is what keeps it benign, and turns any future accidental pre-#248 state into a loud refusal instead of silent corruption.

Control Plane decoder, transition window: `decodeEscrowRecord` (`control-plane/internal/blockchainbridge/escrow.go`) reads `last_period_end` at the post-#248 width (`u64`). Against a pre-#248 record it either fails closed -- a `None` record is three bytes short at the widened 8-byte read (five available: u32 + 0x00 tag; four short across the whole record) ("truncated") -- or silently misreads (`Some` records: garbage `LastPeriodEnd`, `LastStreamedAt=None`): the same corruption the gate exists to make impossible. No CP-side change is needed or possible: the CP only READS `EscrowRecord` (it never writes it), and after this gate no spec-7 chain can carry a pre-#248 record while the bridge's exact-match `supportedSpecVersion` gate refuses every node old enough to hold one.
