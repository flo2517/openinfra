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

## pallet-escrow storage version and the pre-#248 legacy quarantine (issues #249, #271)

`pallet-escrow` declares `#[pallet::storage_version] = 1`: version 1 is the post-#248 `EscrowRecord` layout, in which `last_period_end` is `u64` Unix seconds (#248 widened it from `u32`, where it held a BLOCK NUMBER). The runtime registers `MigrateEscrowStorageVersion`, which owns the version gate directly:

- Clean state (empty, or entirely post-#248 records): the migration writes nothing into the quarantine, stamps storage version 1, and the upgrade proceeds. Every later upgrade no-ops at the version gate.
- Pre-#248 state (ANY `Escrows` entry still in the old layout, `None` or `Some(last_streamed_at)` alike): the migration QUARANTINES the entries -- it never panics. (Issue #249's original gate panicked; issue #271 removed the panic, because a panic inside `on_runtime_upgrade` does not refuse an upgrade -- it HALTS the chain: `set_code` at block N finalizes, `SingleBlockMigrations` run at block N+1 under the new code, the panic makes N+1 invalid, and every retry re-panics. Block production stops; recovery needs an off-chain revert or hard fork.)

Why quarantine and not a rewrite: #248 changed the widened field's UNIT (block number -> Unix seconds). A legacy record carries no chain metadata (genesis time, block time) to convert its `last_period_end` back to a timestamp, so no faithful conversion exists, and both candidate rewrites are fund-unsafe in opposite directions -- widening the block number as-is makes the overlap check vacuous (the last paid period can be re-claimed), while a sentinel blocks settlement forever and strands the provider's earned funds. Reading a legacy record with the new layout is not merely wrong but SILENT for `Some(last_streamed_at)` records: the Option tag and the first value bytes land inside the widened 8-byte read, corrupting `last_period_end` with no decode error. The quarantine takes the third option: keep the record untouched (forensically), make it UNREADABLE by every settlement path (it leaves `Escrows`, so `complete_and_payout`, `stream_settle`, `refund_escrow`, `dispute_escrow`, and `resolve_dispute` all fail `EscrowNotFound`), and let governance release its reserved remainder through one audited extrinsic. The chain keeps producing blocks throughout.

### Quarantine mechanics (what lands where)

- Storage: `pallet_escrow::LegacyQuarantine` (`LeaseId -> QuarantinedEscrow`). The migration moves each legacy entry's EXACT former bytes (`raw`) plus the structured fields that decode faithfully in BOTH layouts (`payer`, `provider`, `max_charge`, `cumulative_charged`, `state`, `settled_at` -- everything up to the widened field precedes it) and the block it was quarantined in.
- Events: one `EscrowQuarantined { lease_id, payer, provider }` per entry, plus exactly one `LegacyQuarantineSweep { quarantined, remaining_legacy, cap }` summary per run.
- Bounded weight: at most `MAX_LEGACY_QUARANTINE_PER_BLOCK` (100) entries per run -- ~32.5 ms of reference time under the runtime's RocksDB `DbWeight`, ~3% of the 1-second default block budget. An over-cap run quarantines the first 100, leaves the rest in `Escrows` (inert between upgrades: a `None`-shaped leftover fails the new layout's raw decode; a `Some`-shaped leftover decodes `last_period_end >= 2^32`, which exceeds every real Unix-second `period_start` until Feb 2106, so every evidence submission fails `MeteringPeriodOverlap`), and leaves the storage version at 0 -- the NEXT runtime upgrade resumes the sweep. The version is stamped only on a COMPLETE sweep.
- Funds: quarantined funds are the payer's OWN still-reserved remainder (`max_charge - cumulative_charged`); they stay reserved on the payer's account until released. `PayerOpenEscrowCount` is NOT decremented at quarantine time (the funds are still locked -- the conservative direction: it keeps blocking the payer from the Network Validator role until the release closes the slot).

### The only exit: `escrow.release_quarantined_escrow` (DisputeOrigin-gated)

`DisputeOrigin` is `EnsureRoot` today and migrates to the governance quorum per ADR-049 §2 (escrow adjudication). The release:

1. refuses while the emergency pause is set (same convention as every other state transition in the pallet);
2. determines the amount FROM THE RECORD, never from the caller: the still-reserved remainder `max_charge - cumulative_charged`, and only when `settled_at` is unset (the funds-still-reserved signal `resolve_dispute` uses) -- an entry whose escrow already settled pre-#248 had its reservation fully released then, so it releases zero and is simply cleared;
3. unreserves that remainder back to the record's own `payer` (the account that reserved it at `fund_escrow` time) -- the caller names no account and no amount, so a release can never be misdirected or oversized;
4. fails closed (`ReserveAccountingInconsistent`, no currency moves) when the payer's actual reserved balance is short of the remainder (the #160 reserve-contamination class): a short release would otherwise draw on the payer's OTHER escrows' reservation;
5. removes the entry: one release, ever -- a second call finds nothing (`QuarantinedEscrowNotFound`), so the reservation can never be drained twice, and closes the payer's `PayerOpenEscrowCount` slot (only when funds were still reserved).

### Operator procedure (the off-chain refusal)

The refusal #249 wanted now lives OFF-CHAIN, where it cannot halt anything. Under `try-runtime`, `MigrateEscrowStorageVersion::pre_upgrade` returns `Err` on ANY legacy-shaped entry, BEFORE the new code is enacted:

1. Build the runtime with the operator-gate feature: `cargo build -p openinfra-runtime --features try-runtime` (the feature forwards the SDK's `try-runtime`; the default/node build is unaffected).
2. Run the try-runtime upgrade check against the target chain state. The CLI is polkadot-sdk's `try-runtime-cli` (build it from the SDK tree at the SAME version this runtime pins, `=2606.0.0`):
   `try-runtime on-runtime-upgrade --chain <chain> --state-archive <archive> --runtime <target/built wasm blob> --native`
   (the exact invocation depends on the operator's state archive; the check runs `pre_upgrade` -> migration -> `post_upgrade` checks, and `pre_upgrade`'s `Err` aborts it before anything is applied).
3. Read the refusal. The `Err` message is static (sp-runtime 48's `DispatchError` carries only `&'static str`); the runtime log line it accompanies -- target `runtime::escrow-quarantine` -- names the exact legacy count, whether it exceeds the per-run cap, and the remedies:
   - `count <= 100`: one `set_code` upgrade quarantines everything in a single run. Proceed; then verify on-chain: `EscrowQuarantined` per entry + `LegacyQuarantineSweep { quarantined: N, remaining_legacy: 0, cap: 100 }`, storage version 1, `Escrows` empty of legacy keys.
   - `count > 100`: plan `ceil(count / 100)` consecutive `set_code` upgrades (each quarantines at most 100; the version stays 0 until the last one), or reset the chain (the standing dev-stack remedy -- volumes reset routinely pre-MVP). The on-chain migration is safe either way -- it never halts -- but an incomplete sweep leaves leftover entries that, while inert on every settlement path, are not yet released.
4. After the sweep completes, governance releases each quarantined escrow: `escrow.release_quarantined_escrow(lease_id)` via `DisputeOrigin` (sudo today; the governance quorum once ADR-049 §2 lands). Each release unreserves the entry's remainder to its payer and emits `QuarantinedEscrowReleased`. Entries whose escrow settled pre-#248 release zero (their funds left the reservation back then); a release that fails `ReserveAccountingInconsistent` means the payer's reservation was contaminated out-of-band (#160's class) -- resolve that first, the entry stays in quarantine and the decision is retryable.
5. `post_upgrade` (same try-runtime run) double-checks the stamp: version 1 implies zero remaining legacy entries.

Skipping step 2 is not a halt risk -- the on-chain migration quarantines safely regardless -- but it forfeits the advance count and the cap verdict, which is the whole point of the operator gate. Today (no chain carries state to preserve) all of this is benign; it is the fund-safety boundary item #255's P1 gates on, and #271 is what makes surviving it possible without bricking the chain.

Control Plane decoder, transition window: `decodeEscrowRecord` (`control-plane/internal/blockchainbridge/escrow.go`) reads `last_period_end` at the post-#248 width (`u64`). Against a pre-#248 record it either fails closed -- a `None` record is three bytes short at the widened 8-byte read (five available: u32 + 0x00 tag; four short across the whole record) ("truncated") -- or silently misreads (`Some` records: garbage `LastPeriodEnd`, `LastStreamedAt=None`): the same corruption the quarantine exists to make impossible. No CP-side change is needed or possible: the CP only READS `EscrowRecord` (it never writes it), and after this migration no post-migration chain (spec 14 as of #295, renumbered to 15 by #230's fees runtime -- the migration code rides both) can carry a pre-#248 record in `Escrows` while the bridge's exact-match `supportedSpecVersion` gate refuses every node old enough to hold one. Quarantined entries are invisible to the CP's decoder by construction (they are not `EscrowRecord`s anymore); the CP learns about them from the `EscrowQuarantined`/`LegacyQuarantineSweep`/`QuarantinedEscrowReleased` events if it ever needs to.

## pallet-escrow storage version 1 -> 2: the `last_period_end_block` backfill (ADR-047 Amendment 2 §2, issue #231 slice 3)

`pallet-escrow` now declares `#[pallet::storage_version] = 2`: version 2 adds one field to `EscrowRecord`, `last_period_end_block` (`Option<BlockNumber>`) -- the BLOCK-NUMBER counterpart of `last_period_end` (which keeps its Unix-seconds unit and its overlap-check role, unchanged), written by `complete_and_payout` and `stream_settle` wherever the seconds field is written, and by nothing else (`resolve_dispute` and `refund_escrow` never move it). `settle_provider_reward` (ADR-047 §4, permissionless) clips a STREAMING escrow's rewarded duration to this block; the amendment's known bound: the acceptance block comes at or after the period's real end by the metering submission delay, so the clip credits at most that delay beyond the charged periods -- never a period that was not charged.

The runtime registers `MigrateEscrowPeriodBlock`, a `VersionedMigration<1, 2>` (the #218 gate discipline: the version, not the code, decides whether it runs -- exactly once per chain):

- Initialization rule (Amendment 2 §2, verbatim): the field is initialised from `settled_at` where the escrow is settled and NEVER disputed, and left `None` otherwise. For a settled-undisputed entry this is EXACT, not approximate: every path that writes a terminal state also writes `settled_at` at the acceptance block of the last charged period, and `resolve_dispute`'s reset of `settled_at` only ever runs on a `disputed_once` record (left unset).
- An escrow without the field is not eligible for streaming settlement until its next charge writes it (Amendment 2 §2). A terminal escrow can never be charged again, so a disputed-settled entry is permanently ineligible for the clip -- the amendment's own named consequence, not a gap the migration papered over. One-shot escrows are unaffected: the clip and the non-zero rule apply to streaming escrows ONLY (Amendment 2 §4).
- Mechanism: one `PrefixIterator` pass over the raw `Escrows` values (every backend read counted in the returned weight -- the #271 owner-review standard), a STRICT decode of the version-1 shape (fourteen post-#248 fields; `decode_all` rejects trailing bytes), then a collect-then-write rewrite of every entry that decodes. Entries that do not strict-decode as version 1 (out-of-band garbage, or an entry already in the version-2 shape) are counted as scanned and LEFT untouched -- the migration never panics and never guesses. A leftover non-V1 entry is inert-by-construction after the upgrade: the live version-2 decode fails on it, so every settlement path fails `EscrowNotFound` on it -- the same fail-closed residue #271's over-cap run leaves.
- No cap: unlike #271's quarantine (a NEW map plus an event per entry), this migration rewrites in place -- the #218 full-map-rewrite precedent. The weight is `reads_writes(scanned + 1, migrated + 1)` in the runtime's own `DbWeight`. If a chain ever grows the `Escrows` map past a comfortable upgrade block, the capped-resume variant (#271's shape, with the version stamp waiting on completion) is the named follow-up.
- Ordering: the migration sits AFTER `MigrateEscrowStorageVersion` in `SingleBlockMigrations`. A chain still at version 0 (quarantine incomplete) is correctly read as "not yet" by the 1 -> 2 gate; the next runtime upgrade runs both in order (the 0 -> 1 sweep completes and stamps 1, then the backfill runs).

No operator gate (no `try-runtime` hook) is registered for this migration, unlike #271's: there is nothing to refuse -- the worst outcome for any entry is the skip-and-leave-it-inert above, and the chain keeps producing blocks throughout. Verification after the upgrade: the pallet's storage version reads 2, and `Escrows` entries written by the new code carry the field (the migration's tests plant garbage values and assert the neighbours survive).

Control Plane decoder: `decodeEscrowRecord` (`control-plane/internal/blockchainbridge/escrow.go`) reads the new field in lockstep, at the position the Rust struct declares it (between `last_period_end` and `last_streamed_at`). The decoder is strict (every byte consumed or the decode fails), so a layout change is a loud error, not a silent misread -- and the bridge's exact-match `supportedSpecVersion` gate (18 as of this migration) means no spec-17 bridge ever talks to a spec-18 chain, or vice versa. The CP only READS `EscrowRecord` (it never writes it).

## Spec 28: providers that are already Active

From spec 28, a provider that starts to unbond goes back to `Verified`, and only a bond in state `Active` of at least
`MinStake` can make a provider `Active`. There is no one-time cleanup: on a chain upgraded in place, a provider that was
already `Active` with an exiting or withdrawn bond keeps that status until its next status change. A new chain has none.

On a chain that is upgraded in place (such as a testnet), check `providerRegistry.providers` against
`providerRegistry.providerBonds` after the upgrade. Governance can suspend a provider found that way
(`providerRegistry.set_status(provider, Suspended)`); it then needs an active bond to come back.

## Spec 45: before the upgrade

No migration runs. Two things to check on the running chain just before `apply-upgrade`:

1. **No ruling on a round dispute may be waiting in governance.** `network-validator`'s `resolve_dispute` takes one more
   argument from spec 45 on, so a proposal that carries it, opened before, can't be read after. Look for a proposal in
   `governance.proposals` whose call starts with the bytes `0x1008`. Execute it before the upgrade. If it can't be
   executed in time, let the upgrade pass, remove it with `governance.expire`, and propose the ruling again with the
   corrected score, before the dispute's `expires_at`. As at every upgrade, any other open proposal is outdated too and
   has to be proposed again.
2. **List the leases of `create_lease` (id below 2^32) that are still `Created` while their workload runs.** From spec 45
   on, anyone may close such a lease once it is 4096 blocks old, and its Agent then stops the workload and removes its
   volumes. Have the provider activate the lease first.

## Spec 47: what a signed call costs

No migration runs. Fees rise by 1 to 7 units for most calls (ADR-046 Amendment 3). Before the upgrade:

- Each tenant needs the `tenantctl` of this version, and 225 units free to place an order, 245 for a managed database's.
  Most of it comes back in the same block.
- Each Provider Agent and Network Validator keeps its fee float. Its duties stay free when they succeed.
- A key change moves up to 250 units to the new key. A key that took over before this version keeps what it holds: its
  customer tops it up before the next order.

## Spec 48: rules corrected after a review

No migration runs and no call changes. What to know before the upgrade:

- An appeal against a provider penalty has 7 days to be answered, counted from the end of its first day, and this also
  holds for one opened before (ADR-036 Amendment 2). List `providerSlashing.pendingSlashes`: one that is `Appealed` and
  more than 8 days old can be applied by anyone as soon as the upgrade is in. Answer it first if it should be.
- An appeal needs 100 units free, held until it is answered or ends.
- A provider keeps the bond and the rounds it has. A bond placed from then on answers only for the rounds after it.
- `scheduling.abandon_unstarted_lease` on a started lease is for its provider only, and ends the lease.
- `lease.create_lease`, `providerRegistry.bond_stake` and the appeal calls cost a few units more: their weight is now
  measured.

## Spec 49: the chain authorities have operators (ADR-085)

No migration runs, and nothing changes until governance uses it. After the upgrade:

- Name the operator of each authority: `networkvalidator governance propose-adopt-authorities` (see
  `docs/blockchain/chain-authorities.md`). No authority key can be replaced before that.
- The nodes need the release of this version as well: the command reads the number of the list of voters from
  `grandpa_roundState`, and an operator's node makes its keys through `author_rotateKeysWithOwner`.

## Spec 50: a queue holds a deposit (ADR-073 Amendment 4)

No migration runs. A new queue holds 10 units on its owner's account, and `tenantctl queue remove` gives them back once
the queue is retired. A queue registered before this version holds nothing, and its removal returns nothing.
