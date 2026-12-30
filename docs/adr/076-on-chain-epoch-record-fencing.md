# ADR-076: On-chain epoch record for fencing replicated volumes and databases (proposal)

## Status

Accepted by the repository owner, 2026-12-21, via the project's decision card: the recommended option (a dedicated `pallet-epoch`, on-chain epoch record) was accepted. Refs #350, #58.

Acceptance authorizes the runtime change described below, but the runtime PR waits for its turn in the runtime queue and for ADR-065 (mesh) to be merged. Nothing else changes: no proto and no Compose service.

## Context

ADR-058 §5 needs one rule that stops two copies of the same database from accepting writes in the same epoch. ADR-055 G4 asks for the same rule for replicated volumes. ADR-058 Q3 recommends one shared primitive. The owner chose an on-chain epoch record.

## Decision (proposed)

1. **Record.** A new on-chain item per replicated resource (volume or database group): `(resource_id, epoch, writer_account, group_definition_hash)`. Only hashes and small integers go on chain (ADR-012 §3). No payload, name or key.
2. **Who writes it.** Only the tenant's signed key, through a signed extrinsic. A Control Plane or a Portal cannot create or relay an authoritative record (ADR-058 §5.1).
3. **Ordering.** Epochs are strictly increasing per resource. The runtime rejects any record whose epoch is not `current + 1`. Two records for the same epoch cannot both finalize.
4. **Verification.** Members read the finalized record through the Agent's light-client read. This adds one entry to ADR-044 §2's list and needs ADR-044's scope change (ADR-058 §10).
5. **Fail closed.** A member that cannot verify finality refuses writes (ADR-058 §5.3, §5.6).
6. **Cost.** Each record is a fee-bearing transaction (ADR-046). Failover frequency is bounded by the tenant's policy.

## Runtime impact (needs its own accepted gate before code)

- A new pallet or an extension of an existing one (open choice, recommended: a small `pallet-epoch` with one storage map and one extrinsic).
- Runtime change, so `spec_version` bump and Go-side alignment (`registrar.go`, `networkvalidator` fake chain) per #255.
- Origin check on the extrinsic: signed by the tenant account that owns the resource. No `EnsureRoot`.
- No floats, bounded storage (one entry per resource), explicit error on a non-next epoch.

## Tests required before code

1. Two records for the same epoch: exactly one finalizes.
2. Epoch skipping or going backwards is refused.
3. A non-owner origin is refused.
4. Member refuses writes when finality cannot be verified.
5. Storage map size is bounded per resource (no unbounded growth).

## Open items

- Pallet placement: accepted as a dedicated `pallet-epoch` (recommended option).
- ADR-044 scope change: Amendment 3 (accepted 2026-12-21, see ADR-044).
- Mesh gate (ADR-065): accepted by the owner, merging via PR #502.

## Amendment 1: deposit on each epoch record

Status: Accepted by the repository owner, 2026-12-22 (answer to the decision card on the deposit, "ok pour tout"). Refs #350, #58.

1. **Deposit.** Each epoch record for a database or a volume holds a deposit of 10 base units, taken from the tenant's account when the record is created.
2. **Return.** The deposit is returned in full when the resource is removed through its clean removal path.
3. **No slashing.** The deposit is never slashed. Nothing in the protocol takes it from the tenant for a failure, a late epoch or a misbehaving member.
4. **Locked, not lost.** The deposit stays locked while the record exists. It stays locked if the database is never removed, and it stays locked if the tenant loses the key that signs the removal. Recovery of a lost key is not part of Stage 1.
5. **Runtime.** This amendment changes no runtime order. The epoch pallet keeps its place at the end of the runtime order, behind the storage and queue work, and its code still waits for its own gate and its queue turn.

### Tenant-facing statement

Creating a database or a volume locks a deposit of 10 base units. When the database or the volume is over, the customer removes its record with their own key, and the whole deposit comes back. If the database is never removed, or the key that signs its removal is lost, the deposit stays locked on chain, and no one can recover it on the tenant's behalf.

## Implementation notes: removal and record key (pallet-epoch)

These notes say how `pallet-epoch` applies Amendment 1. They are not part of the accepted text.

1. **Deposit.** `create` holds `EpochDeposit` from the tenant (ADR-046 §3) and stores the amount held in
   the record.
2. **Removal.** `remove(resource_id)`, signed by the tenant, deletes the record and releases that amount.
   The tenant calls it when the database or volume ends. A member that finds no record refuses writes
   (Decision 5).
3. **Key.** Records are stored under `(tenant account, resource_id)`. No other account can claim an id
   first, or recreate a removed record. A member reads the record of the tenant named in its group
   definition.
4. **No reuse.** A new record starts at epoch 1, so a removed `resource_id` must not be used again. A
   restored or new group takes a new id (ADR-058 §5). The chain does not enforce this: keeping a mark for
   every removed id would be state that no deposit pays for.

`advance` by an account with no record for that id is refused as `UnknownResource`.

## Correction to Amendment 1: who removes the record

Status: Accepted by the repository owner, 2026-12-26 (answer "Oui" to the decision card on the wording). The tenant-facing statement above uses this text. Refs #350, #58.

The earlier sentence said the deposit comes back when the resource is removed "through the Agent". The Agent cannot sign the removal; only the customer's key can (implementation note 2). Accepted replacement for the customer-facing text:

> When the database or the volume is over, the customer removes its record with their own key, and the whole deposit comes back.
