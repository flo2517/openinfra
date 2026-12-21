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
