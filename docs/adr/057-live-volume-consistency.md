# Agent live-volume snapshots: how a pass is made consistent (Proposed)

Status: **Proposed**. Nothing built. This note is for #349 (acceptance: losing a provider loses only writes since the last snapshot). It says how a pass is made consistent before any code, as the coordinator asked.

## What exists today

- The order carries `consistency`: 1 = CRASH, 2 = QUIESCED (ADR-057 Amendment 4, `order.rs`).
- The Agent's `run_snapshot` refuses QUIESCED at stage 3 (`run.rs`). Only CRASH runs.
- A CRASH pass reads the volume as it is, without pausing the workload. Its result is what a power cut would leave.

## Options

1. **CRASH (v1, the only one built).** No pause. Consistent with a power cut: a database on the volume needs its own recovery on restore. The tenant accepts this when the order is signed. Loss on provider loss: the writes since the last completed pass.
2. **QUIESCED, freeze and read.** The Agent freezes the volume's file system for the whole pass (`FIFREEZE` on the mount), reads it, then thaws. Ordered by the tenant's signed order (`consistency = 2`), bounded by an Agent-side maximum freeze time, and the order's `expires_at`. Cost: the freeze lasts as long as the read. Without copy-on-write, a large volume cannot be frozen for its whole read; the Agent would refuse QUIESCED above a size limit.
3. **QUIESCED, copy-on-write.** Snapshot the mount (reflink or LVM thin snapshot), freeze only for the instant of the snapshot, read the copy. Needs the volume on CoW storage. Not in the Agent today.
4. **Application quiesce** (database flush hooks through the guest). Out of scope for v1: the Agent does not see inside a workload.

## Proposal for v1

- Build (1) only, as today. It meets the loss criterion in #349 only as "writes since the last completed pass", and that is the stated criterion, so the pass interval (the schedule's cadence) bounds the loss.
- Keep QUIESCED refused until (3) exists. Option (2) is refused for volumes above the Agent's size limit, and the Agent says so in the refusal, so no order silently runs as CRASH when QUIESCED was asked.
- Who orders: the tenant, in the signed order. The Agent never chooses QUIESCED for itself. The Agent's freeze ceiling is an Agent setting that the tenant cannot raise.

## Decision needed

Whether v1 accepts CRASH-only, or requires (3) before any QUIESCED order is accepted. My recommendation: CRASH-only in v1, with a clear refusal for QUIESCED. A freeze of unbounded length on a tenant's workload is a risk we should not take without a CoW substrate.
