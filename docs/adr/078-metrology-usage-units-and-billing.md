# ADR-078: Metrology: usage units, rounding, restarts and old invoices

## Status

Accepted as written, 2026-12-21, by the repository owner's decision (card): "Accepter ADR-078 tel quel". The three open questions at the end are not settled by that acceptance. Each one changes what a tenant or provider is paid, so they are still open and are listed there. Refs #146 (real per-container metrics), #147 (metering wiring), #20 (metering ledger, ADR-029), #343 (tenant observation, ADR-053), #342 (GPU, ADR-054). It changes no code. It lifts no `AGENTS.md` prohibition by itself.

**Numbering note.** `073` is the queue registry gate and `075` the tenant database gate, both on main. `076` and `077` are on open branches. `074` is reserved. This file takes `078`.

**Gate.** `DockerExecutor::usage_summary` (`provider-agent/crates/agent-executor/src/lib.rs`) returns zero counters for all five priced dimensions. Those counters are signed as usage evidence under ADR-029 and feed invoices. Replacing the zeros changes what providers earn and what tenants owe. That is a change to billing, so this ADR must be accepted before the wiring lands. The counter math already exists, unwired, in `agent-executor/src/container_stats.rs`.

## Context

- ADR-029 signs and verifies one usage summary per lease period. Its counters must be monotonic within a window, and the Control Plane prices them.
- Today every priced counter is zero, and those zeros are signed. Periods that already have signed evidence are stub-era periods.
- ADR-053 §5 and ADR-054 defer all metrology to #146. Neither sets units or rounding.
- Docker reports cumulative counters (CPU time, memory usage, network bytes). A usage period is the difference between two readings, so rounding and restarts decide what is billed.

## Decision (proposed)

### 1. Units

- The priced fields keep their names and units from the proto (`cpu_core_seconds`, `ram_mb_seconds`, `storage_gb_seconds`, `network_egress_mb`, `network_ingress_mb`, `gpu_seconds`). Nothing changes on the wire.
- The Agent keeps an exact integer accumulator per lease and dimension: CPU in nanoseconds, memory in byte-milliseconds, network in bytes, storage in byte-milliseconds. No float is stored.
- The priced value of a period is derived from the accumulator, not summed from per-period rounded values.

### 2. Rounding

- Cumulative rounding: for each dimension, `billed(period) = floor(acc_end / U) - floor(acc_start / U)`, where `U` is the unit (1e9 ns per core-second, `1024*1024*1000` byte-ms per MB-second, `1024*1024` bytes per MB).
- The sum of billed values over any run of periods equals `floor(total / U)`. Rounding each period up or down separately would drift, and sub-second CPU use would be lost in every period. This rule avoids both.

### 3. Container restarts

- A reading below the previous reading is a restart (`CounterDelta::Reset`). The Agent starts a new baseline and adds the counter's value since restart, which is the amount used since the restart.
- Usage between the last reading and the crash is not counted. That loss is bounded by the sampling interval, which is stated in the evidence. It is never billed upward.
- A restart is recorded in the evidence, so a verifier can tell a reset from a fault.

### 4. Old invoices and stub-era periods

- Signed evidence is never rewritten. Periods already signed with zero counters stay as issued, and nothing is back-billed.
- The ledger gets a metering epoch: the first lease period that carries real counters. Before it, the period is marked `metering_unavailable` in the evidence, so no one reads a zero as measured idle use.
- The epoch is a declared value, set by the owner, not inferred from a timestamp.

### 5. Who sees what

- Tenant: the same counters as in its invoice lines, through the observation path (ADR-053) and the invoice view.
- Provider: the same counters as its earnings evidence. Nothing is visible that the tenant cannot also see.
- Both see the epoch and any `metering_unavailable` period.

## Consequences

- From the epoch, tenants may be billed for usage they were not billed for before, and providers earn for it. Stub-era periods stay at zero.
- Billing values change only through the accumulator. No code path changes a signed period.
- GPU (`gpu_seconds`) follows ADR-054 and is out of scope here, except that it uses the same accumulator rule.

## Open questions for the owner

1. **Unit for CPU**: keep whole core-seconds in the invoice, with the sub-second remainder carried over by the cumulative rule (recommended), or bill in core-milliseconds with a new field?
2. **Epoch**: the first period with real counters. Set it to the date the wiring is merged, or to a fixed date chosen now?
3. **Restart loss**: accept the bounded loss between the last reading and a crash (recommended), or require a reading at a fixed short interval only?

## Tests required (for the implementation ADR or PR)

1. Cumulative rounding: periods that split one total sum to the billed value of the total.
2. A restart produces `Reset`, starts a new baseline, and never gives a negative or wrapped value.
3. A signed stub-era period is not changed when the wiring lands.
4. The epoch marker is present on every period before it.
5. Overflow: the accumulator saturates, and billing refuses a period rather than wrapping.
