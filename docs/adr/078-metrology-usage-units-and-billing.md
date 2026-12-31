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

## Decisions on the open questions

These answers were settled after acceptance. Each one is recorded with its source.

1. **CPU unit** (owner's card, 2026-12-21). Whole core-seconds in the invoice, with the cumulative floor of §2 carrying the sub-second remainder. Core-milliseconds as a separate field was offered and not chosen.
2. **Metering epoch** (coordinator's decision, not part of the owner's card). The epoch is a configuration value that the owner sets. It is empty by default. While it is empty, usage is measured, but invoices stay at zero. Merging the code never starts charging anyone; the owner does that on purpose by setting a date. A date in the past is refused. This refines §4 and does not contradict it: periods before the epoch stay at zero, and signed evidence is never rewritten.
3. **Restart loss** (owner's card, 2026-12-21). The loss between the last reading and a crash is bounded, and it is never billed upward, as §3 states.
4. **Memory unit** (owner's answer, accepted by Florian on 2026-12-22, after the coordinator's proposal). Memory is billed as the working set: the usage Docker reports minus the reclaimable file cache (`inactive_file` on cgroup v2, `total_inactive_file` on v1), never below zero. The file cache is not billed, because Linux frees it as soon as an application needs the memory. A sample without that breakdown records no memory and raises a warning. Nothing is billed until the metering epoch of item 2 is set.

5. **Network egress is not charged yet** (added by the coordinator, 2026-12-22, for PR #646). The egress counter is measured and signed, and the figure stays visible to the tenant. It is not charged until (a) traffic that stays on the host (between containers on the same bridge, and to the host itself) is excluded, and (b) Florian has set the network rate. The network charge has its own switch (`Epoch.NetworkCharges`), off by default, and it stays at zero while the switch is off, even when the metering epoch is set.

## Tests required (for the implementation ADR or PR)

1. Cumulative rounding: periods that split one total sum to the billed value of the total.
2. A restart produces `Reset`, starts a new baseline, and never gives a negative or wrapped value.
3. A signed stub-era period is not changed when the wiring lands.
4. The epoch marker is present on every period before it.
5. Overflow: the accumulator saturates, and billing refuses a period rather than wrapping.

## Amendment 1: how the metering epoch is set (Proposed, 2026-12-25)

Item 2 of the settled decisions says the owner sets the epoch. This says how.

- The Control Plane reads `OPENINFRA_METERING_EPOCH`, an RFC 3339 date in whole seconds. Empty, the default, leaves the epoch unset.
- The first date is accepted only if it is not in the past. It is then stored in PostgreSQL, so that a restart after the date works.
- A stored date is final. A Control Plane given another date, or none, refuses to start.
- Replicas share the stored date: of two that start with different dates, one is refused. The collector reads the stored date for each statement, so a replica that was started before the date was accepted prices from it too.
- Anyone reads the accepted date at `GET /api/v1/metering/epoch`, and tenants also with their invoice lines (`metering_epoch`, `null` while unset). Usage before it is not priced and makes no invoice line. Marking such periods `metering_unavailable` (§4) is not built.

Changing an accepted date changes what is billed. It needs a decision of the owner and a change of the stored row by hand.

The date starts the Control Plane's invoices only. A funded escrow (ADR-029) pays a provider on chain from the Agent's signed statements, with or without a date: leaving the date empty does not stop those payments. ADR-029 §10 requires an independent security review before `pallet-escrow` accepts real, non-test-network value. The same review comes before the first date on a network whose units have real value. A test network needs neither. No program checks that the review was done: it is a rule for the owner.

## Amendment 2: what a tenant sees when usage was not read (Proposed, 2026-12-25)

§5 says both parties see any `metering_unavailable` period. Signed statements are never rewritten, so the Control Plane derives the mark when the tenant asks.

`GET /api/v1/my/workloads/{workload_id}/usage` returns the workload's spans, oldest first:

- `measured`: the counters billed for the span, and the invoice line if it was priced. A span with an invoice line is always `measured`. A counter that nothing measured is left out rather than shown as zero: storage and ingress, which no Agent measures yet, and memory when Docker gave no breakdown. A zero of CPU or egress is shown when memory was read;
- `metering_unavailable`: no counter and no amount. It is the time before the first reading, a statement that added nothing, the time after the last reading of a stopped workload once the final statement window is over, and a running workload's time after two missed readings. Only time during which the workload ran counts, read from its event log as billing reads it.

Limits: an egress of zero can also be a read that failed. An Agent that was restarted, or that could not read Docker for part of a span, can leave that part inside a `measured` span; the statement does not say so. Open point for the next statement version: a signed field saying that part of the span was not read. Providers have no account on the Control Plane, so they have no such view.

## Amendment 3: VM memory and disk, billed at the configured size

Status: the choice (configured size, not measured use) was accepted by the repository owner on 2026-12-25, as the coordinator recommended. It applies to VMs only. Containers keep the working set of settled decision 4, and their disk is still not billed.

Context: a VM's CPU and egress are measured from the host (its VMM process and its tap). Its memory and disk were not billed at all, so a VM lease never paid for them.

Decision:

- **Memory** is billed as the configured memory of the VM (`memory_mb`), for the time the VM runs. The guest's own use does not change the amount.
- **Disk** is billed as the size of the disk the VM has, for the time the VM runs. That is the virtual size its image declares, because the Agent does not enlarge the disk today. It is never more than the `storage_gb` that the customer ordered, which the Agent reads finalized from the lease's billing limits on chain. An image larger than a known order is refused at the deploy. While the order is not known, or is zero, no disk is billed and nothing is refused. The unit is `1024*1024*1024*1000` byte-ms per GB-second, with the cumulative floor of §2.
- **The sizes are recorded at the deploy**, beside the VM: its memory, its real disk and, once read, the order. After an Agent restart they are read from that record, never from the guest or from the image. A record without a size bills nothing for it. An Agent that only stops its VMs (VMs turned off) has no chain reader: it bills the disk only if the order was already recorded.
- **When a VM runs.** A reading counts as "running" only if all of these are true: the workload's phase is `Running`; the VM's key is held by this workload; exactly one VMM process fits; and the VMM answers that its VM is running. A VMM process alone is not enough: it stays after its VM was shut down.
- **What a span bills.** The time between two consecutive readings counts only if both are "running" readings with the same VMM start time. Any other reading removes the baseline, so the next running reading starts a new one and bills nothing. CPU and egress are counters, so they still catch up after a reading that only failed; memory and disk do not.
- **Clock.** The time between two readings comes from the host's monotonic clock, never from the guest or the wall clock. A change of the wall clock bills nothing. Each span is added once: the readings of one workload are taken one at a time, and a span ends where the next one starts.
- **Restart.** When the Agent restarts, the first reading only sets the baseline. The gap before it is not billed. A VMM with a new start time is a new run, with a new baseline.
- **Not running, nothing billed.** A VM that is stopped, failed, lost, not found, or ambiguous (more than one VMM process) bills no memory and no disk, also while its disk is kept after its end.
- **Limits.** The statement carries the totals measured since the lease began; the Agent does not cut them to the escrow. On chain, each total is held to the escrow's limits over the time since it was funded, and the charge to what is left of `max_charge` (ADR-029). So a lease of any length pays at most what its escrow reserved. The chain does not know when a VM was stopped: only the rules above keep that time out. The Control Plane also holds its invoice lines to the reservation over the time the workload ran.
- **When the escrow runs out.** A VM uses its full memory and disk limits for all the time it runs, so an escrow funded for less than the whole lease ends before it. The Agent then warns and stops the VM, as for a container.
- **Epoch.** The metering epoch (settled decision 2) applies to these invoice lines too. Nothing is billed for the time before this amendment's code ran.
- **Ingress** is still not billed for a VM, as for a container.

For Amendment 2: a VM's `storage_gb_seconds` is now measured, so it is shown when it is above zero. For a container it is still left out.

Tests required: a missed reading between two running ones; a VM shut down whose VMM is alive; Failed and Lost, then back; a new start time; an Agent restart; two readings at once; the wall clock moved forward by a day; an image larger than the ordered disk; a record without sizes.
