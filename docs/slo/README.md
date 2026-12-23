# Service level objectives (issue #341)

**Status: proposed, not measured.** Issue #341 asks for measurable objectives, measured on the multi-operator testnet (#340). That testnet does not have several operators yet, so no number below is an observation. Every target is a proposal for the project owner to accept or change, and each must be revisited after the first 30 days of real measurement.

## What is promised, and by whom

OpenInfra is a network of independent providers, and [ADR-043](../adr/043-control-plane-optional-end-state.md) makes the Control Plane an optional Portal. So there is no central operator who can guarantee a tenant's workload. The objectives below describe what the **network and its software** should achieve when participants are honest and reachable. They are engineering objectives, not a contract, and they carry no compensation. Economic guarantees are on-chain rules (bonds, slashing, escrow), not SLOs.

## Indicators and targets

All ratios and percentiles are over a rolling 30 days.

| ID | Indicator | Definition | Proposed target | Measured by |
|---|---|---|---|---|
| SLI-1 | Provider availability | Share of validator rounds that a provider passes on the availability dimension ([ADR-011](../adr/011-network-validator-protocol.md)). A round with no quorum is excluded and counted separately. | median provider ≥ 99 %, and rounds without quorum < 1 % | on-chain `Rounds`, or `GET /api/v1/validator/rounds/{provider_id}` |
| SLI-2 | Deployment delay | Time from submission to `RUNNING`, which is reported only after confirmation (`AGENTS.md`). Includes the image pull, so compare runs with the same digest-pinned reference image. | p50 ≤ 30 s, p95 ≤ 90 s, p99 ≤ 5 min | [`queries.sql`](queries.sql) |
| SLI-3 | Deployment success | Workloads that reached `RUNNING`, out of those that reached `RUNNING` or `FAILED` | ≥ 99 % | `queries.sql` |
| SLI-4 | Workload interruption | Workloads that were `RUNNING` and then ended `FAILED` | ≤ 1 % | `queries.sql` |
| SLI-5 | Finality delay | Time between a node showing a block as best and showing it as finalized | p50 ≤ 12 s, p99 ≤ 30 s | [`measure-chain-slo.py`](../../deployments/scripts/measure-chain-slo.py) |
| SLI-6 | Chain liveness | Longest period without finality progress, and block interval (slots are 3 s) | no stall > 60 s; block interval p95 ≤ 6 s | `measure-chain-slo.py` |
| SLI-7 | Settlement delay | Time from the Agent signing a settlement statement to its acceptance in a finalized block | p95 ≤ 60 s, p99 ≤ 10 min | not measured, see [gap 6](#gaps) |
| SLI-8 | Settlement failure | Leases whose closing statement the chain never accepted, out of ended leases with a funded escrow | ≤ 0.1 % | not measured, see [gap 6](#gaps) |

Why these values:

- **SLI-2:** the orchestrator polls every second, one deploy attempt is capped at 75 s, and the first retry waits 5 s. A p95 of 90 s allows a cold image pull plus lease finalization. It does not allow repeated retries.
- **SLI-5 and SLI-6:** with 3 s slots and GRANDPA, finality a few blocks behind the best block is normal. 30 s is about ten blocks.
- **SLI-7:** the Agent submits a statement as soon as it is signed, so the delay is mostly inclusion and finality.

Settlement delay here means statement to finalized inclusion. The time until funds can no longer be contested is set by the runtime's dispute and refund windows, not by performance.

## Operator objective for a Portal

A Portal is replaceable and tenants must not depend on one, so this is a target for whoever runs it, not for the network: `GET /readyz` answers 200 for at least 99.5 % of one-minute probes from outside the host.

## How to measure

Chain indicators, from any node's RPC, including a testnet node on loopback. The script only reads, and works with `--rpc-methods=safe`:

```bash
./deployments/scripts/measure-chain-slo.py --rpc http://127.0.0.1:9944 --duration 3600
```

Control Plane indicators, from its database:

```bash
psql "$DATABASE_URL" -v window="'30 days'" -f docs/slo/queries.sql
```

For a reportable result, record the revision, the runtime `spec_version`, the number of authorities, validators and providers, where they run, the window and the raw output. Report each indicator on its own; do not merge them into one pass or fail.

## Error budget

Each target leaves a budget, for example 1 % of deployments for SLI-3. When an indicator spends its 30-day budget, work that restores it comes before new features in that component, and a runtime upgrade that is not such a fix waits.

## Gaps

These are needed before the objectives can be called measured:

1. **The testnet of #340 has no providers or Control Plane**, so only SLI-5 and SLI-6 can be measured there today.
2. **No per-workload availability.** SLI-1 measures the provider and SLI-4 counts failures that were reported. Neither sees a workload that runs but does not answer. That needs a tenant-defined health check (#343).
3. **The SQL indicators are one Portal's view.** A workload submitted with no Control Plane leaves no row there. The signed event log of #339 and the chain are the place to measure that path.
4. **No metrics endpoint.** The Control Plane and the Agent expose no metrics, so nothing alerts when a budget is burning.
5. **No stop delay (kill-test row K5).** The event log records that a workload stopped, not when the stop was asked for.
6. **No settlement measurement.** The provider's own Agent settles, and a provider is paid only in `chain_mode` `verify` or `pull` ([ADR-029](../adr/029-metering-billing-escrow-settlement.md), Amendment 2 §8). No database sees that path, so SLI-7 and SLI-8 need a reader of the chain's escrow events and of the Agent's log.
