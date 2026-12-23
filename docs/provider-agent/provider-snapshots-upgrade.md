# Provider snapshots: upgrade note (ADR-039 Amendment 2, #213)

Provider-attested SNAPSHOT entries are off by default on the Agent
(`provider_snapshot_emission = false`). Turning them on is an upgrade with an
order.

## Order

1. Upgrade the Control Plane first. It already accepts a provider SNAPSHOT
   (`eventlog.CheckProviderSnapshot`) and reads it through the tenant's reader
   (`attestobserve`), so a Control Plane that is current can take snapshots from
   any Agent.
2. Upgrade the Agents second, then switch `provider_snapshot_emission` on, one
   provider at a time.

An Agent that emits snapshots to a Control Plane older than step 1 has them
refused. Each refused snapshot is an entry the Agent keeps and resends (it does
not drop a signed one), so an older Control Plane must not be sent snapshots.

## Rollback

Turn `provider_snapshot_emission` off on the Agent. Snapshots already written
stay in the log; the tenant's reader accepts them, and they change no state.
