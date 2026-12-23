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

A Control Plane older than #648 stores provider snapshots without checking
them, so it must not receive them. A Control Plane that is current checks each
snapshot, and refuses one that does not match the entries it names. A refused
signed snapshot is an entry like any other: the Agent keeps it and resends it
unchanged, so it never reuses its sequence.

## Rollback

Turn `provider_snapshot_emission` off on the Agent. Snapshots already written
stay in the log; the tenant's reader accepts them, and they change no state.
