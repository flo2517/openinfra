# ADR-076: Provider-attested event subject

## Status

Accepted (by the repository owner, explicitly, in the project thread on 2026-12-21, choosing this option over sharing the workload chain or deferring emission).

## Context

ADR-039 §3 says Agent-attested facts (deploy and stop outcomes, metering evidence) are signed by the Provider Agent's own identity key. Issue #339 (K9) needs that to exist so that any party can rebuild a workload's state without the Control Plane.

The event log's sequence is per (subject_type, subject_id). The Control Plane already appends its own signed entries to each workload's `WORKLOAD_LIFECYCLE` chain (`workloadapi`'s Mark* writes). If the Agent also wrote to that chain, its sequence numbers would collide with the Control Plane's entries, and the Control Plane would reject them, or the Agent would reject the Control Plane's. Neither can see the other's head.

PR #456 added the ingest path for provider-signed entries. It accepts only `WORKLOAD_LIFECYCLE`, so it cannot carry Agent attestations without this decision.

## Decision

1. A new subject class `PROVIDER_ATTESTED` (ADR-039 §1 gains a fourth class). Its `subject_id` is the UTF-8 bytes of `"<provider_id>:<workload_id>"`. Only that provider writes that chain, so sequence and prev_event_hash are unambiguous.
2. `SubmitProviderSigned` accepts `PROVIDER_ATTESTED` only when the `provider_id` prefix of `subject_id` equals the submitting provider. It also requires that the provider holds the workload (`workloads.provider_id`), the same check `WORKLOAD_LIFECYCLE` already has. Signature, signer, hash-chain, and anchor checks are unchanged.
3. Migration `000030` widens `event_log.subject_type`'s CHECK constraint to include `PROVIDER_ATTESTED`. ROLLBACK.md has the inverse.
4. The Agent keeps its chain head per subject. It advances the head only after the Control Plane accepts the entry, so a failed submission retries at the same position.

## Consequences

- The Control Plane's `WORKLOAD_LIFECYCLE` chain and each provider's `PROVIDER_ATTESTED` chain have one writer each. No sequence can collide across them.
- Witnesses must follow two chains per workload to rebuild its full history. This is the cost of separate writers.
- Anchors: a deploy or stop attestation has no ChainAnchor from the Agent yet. The `DeployRequest.scheduling_block_hash` is the scheduling decision's block, not the lease's creation block, so it is not used as an anchor. Anchors for attestations stay absent until the lease creation block reaches the Agent. Ingest accepts unanchored entries, and this is a named gap, not a silent one.
- The Agent's chain heads are held in memory for now. A restart resets them to sequence 1, which the Control Plane rejects as a conflict unless the content is identical. Persisting the heads in LocalState is required before this is enabled in production.

## Tests required

- Owning provider's attestation stored (Postgres).
- Attestation whose provider prefix names another provider refused and recorded (Postgres).
- Ownership of the workload still required (Postgres, existing `WORKLOAD_LIFECYCLE` cases cover the shared path).
- Agent: sequences and prev_event_hash link per workload; a failed submission does not consume a sequence; a successful stop and deploy are attested; a refused stop is not attested.

## Open questions

- Should `PROVIDER_ATTESTED` entries carry ADR-050 composite signatures? Today they are dropped at ingest, as for all provider-signed entries.
- Persistence of chain heads across Agent restarts: LocalState, or re-derived from the Control Plane's export?
