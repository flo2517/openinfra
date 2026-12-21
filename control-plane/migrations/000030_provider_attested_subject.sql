-- ADR-039 Amendment 1: provider-attested event subject. A Provider Agent signs the events
-- it attests (deploy and stop confirmations) on its own per-provider chain,
-- keyed by provider_id and workload_id. The Control Plane keeps appending to
-- WORKLOAD_LIFECYCLE, so the two writers never share a sequence.
ALTER TABLE event_log DROP CONSTRAINT IF EXISTS event_log_subject_type_check;
ALTER TABLE event_log ADD CONSTRAINT event_log_subject_type_check
    CHECK (subject_type IN ('WORKLOAD_LIFECYCLE', 'LEASE_CORRELATION', 'METERING_EVIDENCE', 'PROVIDER_ATTESTED'));
