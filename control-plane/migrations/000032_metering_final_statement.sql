-- ADR-029 Amendment 1: a signed metering summary says whether it is the
-- final statement of a stopped workload. The flag is part of the signed
-- bytes, so the settlement relay needs it to rebuild the on-chain call. It
-- also decides the outbox row's kind ('terminal' when true).
ALTER TABLE metering_evidence
    ADD COLUMN IF NOT EXISTS final_statement boolean NOT NULL DEFAULT false;

-- The counters of a statement are totals since the lease began. The total_*
-- columns keep them as signed; cpu_core_seconds and the other counter columns
-- keep what the statement added, which is what the invoice line prices.
ALTER TABLE metering_evidence
    ADD COLUMN IF NOT EXISTS total_cpu_core_seconds bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS total_ram_mb_seconds bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS total_storage_gb_seconds bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS total_network_egress_mb bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS total_network_ingress_mb bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS total_gpu_seconds bigint NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS metering_evidence_lease_totals_idx
    ON metering_evidence (provider_id, lease_id);
