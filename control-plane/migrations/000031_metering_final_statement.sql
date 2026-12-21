-- ADR-029 Amendment 1: a signed metering summary says whether it is the
-- final statement of a stopped workload. The flag is part of the signed
-- bytes, so the settlement relay needs it to rebuild the on-chain call. It
-- also decides the outbox row's kind ('terminal' when true).
ALTER TABLE metering_evidence
    ADD COLUMN IF NOT EXISTS final_statement boolean NOT NULL DEFAULT false;
