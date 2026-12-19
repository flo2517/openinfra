-- ADR-050 stage 1 (issue #262): the optional composite Ed25519 + ML-DSA-65
-- signature of an event_log entry.
--
-- The Ed25519 `signature` stays NOT NULL and is still what every verifier
-- checks first; this column carries, for entries signed by a signer that holds
-- a composite identity, the composite signature over the same SignedBytes
-- (never part of event_id, so replicas agree on identity regardless). NULL
-- means a legacy entry (dual-accept until stage 4). 3373 = 64 + 3309 (ML-DSA-65).
-- Rows are append-only: existing entries keep NULL and are never rewritten.
ALTER TABLE event_log
    ADD COLUMN IF NOT EXISTS composite_signature bytea
    CHECK (composite_signature IS NULL OR octet_length(composite_signature) = 3373);
