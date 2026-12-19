-- ADR-050 stage 1 (issue #262): the optional composite Ed25519 + ML-DSA-65
-- signature of a metering evidence row.
--
-- The Ed25519 `signature` column stays NOT NULL and untouched: it is what
-- pallet-escrow verifies on-chain until ADR-050 stage 2. This column holds,
-- when the provider's registered composite key (providers.composite_public_key,
-- migration 000026) verified it, the composite signature over the same
-- canonical bytes -- kept for audit, so an evidence row stays verifiable
-- against a post-quantum forger of the Ed25519 key. NULL means the Agent had
-- not upgraded (dual-accept until stage 4). 3373 = 64 (Ed25519) + 3309 (ML-DSA-65).
ALTER TABLE metering_evidence
    ADD COLUMN IF NOT EXISTS composite_signature bytea
    CHECK (composite_signature IS NULL OR octet_length(composite_signature) = 3373);
