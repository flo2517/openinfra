-- ADR-050 stage 1 (issue #262): the optional composite Ed25519 + ML-DSA-65
-- public key of a provider's Agent identity.
--
-- The provider id and the on-chain account stay derived from the Ed25519
-- identity key (providers.public_key), so nothing that already references a
-- provider changes. The composite key is registered NEXT TO it: its first 32
-- bytes equal providers.public_key (enforced by the Control Plane and by the
-- CHECK below), and the remaining ML-DSA-65 half is what a post-quantum
-- forger of the Ed25519 key cannot reproduce.
--
-- Nullable on purpose: a legacy Ed25519-only Agent keeps joining unchanged
-- (dual-accept until ADR-050 stage 4). 1984 = 32 (Ed25519) + 1952 (ML-DSA-65).
ALTER TABLE providers
    ADD COLUMN IF NOT EXISTS composite_public_key bytea
    CHECK (composite_public_key IS NULL OR (
        octet_length(composite_public_key) = 1984
        AND substring(composite_public_key from 1 for 32) = public_key
    ));

ALTER TABLE provider_join_challenges
    ADD COLUMN IF NOT EXISTS composite_public_key bytea
    CHECK (composite_public_key IS NULL OR (
        octet_length(composite_public_key) = 1984
        AND substring(composite_public_key from 1 for 32) = public_key
    ));
