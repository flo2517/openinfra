-- ADR-045 Amendment 9, slice A1 (issue #793): the Control Plane keeps the
-- provider's account and the key in force apart.
--
-- providers.public_key is the account. It is immutable: provider_id and the
-- on-chain account are sha256 / the key of that account, and nothing that
-- references a provider changes. present_public_key is the Ed25519 key the
-- Agent signs with now, which changes at a key rotation. key_rotations is the
-- chain's Keys::Rotations counter at the block the key was read, and it only
-- goes up. A row with no present key has its account as the key in force.
--
-- The composite key must follow the key in force: its first 32 bytes equal the
-- present key. A rotation can be read before its composite key is known. Then
-- the new key is the key in force at once, composite_key_pending is set, and no
-- composite key is stored until the matching one arrives. A pending provider is
-- refused by every reader that needs a composite key (slice A2).
--
-- The key in force names one provider: a unique index on it, with the account
-- as the key in force where there is no present key.

-- Drop the composite CHECK from migration 000026 by its definition. It names
-- two columns, so Postgres called it providers_check, not a name we can rely on.
-- The two checks this migration adds are excluded by name, so a re-run keeps them.
DO $$
DECLARE
    c text;
BEGIN
    FOR c IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'providers'::regclass AND contype = 'c'
          AND conname NOT IN ('providers_composite_key_in_force_check', 'providers_composite_pending_check')
          AND pg_get_constraintdef(oid) LIKE '%composite_public_key%'
    LOOP
        EXECUTE format('ALTER TABLE providers DROP CONSTRAINT %I', c);
    END LOOP;
END
$$;

ALTER TABLE providers
    ADD COLUMN IF NOT EXISTS present_public_key bytea
    CHECK (present_public_key IS NULL OR octet_length(present_public_key) = 32),
    ADD COLUMN IF NOT EXISTS key_rotations bigint NOT NULL DEFAULT 0
    CHECK (key_rotations >= 0),
    ADD COLUMN IF NOT EXISTS key_in_force_block bigint
    CHECK (key_in_force_block IS NULL OR key_in_force_block >= 0),
    ADD COLUMN IF NOT EXISTS composite_key_pending boolean NOT NULL DEFAULT false;

-- Existing providers: the key in force is the one they joined with. Only rows
-- with no present key are touched, so a re-run changes nothing.
UPDATE providers SET present_public_key = public_key WHERE present_public_key IS NULL;

ALTER TABLE providers DROP CONSTRAINT IF EXISTS providers_composite_key_in_force_check;
ALTER TABLE providers
    ADD CONSTRAINT providers_composite_key_in_force_check CHECK (composite_public_key IS NULL OR (
        octet_length(composite_public_key) = 1984
        AND substring(composite_public_key from 1 for 32) = COALESCE(present_public_key, public_key)
    ));

ALTER TABLE providers DROP CONSTRAINT IF EXISTS providers_composite_pending_check;
ALTER TABLE providers
    ADD CONSTRAINT providers_composite_pending_check CHECK (NOT composite_key_pending OR composite_public_key IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS providers_key_in_force_unique
    ON providers ((COALESCE(present_public_key, public_key)));
