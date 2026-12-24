-- ADR-045 Amendment 9, slice A2 (issue #793): what the Control Plane knows about a provider's key in force.
--
-- key_checked_at is when the Control Plane last stored a chain read of the key in force at a finalized block.
-- A reader refuses a provider whose read is older than the configured age: a stale view must not accept a
-- replaced key. key_in_force_unknown is set when a rotation the chain shows cannot be stored. The provider is
-- then refused by every signature check until a later read stores it (RA39: the replaced key is refused too).

ALTER TABLE providers
    ADD COLUMN IF NOT EXISTS key_checked_at timestamptz,
    ADD COLUMN IF NOT EXISTS key_in_force_unknown boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS key_unknown_rotations bigint,
    ADD COLUMN IF NOT EXISTS key_unknown_block bigint;
