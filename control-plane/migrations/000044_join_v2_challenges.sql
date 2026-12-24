-- ADR-045 Amendment 9, slice A3: a join challenge records the account, the rotation counter and the join version it was
-- begun with, so CompleteJoin can check the signed message and the chain read against what BeginJoin accepted. Challenges are
-- short-lived; a challenge begun before this migration has no account and is refused by CompleteJoin.

ALTER TABLE provider_join_challenges
    ADD COLUMN IF NOT EXISTS account bytea CHECK (account IS NULL OR octet_length(account) = 32),
    ADD COLUMN IF NOT EXISTS rotations bigint CHECK (rotations IS NULL OR rotations >= 0),
    ADD COLUMN IF NOT EXISTS join_version integer,
    ADD COLUMN IF NOT EXISTS chain_reads integer NOT NULL DEFAULT 0 CHECK (chain_reads >= 0);
