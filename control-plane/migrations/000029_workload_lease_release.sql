-- ADR-038 §2 (issue #50): release the on-chain capacity a FAILED workload's
-- scheduling decision reserved.
--
-- A workload scheduled on-chain (lease ids from pallet-scheduling's
-- partitioned space, >= 2^32) that ends FAILED never runs, but the chain
-- still holds its capacity reservation until someone calls the permissionless
-- abandon_unstarted_lease -- allowed only DeploymentTimeout blocks after
-- scheduling. lease_released_at records that the Control Plane's janitor is
-- DONE with the lease (released, already gone, or a confirmed deployment that
-- is not the janitor's to touch), so a sweep never re-checks it. NULL = not
-- yet handled. Rows from before this migration, and every off-chain lease
-- (ids below 2^32), stay NULL and are never candidates.
ALTER TABLE workloads
    ADD COLUMN IF NOT EXISTS lease_released_at timestamptz;

CREATE INDEX IF NOT EXISTS workloads_failed_onchain_lease_idx
    ON workloads (updated_at)
    WHERE state = 'FAILED' AND lease_id >= 4294967296 AND lease_released_at IS NULL;
