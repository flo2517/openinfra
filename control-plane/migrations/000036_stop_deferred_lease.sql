-- A stop that finds its chain lease still Created (never activated) ends the
-- workload STOPPED: its container is already stopped, so nothing is left to
-- wait for. lease_close_deferred marks such a row for the janitor, which
-- completes the lease once the chain allows it and records that in
-- lease_released_at. Rows from before this migration stay FALSE.
ALTER TABLE workloads ADD COLUMN IF NOT EXISTS lease_close_deferred boolean NOT NULL DEFAULT false;
