-- A workload given up on after its deployment was sent: its container may run, so
-- the Agent still has to stop it and keep its volumes. Set together with FAILED, and cleared
-- once the Agent has answered. It holds the time of the last try, so that the
-- sweep takes the oldest first.
ALTER TABLE workloads ADD COLUMN IF NOT EXISTS keep_data_stop_due_at timestamptz;
CREATE INDEX IF NOT EXISTS workloads_keep_data_stop_idx ON workloads (keep_data_stop_due_at) WHERE keep_data_stop_due_at IS NOT NULL;
