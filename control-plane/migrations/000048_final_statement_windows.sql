-- ADR-029 Amendment 4: how long the Control Plane has asked for a stopped workload's final statement. Only time
-- during which it could have accepted one counts, and the count survives a restart.
CREATE TABLE IF NOT EXISTS final_statement_windows (
    workload_id UUID PRIMARY KEY REFERENCES workloads (workload_id) ON DELETE CASCADE,
    -- workloads.updated_at when the workload stopped. A later stop starts a new count.
    stopped_at TIMESTAMPTZ NOT NULL,
    open_seconds BIGINT NOT NULL CHECK (open_seconds >= 0),
    counted_at TIMESTAMPTZ NOT NULL
);
