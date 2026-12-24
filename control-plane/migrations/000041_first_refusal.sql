-- CP22: the first refusal of a deployment's wait starts a second clock. A later download or refusal does not
-- restart it, so the total wait, download included, ends at the Control Plane's wait limit.
ALTER TABLE workloads
    ADD COLUMN IF NOT EXISTS first_refusal_at timestamptz;
