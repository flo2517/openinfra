-- CP-23: when the janitor last looked at a FAILED workload's on-chain lease without finishing with
-- it. The sweep reads the least recently checked first, so leases that always answer "not yet due"
-- or an error cannot fill every batch and starve the rest.
ALTER TABLE workloads
    ADD COLUMN IF NOT EXISTS lease_checked_at timestamptz;
