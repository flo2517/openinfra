-- When a workload's current wait for the provider account's submission line began
-- (ErrRegistrarBusy). Set on the first busy refusal of a wait, cleared by any other retry,
-- and read by the orchestrator to end a wait that has run past its time limit.
ALTER TABLE workloads
    ADD COLUMN IF NOT EXISTS busy_since timestamptz;
