-- CP2 (fairness, CP5): an owner's other deployments on a provider are held back while one of them is
-- marked AGENT_PULLING. This partial index keeps that check cheap when many rows have ended or wait.
CREATE INDEX IF NOT EXISTS workloads_pulling_owner_provider
    ON workloads (owner_id, provider_id)
    WHERE error_code = 'AGENT_PULLING';
