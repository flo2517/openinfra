-- CP6 (fairness on the gRPC path): among the deployments that wait with AGENT_BUSY for one provider, only
-- the first in order is asked. pull_given_up marks a deployment whose last Agent refusal was an image pull
-- given up on (the Agent's own text, set by RetryLater); its owner's deployment then goes behind the others.
-- The partial index keeps the check of the earlier waiters cheap while many rows have ended.
ALTER TABLE workloads
    ADD COLUMN IF NOT EXISTS pull_given_up boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS workloads_busy_provider
    ON workloads (provider_id)
    WHERE error_code = 'AGENT_BUSY';
