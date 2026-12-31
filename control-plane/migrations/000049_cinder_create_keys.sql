-- Idempotency keys for Cinder-compatible volume creates. A create that sends an Idempotency-Key header
-- names a row here: the same key from the same project with the same request returns the volume the first
-- call created, and the same key with another request is refused. volume_id is not a foreign key because
-- the key row is written before the volume row, in the same transaction, so a retry cannot race a create.
CREATE TABLE IF NOT EXISTS cinder_create_keys (
    project_id uuid NOT NULL REFERENCES projects(project_id),
    idempotency_key uuid NOT NULL,
    request_hash text NOT NULL CHECK (length(request_hash) = 64),
    volume_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, idempotency_key)
);
