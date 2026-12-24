-- Every leaf certificate the Control Plane issues to a provider is recorded with its serial and the provider it was issued to.
-- A certificate that names a provider is accepted only while its serial is on record for that provider. A certificate from
-- before this table existed has no record, so its Agent joins again to get one. Upgrade every Control Plane first: an old one
-- issues certificates without a record. Then, for each Agent: stop it, run join, start it again.
CREATE TABLE IF NOT EXISTS provider_certificates (
    serial TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    rotations BIGINT NOT NULL CHECK (rotations >= 0),
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS provider_certificates_provider_idx ON provider_certificates (provider_id);
CREATE INDEX IF NOT EXISTS provider_certificates_expiry_idx ON provider_certificates (expires_at);
