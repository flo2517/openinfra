-- Each recorded certificate carries its expiry, so a record whose certificate has run out can be pruned.
-- A record made before this migration gets the expiry of a leaf issued now: 24 hours after its issue (DefaultLeafTTL).
ALTER TABLE provider_certificates ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
UPDATE provider_certificates SET expires_at = issued_at + INTERVAL '24 hours' WHERE expires_at IS NULL;
ALTER TABLE provider_certificates ALTER COLUMN expires_at SET NOT NULL;
CREATE INDEX IF NOT EXISTS provider_certificates_expiry_idx ON provider_certificates (expires_at);
