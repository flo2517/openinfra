-- #215: subject scope for API keys that read the event log. A key's scope is
-- a list of entries: "*" (every subject), "<subject_type>" (every subject of
-- that type), or "<subject_type>:<subject_id>" (one subject).
-- Keys that exist today keep the wildcard they always had, so nothing that
-- works now stops working. New keys default to an empty scope, which grants
-- no subject until an operator sets one explicitly.
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS subject_scope text[] NOT NULL DEFAULT ARRAY['*'];
ALTER TABLE api_keys ALTER COLUMN subject_scope SET DEFAULT ARRAY[]::text[];
