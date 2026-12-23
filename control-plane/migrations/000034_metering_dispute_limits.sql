-- Limits on disputes (issue #147), enforced in the database so that parallel
-- requests cannot pass them. Each party is counted on its own: the payer's
-- disputes never use up the provider's or the operator's slots, and the other
-- way round.
--
-- 1. One open dispute per invoice line and party. A repeat by the same party
--    is not a new row: the trigger below makes the insert a no-op when that
--    party already has one open on the line, and the repository returns it.
-- 2. At most 5 open disputes per party across all of a tenant's invoice lines.
--
-- The trigger takes the tenant's users row lock before it looks at the
-- counts, so two inserts for the same tenant run one after the other, and the
-- second sees the first one's committed row. FOR NO KEY UPDATE is enough for
-- that: it does not wait on writers that only hold a key share on the row.
-- The unique index is the backstop.
--
-- Resolving a dispute (status set to a resolved value) takes no lock here: it
-- only frees a slot, so it cannot pass a limit.

-- The resolver of a dispute, set in the same update that resolves it.
ALTER TABLE metering_disputes ADD COLUMN IF NOT EXISTS resolved_by uuid REFERENCES users (user_id);

CREATE UNIQUE INDEX IF NOT EXISTS metering_disputes_one_open_per_party_idx
    ON metering_disputes (invoice_line_id, raised_by)
    WHERE status = 'open';

CREATE OR REPLACE FUNCTION metering_disputes_enforce_limits() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    tenant uuid;
    open_count integer;
BEGIN
    IF NEW.status <> 'open' THEN
        RETURN NEW;
    END IF;
    SELECT consumer_id INTO tenant FROM invoice_lines WHERE invoice_line_id = NEW.invoice_line_id;
    IF tenant IS NULL THEN
        RETURN NEW;
    END IF;
    PERFORM 1 FROM users WHERE user_id = tenant FOR NO KEY UPDATE;

    IF EXISTS (
        SELECT 1 FROM metering_disputes
        WHERE invoice_line_id = NEW.invoice_line_id
          AND status = 'open'
          AND raised_by = NEW.raised_by
    ) THEN
        -- Not a new dispute: this party's open one on the line stands. Skipping
        -- the row makes the statement insert nothing; the caller reads it back.
        RETURN NULL;
    END IF;

    SELECT count(*) INTO open_count
    FROM metering_disputes d
    JOIN invoice_lines i ON i.invoice_line_id = d.invoice_line_id
    WHERE i.consumer_id = tenant
      AND d.status = 'open'
      AND d.raised_by = NEW.raised_by;
    IF open_count >= 5 THEN
        RAISE EXCEPTION 'metering: open dispute limit reached for this tenant'
            USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS metering_disputes_limits ON metering_disputes;
CREATE TRIGGER metering_disputes_limits
    BEFORE INSERT ON metering_disputes
    FOR EACH ROW EXECUTE FUNCTION metering_disputes_enforce_limits();
