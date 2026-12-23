-- MU11 (issue #147): limits on disputes, enforced in the database so that
-- parallel requests cannot pass them.
--
-- 1. One open payer dispute per invoice line. A second one is not a new row:
--    the write returns the open one (the repository does that; the trigger
--    below makes the insert a no-op when one is open).
-- 2. At most METERING_OPEN_DISPUTES_PER_TENANT open disputes across all of a
--    tenant's invoice lines.
--
-- The trigger takes the tenant's users row lock before it looks at the
-- counts, so two inserts for the same tenant run one after the other, and the
-- second sees the first one's committed row. The unique index is the backstop.

CREATE UNIQUE INDEX IF NOT EXISTS metering_disputes_one_open_payer_idx
    ON metering_disputes (invoice_line_id)
    WHERE status = 'open' AND raised_by = 'payer';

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
    PERFORM 1 FROM users WHERE user_id = tenant FOR UPDATE;

    IF NEW.raised_by = 'payer' AND EXISTS (
        SELECT 1 FROM metering_disputes
        WHERE invoice_line_id = NEW.invoice_line_id AND status = 'open' AND raised_by = 'payer'
    ) THEN
        -- Not a new dispute: the existing open one stands. Skipping the row
        -- makes the statement insert nothing; the caller reads the open one.
        RETURN NULL;
    END IF;

    SELECT count(*) INTO open_count
    FROM metering_disputes d
    JOIN invoice_lines i ON i.invoice_line_id = d.invoice_line_id
    WHERE i.consumer_id = tenant AND d.status = 'open';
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
