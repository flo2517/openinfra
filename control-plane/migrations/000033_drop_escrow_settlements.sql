-- Drops the queue of the settlement relay (000025), which was removed: a
-- provider is paid by the statements its own Agent submits (ADR-029
-- Amendment 2 §8).
--
-- The table may hold only what accepting evidence wrote: rows never claimed,
-- each one a copy of its metering_evidence and invoice_lines rows. Anything
-- else is a record of a submission or a value found nowhere else, so the
-- migration then stops and changes nothing. ROLLBACK.md says what to do.
DO $$
DECLARE
    kept bigint;
BEGIN
    LOCK TABLE escrow_settlements IN ACCESS EXCLUSIVE MODE;

    SELECT count(*) INTO kept
    FROM escrow_settlements s
    LEFT JOIN metering_evidence e ON e.evidence_id = s.evidence_id
    LEFT JOIN invoice_lines i ON i.evidence_id = s.evidence_id AND i.supersedes_invoice_line_id IS NULL
    WHERE (s.status = 'queued' AND s.attempts = 0
           AND num_nonnulls(s.tx_hash, s.block_number, s.block_hash,
                            s.onchain_start, s.onchain_end, s.last_error) = 0
           AND s.lease_id = e.lease_id AND s.sequence = e.sequence
           AND s.period_start = e.period_start AND s.period_end = e.period_end
           AND (s.kind = 'terminal') = e.final_statement
           AND s.charge_total = i.total_amount) IS NOT TRUE;
    IF kept > 0 THEN
        RAISE EXCEPTION 'escrow_settlements holds % row(s) that are not a copy of metering_evidence; not dropped', kept
            USING HINT = 'See 000033 in control-plane/migrations/ROLLBACK.md.';
    END IF;

    DROP TABLE escrow_settlements;
END
$$;
