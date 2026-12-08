-- Issue #51 slice 1 (design docs/51-streaming-payments-design.md §3.2):
-- the settlement outbox -- the Control Plane's durable, exactly-once
-- enqueue of "this accepted metering evidence must be settled on-chain".
--
-- Design note on the number: the design document named this migration
-- 000024_settlement_stream.sql, but 000024 was taken by event_log.sql
-- (ADR-039, #203) while the design branch was in review, so this is
-- 000025_escrow_settlements.sql -- same schema, next free number.
--
-- Three properties, each tied to a design criterion:
--
--   1. UNIQUE (lease_id, sequence) is the exactly-once ENQUEUE key: a
--      retried or duplicated RecordUsage (OutcomeDuplicate is expected
--      traffic) cannot create a second settlement row, because the
--      enqueue is an ON CONFLICT DO NOTHING inside the very same
--      transaction that accepted the evidence. The chain's own dedupe
--      (sequence + last_period_end in pallet-escrow) is the second,
--      independent layer.
--   2. evidence_id's FK keeps "invoices are reproducible from source
--      evidence" (000016's header) intact across the chain boundary:
--      every on-chain payout traces to exactly one archived, signed
--      evidence row. The off-chain evidence_hash (SHA-256 over the
--      domain-separated canonical bytes) and the on-chain evidence_hash
--      (blake2_256 over the SCALE encoding) deliberately stay different
--      hashes of different encodings; (lease_id, sequence) is the join
--      key both sides share and both sides enforce monotonically.
--   3. status is a small explicit state machine (queued -> submitting ->
--      finalized; submitting -> queued on a detected reorg; -> superseded
--      when the chain already holds the evidence, which is a success for
--      the accrual, not a failure; -> failed_terminal only for
--      rejections that can never succeed on retry) -- operator-visible,
--      never silently dropped, the same discipline #20 established for
--      metering_evidence_rejections.
CREATE TABLE IF NOT EXISTS escrow_settlements (
    settlement_id uuid PRIMARY KEY,
    lease_id bigint NOT NULL CHECK (lease_id > 0),
    sequence bigint NOT NULL CHECK (sequence > 0),
    evidence_id uuid NOT NULL REFERENCES metering_evidence (evidence_id),
    -- 'stream' = pallet-escrow stream_settle (one streamed period, escrow
    -- stays Funded); 'terminal' = complete_and_payout (final period,
    -- escrow leaves Funded). Slice 1 enqueues 'stream' only; the
    -- STOPPING flow's terminal enqueue is slice 2.
    kind text NOT NULL CHECK (kind IN ('stream', 'terminal')),
    -- The Unix-second period exactly as accepted off-chain; the relay
    -- converts these to on-chain BlockNumbers at submission time (§3.3),
    -- it does not rewrite them here.
    period_start timestamptz NOT NULL,
    period_end timestamptz NOT NULL,
    -- Off-chain computed charge, an audit copy only: the chain computes
    -- its own charge from the signed counters and never reads this.
    charge_total bigint NOT NULL CHECK (charge_total >= 0),
    -- Filled at conversion time (§3.3); NULL until first submitted.
    onchain_start bigint,
    onchain_end bigint,
    status text NOT NULL DEFAULT 'queued' CHECK (status IN
        ('queued', 'submitting', 'finalized', 'superseded', 'failed_terminal')),
    tx_hash bytea,
    -- The FINALIZED inclusion block's number and hash, for reorg
    -- detection (§3.9): a recorded block hash that stops being canonical
    -- at its height means the inclusion was reverted, and the row goes
    -- back to queued.
    block_number bigint,
    block_hash bytea,
    attempts integer NOT NULL DEFAULT 0,
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (lease_id, sequence)
);

CREATE INDEX IF NOT EXISTS escrow_settlements_pending_idx
    ON escrow_settlements (status, created_at) WHERE status IN ('queued', 'submitting');
