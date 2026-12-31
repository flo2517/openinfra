-- An order sent to the chain's scheduler can be finalized after its workload
-- ended: the tenant asked for a stop meanwhile, or the retries ran out.
-- chain_order_sent_at is written before the order is sent. A STOPPED or FAILED
-- row that has it, but no lease_id, is looked up on the chain by the lease
-- janitor, which records the lease it finds or, once the order can no longer be
-- included, sets lease_released_at. chain_order_expires_after is the finalized
-- block that last question starts from.
ALTER TABLE workloads
    ADD COLUMN IF NOT EXISTS chain_order_sent_at timestamptz,
    ADD COLUMN IF NOT EXISTS chain_order_expires_after bigint;

-- An order may be under way for a row that is SCHEDULING during the upgrade.
UPDATE workloads SET chain_order_sent_at = now()
WHERE state = 'SCHEDULING' AND lease_id IS NULL AND chain_order_sent_at IS NULL;
