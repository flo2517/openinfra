-- Service level indicators computed from the Control Plane's PostgreSQL
-- database (docs/slo/README.md). Read-only. Run with:
--
--   psql "$DATABASE_URL" -v window="'30 days'" -f docs/slo/queries.sql
--
-- A row with total = 0 means there is nothing to measure in the window, not
-- that the objective is met.
--
-- Lifecycle times come from the event log (ADR-039), which is on by default.
-- recorded_at is the Control Plane's clock and orders nothing; it is used
-- here only as a duration measurement.

\if :{?window}
\else
\set window '''30 days'''
\endif

\echo 'SLI-2 deployment delay (seconds): submission to confirmed RUNNING'
WITH first_running AS (
    SELECT convert_from(subject_id, 'UTF8') AS workload_id, min(recorded_at) AS running_at
    FROM event_log
    WHERE subject_type = 'WORKLOAD_LIFECYCLE' AND event_type = 'RUNNING'
    GROUP BY 1
), delay AS (
    SELECT extract(epoch FROM r.running_at - w.created_at) AS seconds
    FROM workloads w
    JOIN first_running r ON r.workload_id = w.workload_id::text
    WHERE w.created_at >= now() - (:window)::interval
)
SELECT count(*) AS total,
       percentile_disc(0.50) WITHIN GROUP (ORDER BY seconds) AS p50,
       percentile_disc(0.95) WITHIN GROUP (ORDER BY seconds) AS p95,
       percentile_disc(0.99) WITHIN GROUP (ORDER BY seconds) AS p99
FROM delay;

\echo 'SLI-3 deployment success ratio: workloads that reached RUNNING out of those that reached RUNNING or FAILED'
WITH outcome AS (
    SELECT w.workload_id,
           bool_or(e.event_type = 'RUNNING') AS ran,
           bool_or(e.event_type = 'FAILED') AS failed
    FROM workloads w
    JOIN event_log e
      ON e.subject_type = 'WORKLOAD_LIFECYCLE'
     AND convert_from(e.subject_id, 'UTF8') = w.workload_id::text
    WHERE w.created_at >= now() - (:window)::interval
    GROUP BY w.workload_id
)
SELECT count(*) AS total,
       count(*) FILTER (WHERE ran) AS reached_running,
       round(count(*) FILTER (WHERE ran)::numeric / nullif(count(*), 0), 4) AS ratio
FROM outcome
WHERE ran OR failed;

\echo 'SLI-4 interruption ratio: workloads that were RUNNING and then ended FAILED'
WITH outcome AS (
    SELECT w.workload_id,
           min(e.sequence) FILTER (WHERE e.event_type = 'RUNNING') AS ran_seq,
           max(e.sequence) FILTER (WHERE e.event_type = 'FAILED') AS failed_seq
    FROM workloads w
    JOIN event_log e
      ON e.subject_type = 'WORKLOAD_LIFECYCLE'
     AND convert_from(e.subject_id, 'UTF8') = w.workload_id::text
    WHERE w.created_at >= now() - (:window)::interval
    GROUP BY w.workload_id
)
SELECT count(*) AS total,
       count(*) FILTER (WHERE failed_seq > ran_seq) AS interrupted,
       round(count(*) FILTER (WHERE failed_seq > ran_seq)::numeric / nullif(count(*), 0), 4) AS ratio
FROM outcome
WHERE ran_seq IS NOT NULL;

\echo 'SLI-7 settlement delay (seconds): evidence queued to finalized on chain'
WITH delay AS (
    SELECT extract(epoch FROM updated_at - created_at) AS seconds
    FROM escrow_settlements
    WHERE status = 'finalized' AND created_at >= now() - (:window)::interval
)
SELECT count(*) AS total,
       percentile_disc(0.50) WITHIN GROUP (ORDER BY seconds) AS p50,
       percentile_disc(0.95) WITHIN GROUP (ORDER BY seconds) AS p95,
       percentile_disc(0.99) WITHIN GROUP (ORDER BY seconds) AS p99
FROM delay;

\echo 'SLI-8 settlement failure ratio: failed_terminal out of finalized and failed_terminal'
SELECT count(*) AS total,
       count(*) FILTER (WHERE status = 'failed_terminal') AS failed,
       round(count(*) FILTER (WHERE status = 'failed_terminal')::numeric / nullif(count(*), 0), 4) AS ratio
FROM escrow_settlements
WHERE status IN ('finalized', 'failed_terminal')
  AND created_at >= now() - (:window)::interval;
