package metering

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// What a consumer sees of a workload's usage (ADR-078 §5). A span is measured,
// with the counters read over it, or it is metering_unavailable, with no
// figure at all: a zero would read as measured idle use.
const (
	StatusMeasured    = "measured"
	StatusUnavailable = "metering_unavailable"
)

// unreadAfter is how long a running workload goes without a statement before
// the span is called unavailable: two missed readings.
const unreadAfter = 2 * collectorReadSpacing

// ErrWorkloadNotOwned answers for a workload that is absent or another's.
var ErrWorkloadNotOwned = errors.New("metering: workload not found")

// UsagePeriod is one span of a workload's usage. The counters are set only on
// a measured span, InvoiceLineID only when it was priced.
type UsagePeriod struct {
	From             time.Time `json:"from"`
	To               time.Time `json:"to"`
	Status           string    `json:"status"`
	CPUCoreSeconds   *uint64   `json:"cpu_core_seconds,omitempty"`
	RAMMBSeconds     *uint64   `json:"ram_mb_seconds,omitempty"`
	StorageGBSeconds *uint64   `json:"storage_gb_seconds,omitempty"`
	NetworkEgressMB  *uint64   `json:"network_egress_mb,omitempty"`
	NetworkIngressMB *uint64   `json:"network_ingress_mb,omitempty"`
	InvoiceLineID    string    `json:"invoice_line_id,omitempty"`
}

// statementRow is one accepted statement, with the time the one before it
// reached (nil for the first).
type statementRow struct {
	sequence                           uint64
	previous                           *time.Time
	at                                 time.Time
	cpu, ram, storage, egress, ingress uint64
	invoiceLineID                      string
}

// periodOf is the period of one statement. A span with a priced line, or with
// anything counted, is measured; it shows only what was read. The Agent does
// not measure storage or ingress, and Docker may give no memory breakdown: such
// a zero is left out. A zero of CPU or egress is shown when memory was read.
func periodOf(row statementRow, from time.Time) UsagePeriod {
	// An Agent with a late clock can date a statement before the one it follows.
	to := row.at
	if to.Before(from) {
		to = from
	}
	period := UsagePeriod{From: from.UTC(), To: to.UTC(), Status: StatusUnavailable}
	if row.invoiceLineID == "" && row.cpu == 0 && row.ram == 0 && row.storage == 0 && row.egress == 0 && row.ingress == 0 {
		return period
	}
	period.Status, period.InvoiceLineID = StatusMeasured, row.invoiceLineID
	counter := func(value uint64, zeroWasRead bool) *uint64 {
		if value == 0 && !zeroWasRead {
			return nil
		}
		return &value
	}
	read := row.ram > 0
	period.CPUCoreSeconds, period.RAMMBSeconds = counter(row.cpu, read), counter(row.ram, false)
	period.StorageGBSeconds = counter(row.storage, false)
	period.NetworkEgressMB, period.NetworkIngressMB = counter(row.egress, read), counter(row.ingress, false)
	return period
}

// unread is the time between from and to during which the workload ran, as one
// metering_unavailable period per run.
func unread(runs []Run, from, to time.Time) []UsagePeriod {
	var periods []UsagePeriod
	for _, run := range runs {
		start, end := from, to
		if run.From.After(start) {
			start = run.From
		}
		if !run.To.IsZero() && run.To.Before(end) {
			end = run.To
		}
		if end.After(start) {
			periods = append(periods, UsagePeriod{From: start.UTC(), To: end.UTC(), Status: StatusUnavailable})
		}
	}
	return periods
}

// periodsOf turns a page of statements into periods. runs says when the
// workload ran, as billing reads it (runsFrom): nothing outside them is called
// unavailable. previousPage is when the statements before this page reached.
// last is true on the final page, which also says what has not been read since.
// awaited is true while the final statement is still asked for.
func periodsOf(runs []Run, rows []statementRow, previousPage *time.Time, last, awaited bool, now time.Time) []UsagePeriod {
	periods := []UsagePeriod{}
	if len(runs) == 0 {
		return periods
	}
	reached := runs[0].From
	if previousPage != nil {
		reached = *previousPage
	}
	for _, row := range rows {
		from := reached
		if row.previous != nil {
			from = *row.previous
		}
		if period := periodOf(row, from); period.Status == StatusMeasured {
			periods = append(periods, period)
		} else {
			periods = append(periods, unread(runs, from, row.at)...)
		}
		if row.at.After(reached) {
			reached = row.at
		}
	}
	if !last {
		return periods
	}
	for i, run := range runs {
		start := reached
		if run.From.After(start) {
			start = run.From
		}
		switch {
		case run.To.IsZero():
			// Still running: unavailable after two missed readings.
			if now.Sub(start) > unreadAfter {
				periods = append(periods, unread([]Run{run}, start, now)...)
			}
		case awaited && i == len(runs)-1:
			// The statement may still come.
		case now.Sub(run.To) > FinalStatementGraceSeconds*time.Second && run.To.Sub(start) > stopMargin:
			periods = append(periods, unread([]Run{run}, start, run.To)...)
		}
	}
	return periods
}

// UsageTimelineFor returns a page of the usage of a workload that consumerID
// owns, oldest first, after the statement numbered after (0 for the start).
// next is the cursor of the following page, or 0.
func (r *PostgresRepository) UsageTimelineFor(ctx context.Context, consumerID, workloadID string, after uint64, limit int, now time.Time) (periods []UsagePeriod, next uint64, err error) {
	var createdAt, updatedAt time.Time
	var id, state string
	var hasContainer bool
	err = r.pool.QueryRow(ctx, `
		SELECT workload_id::text, created_at, updated_at, state, COALESCE(container_id, '') <> ''
		FROM workloads WHERE workload_id = $1 AND owner_id = $2`,
		workloadID, consumerID,
	).Scan(&id, &createdAt, &updatedAt, &state, &hasContainer)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, ErrWorkloadNotOwned
	}
	if err != nil {
		return nil, 0, err
	}
	result, err := r.pool.Query(ctx, `
		WITH statements AS (
			SELECT evidence_id, sequence, LEAST(period_end, received_at) AS at,
				MAX(LEAST(period_end, received_at)) OVER (ORDER BY sequence ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS previous,
				cpu_core_seconds, ram_mb_seconds, storage_gb_seconds, network_egress_mb, network_ingress_mb, final_statement
			FROM metering_evidence WHERE workload_id = $1)
		SELECT s.sequence, s.previous, s.at, s.cpu_core_seconds, s.ram_mb_seconds, s.storage_gb_seconds,
			s.network_egress_mb, s.network_ingress_mb,
			-- The original line: corrections are in the invoice view, and only it is indexed.
			COALESCE((SELECT i.invoice_line_id::text FROM invoice_lines i WHERE i.evidence_id = s.evidence_id
				AND i.supersedes_invoice_line_id IS NULL), '')
		FROM statements s WHERE s.sequence > $2 ORDER BY s.sequence LIMIT $3`,
		workloadID, int64(after), limit+1,
	)
	if err != nil {
		return nil, 0, err
	}
	defer result.Close()
	var rows []statementRow
	for result.Next() {
		var row statementRow
		if err := result.Scan(&row.sequence, &row.previous, &row.at, &row.cpu, &row.ram, &row.storage,
			&row.egress, &row.ingress, &row.invoiceLineID); err != nil {
			return nil, 0, err
		}
		rows = append(rows, row)
	}
	if err := result.Err(); err != nil {
		return nil, 0, err
	}
	last := len(rows) <= limit
	if !last {
		rows = rows[:limit]
		next = rows[limit-1].sequence
	}
	// What the statements before this page reached.
	var reached *time.Time
	if len(rows) == 0 {
		if err := r.pool.QueryRow(ctx, `SELECT MAX(LEAST(period_end, received_at)) FROM metering_evidence WHERE workload_id = $1`,
			workloadID).Scan(&reached); err != nil {
			return nil, 0, err
		}
	}
	// A workload that never had a container never ran.
	var runs []Run
	if hasContainer {
		entries, err := r.lifecycleEntries(ctx, id)
		if err != nil {
			return nil, 0, err
		}
		runs = runsFrom(entries, createdAt, state, updatedAt)
	}
	// Only a window that the collector counts says that the statement is awaited
	// for longer than the usual hour.
	var awaited bool
	if err := r.pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM workloads w `+joinWindow+`
			WHERE w.workload_id = $1 AND f.workload_id IS NOT NULL AND `+awaitsFinalStatement+`)`,
		workloadID).Scan(&awaited); err != nil {
		return nil, 0, err
	}
	return periodsOf(runs, rows, reached, last, awaited, now), next, nil
}
