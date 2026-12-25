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
	final                              bool
	invoiceLineID                      string
}

// timelineWorkload is what the workload's row says about when it ran.
type timelineWorkload struct {
	createdAt, updatedAt time.Time
	state                string
	hasContainer         bool
}

// periodsOf turns a page of statements into periods. A statement that added no
// CPU and no memory measured nothing: a running container always holds
// memory. last is true on the final page, which also says what has not been
// read since.
func periodsOf(workload timelineWorkload, rows []statementRow, previousPage *time.Time, final, last bool, now time.Time) []UsagePeriod {
	ended := workload.state == "STOPPED" || workload.state == "FAILED"
	periods := []UsagePeriod{}
	if !workload.hasContainer {
		return periods
	}
	clip := func(at time.Time) time.Time {
		if ended && at.After(workload.updatedAt) {
			return workload.updatedAt
		}
		return at
	}
	add := func(period UsagePeriod) {
		if period.To.After(period.From) || period.Status == StatusMeasured {
			periods = append(periods, period)
		}
	}
	reached := previousPage
	for i := range rows {
		row := rows[i]
		from := workload.createdAt
		if row.previous != nil {
			from = *row.previous
		}
		period := UsagePeriod{From: from.UTC(), To: clip(row.at).UTC(), Status: StatusUnavailable}
		if row.cpu > 0 || row.ram > 0 {
			period.Status = StatusMeasured
			period.CPUCoreSeconds, period.RAMMBSeconds, period.StorageGBSeconds = &row.cpu, &row.ram, &row.storage
			period.NetworkEgressMB, period.NetworkIngressMB = &row.egress, &row.ingress
			period.InvoiceLineID = row.invoiceLineID
		}
		add(period)
		reached = &row.at
		final = final || row.final
	}
	if !last || final {
		return periods
	}
	from := workload.createdAt
	if reached != nil {
		from = *reached
	}
	switch {
	case ended && now.Sub(workload.updatedAt) > FinalStatementGraceSeconds*time.Second:
		add(UsagePeriod{From: from.UTC(), To: workload.updatedAt.UTC(), Status: StatusUnavailable})
	case !ended && now.Sub(from) > unreadAfter:
		add(UsagePeriod{From: from.UTC(), To: now.UTC(), Status: StatusUnavailable})
	}
	return periods
}

// UsageTimelineFor returns a page of the usage of a workload that consumerID
// owns, oldest first, after the statement numbered after (0 for the start).
// next is the cursor of the following page, or 0.
func (r *PostgresRepository) UsageTimelineFor(ctx context.Context, consumerID, workloadID string, after uint64, limit int, now time.Time) (periods []UsagePeriod, next uint64, err error) {
	var workload timelineWorkload
	err = r.pool.QueryRow(ctx, `
		SELECT created_at, updated_at, state, COALESCE(container_id, '') <> ''
		FROM workloads WHERE workload_id = $1 AND owner_id = $2`,
		workloadID, consumerID,
	).Scan(&workload.createdAt, &workload.updatedAt, &workload.state, &workload.hasContainer)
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
			s.network_egress_mb, s.network_ingress_mb, s.final_statement,
			COALESCE((SELECT i.invoice_line_id::text FROM invoice_lines i WHERE i.evidence_id = s.evidence_id
				ORDER BY i.created_at DESC LIMIT 1), '')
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
			&row.egress, &row.ingress, &row.final, &row.invoiceLineID); err != nil {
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
	// A page past the final statement has no rows: it has nothing left to say.
	var final bool
	var reached *time.Time
	if len(rows) == 0 {
		if err := r.pool.QueryRow(ctx, `
			SELECT COALESCE(bool_or(final_statement), false), MAX(LEAST(period_end, received_at))
			FROM metering_evidence WHERE workload_id = $1`, workloadID,
		).Scan(&final, &reached); err != nil {
			return nil, 0, err
		}
	}
	return periodsOf(workload, rows, reached, final, last, now), next, nil
}
