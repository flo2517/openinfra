package portal

import (
	"context"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5/pgxpool"
)

// schema is the Portal's own table. It is not part of the Control Plane's
// migrations: a Portal has its own database, and the table can be dropped.
const schema = `CREATE TABLE IF NOT EXISTS portal_leases (
	lease_id      numeric(20,0) PRIMARY KEY,
	signed_by     text NOT NULL,
	workload_id   text NOT NULL,
	provider_id   text NOT NULL,
	state         text NOT NULL,
	container_id  text NOT NULL,
	error_code    text NOT NULL,
	lease_state   text NOT NULL,
	stop_reason   text NOT NULL,
	who_asked     text NOT NULL,
	verdict       text NOT NULL,
	last_sequence numeric(20,0) NOT NULL,
	last_event_id text NOT NULL
)`

// Index is a Portal's PostgreSQL index.
type Index struct{ pool *pgxpool.Pool }

// NewIndex uses pool, which must be the Portal's own database.
func NewIndex(pool *pgxpool.Pool) *Index { return &Index{pool: pool} }

// Rebuild replaces the whole index with the rows derived from logs. Every log
// is verified before the first write and the replacement is one transaction,
// so a refused log leaves the index as it was.
func (index *Index) Rebuild(ctx context.Context, chain Chain, logs []Log, options Options) ([]Row, error) {
	rows, err := DeriveAll(ctx, chain, logs, options)
	if err != nil {
		return nil, err
	}
	tx, err := index.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("portal: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []string{schema, `LOCK TABLE portal_leases IN EXCLUSIVE MODE`, `DELETE FROM portal_leases`} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			return nil, fmt.Errorf("portal: clear the index: %w", err)
		}
	}
	for _, row := range rows {
		if _, err := tx.Exec(ctx, `
			INSERT INTO portal_leases (lease_id, signed_by, workload_id, provider_id, state, container_id, error_code,
			                           lease_state, stop_reason, who_asked, verdict, last_sequence, last_event_id)
			VALUES ($1::text::numeric,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::text::numeric,$13)`,
			strconv.FormatUint(row.LeaseID, 10), row.SignedBy, row.WorkloadID, row.ProviderID, row.State, row.ContainerID, row.ErrorCode,
			row.LeaseState, row.StopReason, row.WhoAsked, row.Verdict, strconv.FormatUint(row.LastSequence, 10), row.LastEventID); err != nil {
			return nil, fmt.Errorf("portal: index lease %d: %w", row.LeaseID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("portal: commit: %w", err)
	}
	return rows, nil
}

// Rows reads the whole index, in lease order.
func (index *Index) Rows(ctx context.Context) ([]Row, error) {
	result, err := index.pool.Query(ctx, `
		SELECT lease_id::text, signed_by, workload_id, provider_id, state, container_id, error_code,
		       lease_state, stop_reason, who_asked, verdict, last_sequence::text, last_event_id
		FROM portal_leases ORDER BY lease_id`)
	if err != nil {
		return nil, fmt.Errorf("portal: read the index: %w", err)
	}
	defer result.Close()
	var rows []Row
	for result.Next() {
		var row Row
		var leaseID, sequence string
		if err := result.Scan(&leaseID, &row.SignedBy, &row.WorkloadID, &row.ProviderID, &row.State, &row.ContainerID, &row.ErrorCode,
			&row.LeaseState, &row.StopReason, &row.WhoAsked, &row.Verdict, &sequence, &row.LastEventID); err != nil {
			return nil, fmt.Errorf("portal: read the index: %w", err)
		}
		if row.LeaseID, err = strconv.ParseUint(leaseID, 10, 64); err != nil {
			return nil, fmt.Errorf("portal: lease id: %w", err)
		}
		if row.LastSequence, err = strconv.ParseUint(sequence, 10, 64); err != nil {
			return nil, fmt.Errorf("portal: sequence: %w", err)
		}
		rows = append(rows, row)
	}
	return rows, result.Err()
}
