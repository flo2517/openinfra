package metering

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ConsumerInvoiceLine is one invoice line as its consumer (the payer) sees it:
// the amounts, the evidence period they were computed from, and the evidence
// hash that ties them to the signed statement. Signatures and the provider's
// key material are not exposed here.
type ConsumerInvoiceLine struct {
	InvoiceLineID           string    `json:"invoice_line_id"`
	EvidenceID              string    `json:"evidence_id"`
	ProviderID              string    `json:"provider_id"`
	WorkloadID              string    `json:"workload_id"`
	LeaseID                 int64     `json:"lease_id"`
	PriceVersion            int32     `json:"price_version"`
	CPUAmount               int64     `json:"cpu_amount"`
	RAMAmount               int64     `json:"ram_amount"`
	StorageAmount           int64     `json:"storage_amount"`
	NetworkAmount           int64     `json:"network_amount"`
	TotalAmount             int64     `json:"total_amount"`
	EvidenceHash            string    `json:"evidence_hash"`
	SupersedesInvoiceLineID *string   `json:"supersedes_invoice_line_id,omitempty"`
	Sequence                int64     `json:"sequence"`
	PeriodStart             time.Time `json:"period_start"`
	PeriodEnd               time.Time `json:"period_end"`
	FinalStatement          bool      `json:"final_statement"`
	CreatedAt               time.Time `json:"created_at"`
}

// consumerInvoiceLineColumns is shared by the list and the single-line read so
// both decode the same shape.
const consumerInvoiceLineColumns = `
	i.invoice_line_id::text, i.evidence_id::text, i.provider_id, i.workload_id::text, i.lease_id,
	i.price_version, i.cpu_amount, i.ram_amount, i.storage_amount, i.network_amount, i.total_amount,
	i.evidence_hash, i.supersedes_invoice_line_id::text,
	e.sequence, e.period_start, e.period_end, e.final_statement, i.created_at`

type consumerLineScanner interface {
	Scan(dest ...any) error
}

func scanConsumerInvoiceLine(row consumerLineScanner) (ConsumerInvoiceLine, error) {
	var line ConsumerInvoiceLine
	var evidenceHash []byte
	err := row.Scan(
		&line.InvoiceLineID, &line.EvidenceID, &line.ProviderID, &line.WorkloadID, &line.LeaseID,
		&line.PriceVersion, &line.CPUAmount, &line.RAMAmount, &line.StorageAmount, &line.NetworkAmount, &line.TotalAmount,
		&evidenceHash, &line.SupersedesInvoiceLineID,
		&line.Sequence, &line.PeriodStart, &line.PeriodEnd, &line.FinalStatement, &line.CreatedAt,
	)
	if err != nil {
		return ConsumerInvoiceLine{}, err
	}
	line.EvidenceHash = "0x" + hex.EncodeToString(evidenceHash)
	return line, nil
}

// ListInvoiceLinesForConsumer returns one page of the invoice lines whose
// consumer is consumerID, in invoice_line_id order. afterID is the last id of
// the previous page ("" for the first page). Lines of other consumers are never
// returned, so the caller's identity is the only filter the page depends on.
func (r *PostgresRepository) ListInvoiceLinesForConsumer(ctx context.Context, consumerID, afterID string, limit int) ([]ConsumerInvoiceLine, error) {
	var after *string
	if afterID != "" {
		after = &afterID
	}
	rows, err := r.pool.Query(ctx, `
		SELECT `+consumerInvoiceLineColumns+`
		FROM invoice_lines i
		JOIN metering_evidence e ON e.evidence_id = i.evidence_id
		WHERE i.consumer_id = $1 AND ($2::uuid IS NULL OR i.invoice_line_id > $2::uuid)
		ORDER BY i.invoice_line_id
		LIMIT $3`,
		consumerID, after, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	lines := make([]ConsumerInvoiceLine, 0, limit)
	for rows.Next() {
		line, err := scanConsumerInvoiceLine(rows)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	return lines, rows.Err()
}

// ConsumerInvoiceLineFor returns one invoice line if consumerID is its consumer.
// A line that exists but belongs to someone else is reported as
// ErrInvoiceLineNotFound too, so the answer does not reveal other consumers'
// invoice ids.
func (r *PostgresRepository) ConsumerInvoiceLineFor(ctx context.Context, consumerID, invoiceLineID string) (ConsumerInvoiceLine, error) {
	line, err := scanConsumerInvoiceLine(r.pool.QueryRow(ctx, `
		SELECT `+consumerInvoiceLineColumns+`
		FROM invoice_lines i
		JOIN metering_evidence e ON e.evidence_id = i.evidence_id
		WHERE i.invoice_line_id = $1 AND i.consumer_id = $2`,
		invoiceLineID, consumerID,
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return ConsumerInvoiceLine{}, ErrInvoiceLineNotFound
	}
	return line, err
}
