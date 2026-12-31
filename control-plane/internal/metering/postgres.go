package metering

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/keyinforce"
)

// PostgresRepository implements Repository against migration 000016's
// metering_cursors/metering_evidence/invoice_lines/
// metering_evidence_rejections tables.
type PostgresRepository struct {
	pool *pgxpool.Pool
	// lifecycleSigners are the Control Plane's event log keys.
	lifecycleSigners [][]byte
}

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

// WithLifecycleSigners names the keys this Control Plane signs its event log
// with, and returns the repository. Without them no entry says when a workload
// ran, and it counts from its creation.
func (r *PostgresRepository) WithLifecycleSigners(keys ...[32]byte) *PostgresRepository {
	for _, key := range keys {
		r.lifecycleSigners = append(r.lifecycleSigners, key[:])
	}
	return r
}

func (r *PostgresRepository) ProviderPublicKey(ctx context.Context, providerID string) (ed25519.PublicKey, error) {
	var publicKey []byte
	var rotated, pending, unknown bool
	var checkedAt *time.Time
	err := r.pool.QueryRow(ctx, `SELECT COALESCE(present_public_key, public_key), (present_public_key IS NOT NULL AND present_public_key <> public_key), composite_key_pending, key_in_force_unknown, key_checked_at FROM providers WHERE provider_id = $1`, providerID).Scan(&publicKey, &rotated, &pending, &unknown, &checkedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrProviderNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := keyinforce.CheckInForce(rotated, pending, unknown, checkedAt, keyinforce.MaxAge(), time.Now()); err != nil {
		return nil, err
	}
	return ed25519.PublicKey(publicKey), nil
}

func (r *PostgresRepository) ProviderCompositeKey(ctx context.Context, providerID string) ([]byte, error) {
	var compositeKey []byte
	var rotated, pending, unknown bool
	var checkedAt *time.Time
	err := r.pool.QueryRow(ctx, `SELECT composite_public_key, (present_public_key IS NOT NULL AND present_public_key <> public_key), composite_key_pending, key_in_force_unknown, key_checked_at FROM providers WHERE provider_id = $1`, providerID).Scan(&compositeKey, &rotated, &pending, &unknown, &checkedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrProviderNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := keyinforce.CheckInForce(rotated, pending, unknown, checkedAt, keyinforce.MaxAge(), time.Now()); err != nil {
		return nil, err
	}
	return compositeKey, nil
}

// lifecycleEntries reads the workload's event log entries that say when it ran.
// Only entries signed by this Control Plane count: the log also holds entries
// that others signed.
func (r *PostgresRepository) lifecycleEntries(ctx context.Context, workloadID string) ([]lifecycleEntry, error) {
	rows, err := r.pool.Query(ctx, `SELECT event_type, recorded_at FROM event_log
		WHERE subject_type = $1 AND subject_id = $2 AND signer_public_key = ANY($3)
		  AND event_type IN ('SCHEDULING', 'DEPLOYING', 'RUNNING', 'STOPPED', 'FAILED')
		ORDER BY sequence`, string(eventlog.SubjectWorkloadLifecycle), []byte(workloadID), r.lifecycleSigners)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []lifecycleEntry
	for rows.Next() {
		var entry lifecycleEntry
		if err := rows.Scan(&entry.eventType, &entry.at); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func (r *PostgresRepository) Workload(ctx context.Context, workloadID string) (WorkloadRef, error) {
	var providerID *string
	var leaseID *int64
	var consumerID *string
	var createdAt time.Time
	var cpuMillicores, ramMB, storageGB, ingressMbps, egressMbps int64
	var id, state string
	var updatedAt time.Time
	var stopRequestedAt *time.Time
	err := r.pool.QueryRow(ctx, `SELECT workload_id::text, provider_id, lease_id, owner_id::text, created_at,
		state, updated_at, stop_requested_at,
		reserved_cpu_millicores, reserved_ram_mb, reserved_storage_gb, reserved_ingress_mbps, reserved_egress_mbps
		FROM workloads WHERE workload_id = $1`, workloadID).
		Scan(&id, &providerID, &leaseID, &consumerID, &createdAt, &state, &updatedAt, &stopRequestedAt,
			&cpuMillicores, &ramMB, &storageGB, &ingressMbps, &egressMbps)
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkloadRef{}, ErrWorkloadNotFound
	}
	if err != nil {
		return WorkloadRef{}, err
	}
	// The columns are never negative (migrations 000008 and 000010).
	ref := WorkloadRef{ConsumerID: consumerID, CreatedAt: createdAt, Reservation: Reservation{
		CPUMillicores: uint64(cpuMillicores), RAMMB: uint64(ramMB), StorageGB: uint64(storageGB),
		IngressMbps: uint64(ingressMbps), EgressMbps: uint64(egressMbps),
	}}
	if stopRequestedAt != nil {
		ref.StopRequestedAt = *stopRequestedAt
	}
	entries, err := r.lifecycleEntries(ctx, id)
	if err != nil {
		return WorkloadRef{}, err
	}
	ref.Runs = runsFrom(entries, createdAt, state, updatedAt)
	if providerID != nil {
		ref.ProviderID = *providerID
	}
	if leaseID != nil {
		ref.LeaseID = *leaseID
	}
	return ref, nil
}

// AcceptEvidence is the single atomic gate described on Repository's own
// doc comment: it locks this (provider, workload) pair's cursor row,
// decides accept/duplicate/conflicting/out-of-order under that lock,
// and -- only for a fresh, strictly increasing sequence -- advances the
// cursor and inserts the evidence + invoice-line rows, all inside one
// transaction. Two concurrent calls for the same workload cannot both
// observe "not yet seen": the second blocks on `FOR UPDATE` until the
// first commits, then re-reads the now-advanced cursor.
func (r *PostgresRepository) AcceptEvidence(ctx context.Context, request AcceptRequest) (Result, error) {
	if err := checkBigintRange(request); err != nil {
		return Result{}, err
	}

	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Result{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()

	if _, err := tx.Exec(ctx, `
		INSERT INTO metering_cursors (provider_id, workload_id, last_sequence)
		VALUES ($1, $2, 0)
		ON CONFLICT (provider_id, workload_id) DO NOTHING`,
		request.ProviderID, request.WorkloadID,
	); err != nil {
		return Result{}, err
	}
	var lastSequence int64
	if err := tx.QueryRow(ctx, `
		SELECT last_sequence FROM metering_cursors
		WHERE provider_id = $1 AND workload_id = $2 FOR UPDATE`,
		request.ProviderID, request.WorkloadID,
	).Scan(&lastSequence); err != nil {
		return Result{}, err
	}

	if int64(request.Sequence) <= lastSequence {
		result, err := r.classifyStaleSequence(ctx, tx, request)
		if err != nil {
			return Result{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Result{}, err
		}
		committed = true
		return result, nil
	}

	// The highest totals accepted for this lease and workload, which the cursor
	// lock above covers. The workload is part of the key so that a lease number
	// that starts again on a new chain does not inherit old totals. Returning
	// early rolls back.
	var cpu, ram, storage, network, egress, gpu int64
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(total_cpu_core_seconds), 0), COALESCE(MAX(total_ram_mb_seconds), 0),
		       COALESCE(MAX(total_storage_gb_seconds), 0),
		       COALESCE(MAX(total_network_egress_mb + total_network_ingress_mb), 0),
		       COALESCE(MAX(total_network_egress_mb), 0), COALESCE(MAX(total_gpu_seconds), 0)
		FROM metering_evidence
		WHERE provider_id = $1 AND lease_id = $2 AND workload_id = $3`,
		request.ProviderID, request.LeaseID, request.WorkloadID,
	).Scan(&cpu, &ram, &storage, &network, &egress, &gpu); err != nil {
		return Result{}, err
	}
	added, ok := request.Totals.Since(Usage{
		CPUCoreSeconds: uint64(cpu), RAMMBSeconds: uint64(ram), StorageGBSeconds: uint64(storage),
		NetworkEgressMB: uint64(egress), NetworkIngressMB: uint64(network - egress), GPUSeconds: uint64(gpu),
	})
	if !ok {
		return Result{Outcome: OutcomeTotalsDecreased}, nil
	}
	// The baseline the counters being charged start from: for each accepted
	// statement, the earlier of its period end and its receipt time, latest
	// across statements, read under the same cursor lock (MU7, MU7b). The
	// provider's date can only move the baseline earlier, never into the epoch.
	var previousAcceptedAt *time.Time
	if err := tx.QueryRow(ctx, `
		SELECT MAX(LEAST(period_end, received_at)) FROM metering_evidence
		WHERE provider_id = $1 AND lease_id = $2 AND workload_id = $3`,
		request.ProviderID, request.LeaseID, request.WorkloadID,
	).Scan(&previousAcceptedAt); err != nil {
		return Result{}, err
	}
	// MU4: a statement that moved no total is not stored, unless it is the
	// first one or a final one. Returning early rolls back, so the sequence
	// cursor does not move and the statement is not a rejection.
	if previousAcceptedAt != nil && added.IsZero() && !request.FinalStatement {
		return Result{Outcome: OutcomeUnchanged}, nil
	}
	// What is billed stays within the bound, both on the lease's totals and on
	// what this statement adds since the baseline. The signed totals are stored
	// as they are; the billed counters can be below what they added. A row
	// written before statements carried totals has zero totals and counts as
	// nothing billed.
	if request.Bound != nil {
		var billedCPU, billedRAM, billedStorage, billedNetwork, billedEgress, billedGPU int64
		if err := tx.QueryRow(ctx, `
			SELECT COALESCE(SUM(LEAST(cpu_core_seconds, total_cpu_core_seconds)), 0)::bigint,
			       COALESCE(SUM(LEAST(ram_mb_seconds, total_ram_mb_seconds)), 0)::bigint,
			       COALESCE(SUM(LEAST(storage_gb_seconds, total_storage_gb_seconds)), 0)::bigint,
			       COALESCE(SUM(LEAST(network_egress_mb + network_ingress_mb, total_network_egress_mb + total_network_ingress_mb)), 0)::bigint,
			       COALESCE(SUM(LEAST(network_egress_mb, total_network_egress_mb)), 0)::bigint,
			       COALESCE(SUM(LEAST(gpu_seconds, total_gpu_seconds)), 0)::bigint
			FROM metering_evidence
			WHERE provider_id = $1 AND lease_id = $2 AND workload_id = $3`,
			request.ProviderID, request.LeaseID, request.WorkloadID,
		).Scan(&billedCPU, &billedRAM, &billedStorage, &billedNetwork, &billedEgress, &billedGPU); err != nil {
			return Result{}, err
		}
		added = request.Totals.Billable(request.Bound.InAll(), Usage{
			CPUCoreSeconds: uint64(billedCPU), RAMMBSeconds: uint64(billedRAM), StorageGBSeconds: uint64(billedStorage),
			NetworkEgressMB: uint64(billedEgress), NetworkIngressMB: uint64(billedNetwork - billedEgress), GPUSeconds: uint64(billedGPU),
		}).AtMost(request.Bound.Since(previousAcceptedAt))
	}
	charge, err := request.Price(added, Baseline{PreviousAcceptedAt: previousAcceptedAt, WorkloadCreatedAt: request.WorkloadCreatedAt})
	if err != nil || !chargeFitsBigint(charge) {
		return Result{Outcome: OutcomeChargeOverflow}, nil
	}

	if _, err := tx.Exec(ctx, `
		UPDATE metering_cursors SET last_sequence = $3, updated_at = now()
		WHERE provider_id = $1 AND workload_id = $2`,
		request.ProviderID, request.WorkloadID, int64(request.Sequence),
	); err != nil {
		return Result{}, err
	}

	evidenceID := uuid.NewString()
	_, err = tx.Exec(ctx, `
		INSERT INTO metering_evidence (
			evidence_id, provider_id, workload_id, lease_id, sequence, period_start, period_end,
			metering_schema_version, cpu_core_seconds, ram_mb_seconds, storage_gb_seconds,
			network_egress_mb, network_ingress_mb, gpu_seconds, signature, evidence_hash,
			composite_signature, final_statement,
			total_cpu_core_seconds, total_ram_mb_seconds, total_storage_gb_seconds,
			total_network_egress_mb, total_network_ingress_mb, total_gpu_seconds
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)`,
		evidenceID, request.ProviderID, request.WorkloadID, request.LeaseID, int64(request.Sequence),
		request.PeriodStart, request.PeriodEnd, int32(request.SchemaVersion),
		int64(added.CPUCoreSeconds), int64(added.RAMMBSeconds), int64(added.StorageGBSeconds),
		int64(added.NetworkEgressMB), int64(added.NetworkIngressMB), int64(added.GPUSeconds),
		request.Signature, request.EvidenceHash[:], nilIfEmpty(request.CompositeSignature),
		request.FinalStatement,
		int64(request.Totals.CPUCoreSeconds), int64(request.Totals.RAMMBSeconds), int64(request.Totals.StorageGBSeconds),
		int64(request.Totals.NetworkEgressMB), int64(request.Totals.NetworkIngressMB), int64(request.Totals.GPUSeconds),
	)
	if err != nil {
		return Result{}, err
	}

	// MU4: a zero charge writes no invoice line. The evidence row is kept.
	var invoiceLineID string
	if charge.TotalAmount > 0 {
		var consumerID any
		if request.ConsumerID != nil {
			consumerID = *request.ConsumerID
		}
		invoiceLineID = uuid.NewString()
		_, err = tx.Exec(ctx, `
			INSERT INTO invoice_lines (
				invoice_line_id, evidence_id, provider_id, consumer_id, workload_id, lease_id, price_version,
				cpu_amount, ram_amount, storage_amount, network_amount, total_amount, evidence_hash
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
			invoiceLineID, evidenceID, request.ProviderID, consumerID, request.WorkloadID, request.LeaseID, int32(request.PriceVersion),
			int64(charge.CPUAmount), int64(charge.RAMAmount), int64(charge.StorageAmount),
			int64(charge.NetworkAmount), int64(charge.TotalAmount), request.EvidenceHash[:],
		)
		if err != nil {
			return Result{}, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return Result{}, err
	}
	committed = true
	return Result{
		Outcome: OutcomeAccepted, EvidenceID: evidenceID, InvoiceLineID: invoiceLineID,
		TotalAmount: charge.TotalAmount,
	}, nil
}

// classifyStaleSequence runs once AcceptEvidence's lock has confirmed
// `request.Sequence` is not a fresh advance: it distinguishes an exact,
// idempotent duplicate retry from conflicting evidence under the same
// sequence, from a plain out-of-order/replayed/regressed submission
// that never has a matching row at all.
func (r *PostgresRepository) classifyStaleSequence(ctx context.Context, tx pgx.Tx, request AcceptRequest) (Result, error) {
	var existingID string
	var existingHash []byte
	err := tx.QueryRow(ctx, `
		SELECT evidence_id, evidence_hash FROM metering_evidence
		WHERE provider_id = $1 AND workload_id = $2 AND sequence = $3`,
		request.ProviderID, request.WorkloadID, int64(request.Sequence),
	).Scan(&existingID, &existingHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return Result{Outcome: OutcomeOutOfOrder}, nil
	}
	if err != nil {
		return Result{}, err
	}
	if !bytes.Equal(existingHash, request.EvidenceHash[:]) {
		return Result{Outcome: OutcomeConflictingEvidence, EvidenceID: existingID}, nil
	}
	var invoiceLineID string
	var totalAmount int64
	err = tx.QueryRow(ctx, `
		SELECT invoice_line_id, total_amount FROM invoice_lines
		WHERE evidence_id = $1 AND supersedes_invoice_line_id IS NULL`,
		existingID,
	).Scan(&invoiceLineID, &totalAmount)
	if errors.Is(err, pgx.ErrNoRows) {
		// MU4: a zero-charge statement has evidence but no invoice line.
		return Result{Outcome: OutcomeDuplicate, EvidenceID: existingID}, nil
	}
	if err != nil {
		return Result{}, err
	}
	return Result{
		Outcome: OutcomeDuplicate, EvidenceID: existingID, InvoiceLineID: invoiceLineID,
		TotalAmount: uint64(totalAmount),
	}, nil
}

func (r *PostgresRepository) RecordRejection(ctx context.Context, rejection Rejection) error {
	var workloadID any
	if rejection.WorkloadID != nil {
		workloadID = *rejection.WorkloadID
	}
	var sequence any
	if rejection.Sequence != nil {
		sequence = int64(*rejection.Sequence)
	}
	var hash any
	if rejection.EvidenceHash != nil {
		hash = rejection.EvidenceHash[:]
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO metering_evidence_rejections (rejection_id, provider_id, workload_id, sequence, reason, detail, evidence_hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		uuid.NewString(), rejection.ProviderID, workloadID, sequence, rejection.Reason, rejection.Detail, hash,
	)
	return err
}

func (r *PostgresRepository) InvoiceLineExists(ctx context.Context, invoiceLineID string) (bool, error) {
	var exists bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM invoice_lines WHERE invoice_line_id = $1)`, invoiceLineID).Scan(&exists)
	return exists, err
}

// InsertDispute stores a dispute. When the same party already has an open
// dispute on the line, the database writes nothing (migration 000034) and that
// open dispute is returned with Reused set. A tenant at the open-dispute limit
// for this party gets ErrDisputeLimitReached.
func (r *PostgresRepository) InsertDispute(ctx context.Context, dispute Dispute) (Dispute, error) {
	dispute.DisputeID = uuid.NewString()
	err := r.pool.QueryRow(ctx, `
		INSERT INTO metering_disputes (dispute_id, invoice_line_id, raised_by, reason, status)
		VALUES ($1,$2,$3,$4,$5)
		RETURNING raised_at`,
		dispute.DisputeID, dispute.InvoiceLineID, string(dispute.RaisedBy), dispute.Reason, string(dispute.Status),
	).Scan(&dispute.RaisedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// The trigger skipped the insert: this party's open dispute is already there.
		return r.openDispute(ctx, dispute.InvoiceLineID, dispute.RaisedBy)
	}
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "P0001" && strings.Contains(pgErr.Message, "open dispute limit reached") {
			return Dispute{}, ErrDisputeLimitReached
		}
		return Dispute{}, err
	}
	return dispute, nil
}

// openDispute returns the open dispute that `party` has on a line, marked Reused.
func (r *PostgresRepository) openDispute(ctx context.Context, invoiceLineID string, party DisputeParty) (Dispute, error) {
	var dispute Dispute
	var raisedBy, status string
	err := r.pool.QueryRow(ctx, `
		SELECT dispute_id, invoice_line_id, raised_by, reason, status, raised_at
		FROM metering_disputes
		WHERE invoice_line_id = $1 AND status = 'open' AND raised_by = $2`,
		invoiceLineID, string(party),
	).Scan(&dispute.DisputeID, &dispute.InvoiceLineID, &raisedBy, &dispute.Reason, &status, &dispute.RaisedAt)
	if err != nil {
		return Dispute{}, err
	}
	dispute.RaisedBy = DisputeParty(raisedBy)
	dispute.Status = DisputeStatus(status)
	dispute.Reused = true
	return dispute, nil
}

// ResolutionRecorder writes the audit row of a resolution. It runs in the same
// transaction as the decision: if it fails, the decision is not made.
type ResolutionRecorder func(ctx context.Context, tx pgx.Tx) error

// ResolveDispute records the outcome of an open dispute, with the resolver and
// the time, in one transaction together with the recorder's row. It frees the
// dispute's slot under the limits; it does not move money. The tenant of the
// line cannot decide its dispute (ErrDisputeResolverIsConsumer). A dispute that
// is not open gets ErrDisputeNotOpen, an unknown id gets ErrDisputeNotFound.
func (r *PostgresRepository) ResolveDispute(ctx context.Context, disputeID string, outcome DisputeStatus, actorID string, record ResolutionRecorder) (Dispute, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Dispute{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // a no-op after Commit

	var consumerID string
	err = tx.QueryRow(ctx, `
		SELECT i.consumer_id::text
		FROM metering_disputes d
		JOIN invoice_lines i ON i.invoice_line_id = d.invoice_line_id
		WHERE d.dispute_id = $1`,
		disputeID,
	).Scan(&consumerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Dispute{}, ErrDisputeNotFound
	}
	if err != nil {
		return Dispute{}, err
	}
	if consumerID == actorID {
		return Dispute{}, ErrDisputeResolverIsConsumer
	}

	var dispute Dispute
	var raisedBy, status string
	err = tx.QueryRow(ctx, `
		UPDATE metering_disputes
		SET status = $2, resolved_at = now(), resolved_by = $3::uuid
		WHERE dispute_id = $1 AND status = 'open'
		RETURNING dispute_id, invoice_line_id, raised_by, reason, status, raised_at`,
		disputeID, string(outcome), actorID,
	).Scan(&dispute.DisputeID, &dispute.InvoiceLineID, &raisedBy, &dispute.Reason, &status, &dispute.RaisedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// The dispute exists (checked above), so no open row means it was resolved.
		return Dispute{}, ErrDisputeNotOpen
	}
	if err != nil {
		return Dispute{}, err
	}
	if record != nil {
		if err := record(ctx, tx); err != nil {
			return Dispute{}, fmt.Errorf("metering: recording the resolution: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Dispute{}, err
	}
	dispute.RaisedBy = DisputeParty(raisedBy)
	dispute.Status = DisputeStatus(status)
	return dispute, nil
}

func (r *PostgresRepository) GetDispute(ctx context.Context, disputeID string) (Dispute, error) {
	var dispute Dispute
	var raisedBy, status string
	err := r.pool.QueryRow(ctx, `
		SELECT dispute_id, invoice_line_id, raised_by, reason, status, raised_at
		FROM metering_disputes WHERE dispute_id = $1`,
		disputeID,
	).Scan(&dispute.DisputeID, &dispute.InvoiceLineID, &raisedBy, &dispute.Reason, &status, &dispute.RaisedAt)
	if err != nil {
		return Dispute{}, err
	}
	dispute.RaisedBy = DisputeParty(raisedBy)
	dispute.Status = DisputeStatus(status)
	return dispute, nil
}

func (r *PostgresRepository) ListDisputesForInvoiceLine(ctx context.Context, invoiceLineID string) ([]Dispute, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT dispute_id, invoice_line_id, raised_by, reason, status, raised_at
		FROM metering_disputes WHERE invoice_line_id = $1 ORDER BY raised_at`,
		invoiceLineID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var disputes []Dispute
	for rows.Next() {
		var dispute Dispute
		var raisedBy, status string
		if err := rows.Scan(&dispute.DisputeID, &dispute.InvoiceLineID, &raisedBy, &dispute.Reason, &status, &dispute.RaisedAt); err != nil {
			return nil, err
		}
		dispute.RaisedBy = DisputeParty(raisedBy)
		dispute.Status = DisputeStatus(status)
		disputes = append(disputes, dispute)
	}
	return disputes, rows.Err()
}

// checkBigintRange keeps a wire uint64 that does not fit Postgres'
// signed bigint columns from ever reaching an INSERT -- the same
// discipline workload_bandwidth_usage's RecordUsage already applies at
// its own uint64-on-the-wire/bigint-in-Postgres boundary, applied here
// before AcceptEvidence opens a transaction at all.
func checkBigintRange(request AcceptRequest) error {
	totals := request.Totals
	// The two network figures are added up, in Go and in SQL.
	if totals.NetworkEgressMB > math.MaxInt64 || totals.NetworkIngressMB > math.MaxInt64-totals.NetworkEgressMB {
		return fmt.Errorf("metering: network total exceeds bigint range")
	}
	values := []uint64{
		request.Sequence, totals.CPUCoreSeconds, totals.RAMMBSeconds, totals.StorageGBSeconds,
		totals.NetworkEgressMB, totals.NetworkIngressMB, totals.GPUSeconds,
	}
	for _, value := range values {
		if value > math.MaxInt64 {
			return fmt.Errorf("metering: value %d exceeds bigint range", value)
		}
	}
	return nil
}

func chargeFitsBigint(charge Charge) bool {
	for _, value := range []uint64{charge.CPUAmount, charge.RAMAmount, charge.StorageAmount, charge.NetworkAmount, charge.TotalAmount} {
		if value > math.MaxInt64 {
			return false
		}
	}
	return true
}

// nilIfEmpty stores an absent composite signature as SQL NULL.
func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// ListRunningWorkloads returns up to limit RUNNING workloads that hold a
// provider and whose workload_id sorts after afterWorkloadID. The text form of
// the id keeps the collector's cursor in step with this order.
func (r *PostgresRepository) ListRunningWorkloads(ctx context.Context, afterWorkloadID string, limit int) ([]RunningWorkload, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := r.pool.Query(ctx, `
		SELECT workload_id::text, provider_id
		FROM workloads
		WHERE state = 'RUNNING' AND provider_id IS NOT NULL AND workload_id::text > $1
		ORDER BY workload_id::text
		LIMIT $2`, afterWorkloadID, limit)
	if err != nil {
		return nil, err
	}
	return scanRunningWorkloads(rows)
}

// awaitsFinalStatement is a stopped workload w whose final statement is still
// asked for: its window f, joined by joinWindow, has time left.
var awaitsFinalStatement = `(w.state IN ('STOPPED', 'FAILED')
		  AND w.updated_at > now() - make_interval(secs => ` + finalStatementLimit + `)
		  AND COALESCE(f.open_seconds, 0) < ` + finalStatementGrace + `
		  AND NOT EXISTS (
		        SELECT 1 FROM metering_evidence e
		        WHERE e.workload_id = w.workload_id AND e.final_statement))`

const joinWindow = `LEFT JOIN final_statement_windows f
		  ON f.workload_id = w.workload_id AND f.stopped_at = w.updated_at`

var (
	finalStatementLimit = strconv.Itoa(FinalStatementLimitSeconds)
	finalStatementGrace = strconv.Itoa(FinalStatementGraceSeconds)
)

// CountFinalStatementWindows implements CollectableWorkloadLister. A provider is
// refused here exactly when keyinforce.CheckInForce refuses it: the chain was
// not read recently enough, or a rotation of its key is not settled. An Agent
// that does not answer is not refused, so its time counts. Every Control Plane
// on this database takes the rows in the same order, so two never wait for each
// other.
func (r *PostgresRepository) CountFinalStatementWindows(ctx context.Context, maxStep time.Duration) error {
	if _, err := r.pool.Exec(ctx, `DELETE FROM final_statement_windows WHERE stopped_at < now() - interval '2 days'`); err != nil {
		return err
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO final_statement_windows (workload_id, stopped_at, open_seconds, counted_at)
		SELECT w.workload_id, w.updated_at,
		       COALESCE(f.open_seconds, 0) + CASE
		         WHEN p.composite_key_pending OR p.key_in_force_unknown
		           OR ($1::float8 > 0 AND (p.key_checked_at IS NULL OR p.key_checked_at < now() - make_interval(secs => $1::float8)))
		         THEN 0
		         ELSE GREATEST(0, LEAST($2::float8, CEIL(EXTRACT(EPOCH FROM now() - COALESCE(f.counted_at, w.updated_at)))))
		       END,
		       now()
		FROM workloads w
		JOIN providers p ON p.provider_id = w.provider_id
		`+joinWindow+`
		WHERE `+awaitsFinalStatement+`
		ORDER BY w.workload_id
		ON CONFLICT (workload_id) DO UPDATE
		SET stopped_at = EXCLUDED.stopped_at, open_seconds = EXCLUDED.open_seconds, counted_at = EXCLUDED.counted_at`,
		keyinforce.MaxAge().Seconds(), maxStep.Seconds())
	return err
}

// LookupWorkloads returns the RUNNING or final-statement-eligible workloads
// among ids, with their providers (MU10). A retry the page no longer holds is
// looked up here, so it is not dropped just because the page moved on.
func (r *PostgresRepository) LookupWorkloads(ctx context.Context, ids []string) ([]RunningWorkload, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := r.pool.Query(ctx, `
		SELECT w.workload_id::text, w.provider_id
		FROM workloads w
		`+joinWindow+`
		WHERE w.provider_id IS NOT NULL
		  AND w.workload_id::text = ANY($1)
		  AND (w.state = 'RUNNING' OR `+awaitsFinalStatement+`)
		ORDER BY w.workload_id::text`, ids)
	if err != nil {
		return nil, err
	}
	return scanRunningWorkloads(rows)
}

// ListFinalStatementWorkloads returns up to limit workloads that left RUNNING
// with their window still open and no accepted final statement yet, whose
// workload_id sorts after afterWorkloadID. It pages by a cursor like
// ListRunningWorkloads (MU8): a provider that never answers cannot keep the
// same first rows in every sweep and starve the rest of the window.
func (r *PostgresRepository) ListFinalStatementWorkloads(ctx context.Context, afterWorkloadID string, limit int) ([]RunningWorkload, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := r.pool.Query(ctx, `
		SELECT w.workload_id::text, w.provider_id
		FROM workloads w
		`+joinWindow+`
		WHERE w.provider_id IS NOT NULL
		  AND w.workload_id::text > $1
		  AND `+awaitsFinalStatement+`
		ORDER BY w.workload_id::text
		LIMIT $2`, afterWorkloadID, limit)
	if err != nil {
		return nil, err
	}
	return scanRunningWorkloads(rows)
}

func scanRunningWorkloads(rows pgx.Rows) ([]RunningWorkload, error) {
	defer rows.Close()
	var workloads []RunningWorkload
	for rows.Next() {
		var workload RunningWorkload
		if err := rows.Scan(&workload.WorkloadID, &workload.ProviderID); err != nil {
			return nil, err
		}
		workloads = append(workloads, workload)
	}
	return workloads, rows.Err()
}
