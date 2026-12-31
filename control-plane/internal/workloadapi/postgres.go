package workloadapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/projects"

	"github.com/openinfra/network/internal/eventlog"
)

type PostgresRepository struct {
	pool *pgxpool.Pool
	// eventLog/eventSigner are ADR-039's dual-write: nil by default, so
	// every existing test/deployment that predates ADR-039 is completely
	// unaffected -- see SetEventLog's doc comment. This is the governed
	// toggle ADR-039 §11 calls for ("a governed toggle... disables
	// event-log export to witnesses without affecting workloads-table
	// operation at all"): a Go-level, off-chain switch, not a new
	// on-chain governed boolean -- ADR-039 Decision §10 is explicit that
	// this design proposes no new pallet, no new runtime storage, and no
	// new extrinsic, so a chain-side toggle (the shape EscrowPaused/the
	// still-unimplemented OnChainSchedulingEnabled use for their own
	// pallets) is not an available option here without contradicting the
	// ADR's own stated scope. Flagged explicitly: this is a narrower,
	// simpler mechanism (a constructor-time value, not a live-toggleable
	// runtime flag) than "governed" might imply -- rotating it today means
	// a restart with SetEventLog called or not, not a live operator
	// command. A live-toggle admin surface is real, separable follow-up
	// work, not invented here.
	eventLog    *eventlog.PostgresRepository
	eventSigner eventlog.Signer
}

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

// SetEventLog enables ADR-039's dual-write: every BeginScheduling/
// AssignLease/MarkLeased/MarkDeploying/MarkRunning/MarkStopped/
// MarkFailed/RetryLater/ReconcileFromAgent call below additionally appends
// one signed event_log row, in the same Postgres transaction as its own
// workloads UPDATE, once this is called with non-nil arguments. Left unset (the
// zero *PostgresRepository's default, and every existing test/deployment
// that predates ADR-039), every method below takes its original,
// single-statement, non-transactional path -- the same SQL this file
// issued before ADR-039, with one deliberate exception: MarkLeased's
// UPDATE also writes the new nullable lease_block_hash column (the
// finalized block hash at which the lease was confirmed Active) on both
// paths, so the anchor survives a later toggle re-enable; no other
// statement differs. Disabling this dependency at startup is therefore a
// real, exercisable rollback (ADR-039 §11 Test 6), not just a claim.
func (r *PostgresRepository) SetEventLog(eventLog *eventlog.PostgresRepository, signer eventlog.Signer) {
	r.eventLog, r.eventSigner = eventLog, signer
}

// chainAnchorFromItem builds ADR-039 §5's ChainAnchor from whatever this
// workload's row already carries: LeaseBlockHash is set once, by
// MarkLeased, the moment EnsureLeaseCreated first confirms the lease
// (Created, or already Active) in finalized storage -- since ADR-045
// Amendment 2 the provider's own activate_lease comes later, after the
// Agent's deploy, and does not move this anchor -- and every later Mark*
// call for the same workload_id reads it back from the already-loaded Workload rather than
// re-deriving it -- see LeaseBlockHash's own doc comment (service.go) and
// migration 000024's identical reasoning on workloads.lease_block_hash.
// Returns nil before a lease exists (LeaseID == "") -- ADR-039 §5's
// honestly-named pre-lease gap: there is no chain fact to anchor against
// yet.
func chainAnchorFromItem(item Workload) *eventlog.ChainAnchor {
	if item.LeaseID == "" || item.LeaseBlockHash == ([32]byte{}) {
		return nil
	}
	leaseID, err := strconv.ParseUint(item.LeaseID, 10, 64)
	if err != nil {
		return nil
	}
	return &eventlog.ChainAnchor{LeaseID: leaseID, BlockHash: item.LeaseBlockHash}
}

// appendEvent is the shared tail of every dual-writing Mark*/BeginScheduling
// method below: called only after that method's own guarded UPDATE has
// already succeeded (RowsAffected == 1) inside tx -- see
// eventlog.PostgresRepository.head's doc comment for why that ordering is
// what makes the append itself race-free without any extra locking here.
// eventlog.ErrConflict is translated to this package's own ErrConflict so
// callers never need to know eventlog's error types.
func (r *PostgresRepository) appendEvent(ctx context.Context, tx pgx.Tx, item Workload, eventType string, payload []byte) error {
	if r.eventLog == nil {
		return nil
	}
	_, err := r.eventLog.AppendControlPlaneSigned(ctx, tx, r.eventSigner, eventlog.SubjectWorkloadLifecycle, []byte(item.WorkloadID), eventType, payload, chainAnchorFromItem(item))
	if errors.Is(err, eventlog.ErrConflict) {
		return ErrConflict
	}
	return err
}

// workloadSnapshot is a SNAPSHOT event's payload (ADR-039 §8): the
// subject's projected state at the moment it reached a terminal state,
// so a late or recovering witness can resume from the most recent
// verified snapshot instead of replaying from sequence 1. It is read
// from the workloads row *inside the same transaction* as the terminal
// transition, so it is the row's post-transition state by construction,
// not the worker's possibly-stale view of it.
//
// Deliberately not included, named rather than omitted silently:
//   - Definition: the tenant's request blob is input, not lifecycle
//     state; it lives in the authoritative workloads table, and it can
//     carry tenant-private fields -- ADR-039 §7's envelope encryption
//     exists for exactly that class of data, and no production caller
//     populates private fields today, so plaintext inclusion would be
//     a leak with no upside.
//   - last_error: the human-readable diagnostic is not part of the
//     Workload projection anywhere in this codebase today (error_code
//     is), and agent error strings can carry endpoints/identifiers; the
//     snapshot mirrors state, not diagnostics.
type workloadSnapshot struct {
	WorkloadID    string `json:"workload_id"`
	OwnerID       string `json:"owner_id,omitempty"`
	ProjectID     string `json:"project_id,omitempty"`
	State         string `json:"state"`
	Image         string `json:"image,omitempty"`
	VmImageSha256 string `json:"vm_image_sha256,omitempty"`
	ProviderID    string `json:"provider_id,omitempty"`
	LeaseID       string `json:"lease_id,omitempty"`
	ContainerID   string `json:"container_id,omitempty"`
	ErrorCode     string `json:"error_code,omitempty"`
	RequestHash   string `json:"request_hash"`
	ResourceHash  string `json:"resource_hash"`
	Version       int64  `json:"version"`
}

// appendTerminalSnapshot emits ADR-039 §8's signed SNAPSHOT event for a
// workload that has just reached a terminal state (STOPPED/FAILED). It
// runs inside the terminal transition's own transaction: the snapshot
// commits if and only if the transition did, and a rolled-back
// transition leaves no snapshot behind.
//
// Scope honestly stated: only terminal-state snapshots are emitted here.
// ADR-039 §8's alternative trigger -- "every SnapshotInterval events" --
// needs a tunable per-subject counter and no production subject grows
// fast enough to need it yet (a workload lifecycle is a bounded handful
// of events before its terminal snapshot); the interval-based trigger is
// tracked as follow-up work, named in the PR description, not silently
// claimed.
func (r *PostgresRepository) appendTerminalSnapshot(ctx context.Context, tx pgx.Tx, workloadID string) error {
	if r.eventLog == nil {
		return nil
	}
	row := tx.QueryRow(ctx, selectWorkload+` WHERE workload_id=$1`, workloadID)
	projected, err := scanWorkload(row)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(workloadSnapshot{
		WorkloadID:    projected.WorkloadID,
		OwnerID:       projected.OwnerID,
		ProjectID:     projected.ProjectID,
		State:         projected.State,
		Image:         projected.Image,
		VmImageSha256: projected.VmImageSha256,
		ProviderID:    projected.ProviderID,
		LeaseID:       projected.LeaseID,
		ContainerID:   projected.ContainerID,
		ErrorCode:     projected.ErrorCode,
		RequestHash:   hex.EncodeToString(projected.RequestHash[:]),
		ResourceHash:  hex.EncodeToString(projected.ResourceHash[:]),
		Version:       projected.Version,
	})
	if err != nil {
		return err
	}
	_, err = r.eventLog.AppendControlPlaneSigned(ctx, tx, r.eventSigner, eventlog.SubjectWorkloadLifecycle, []byte(workloadID), "SNAPSHOT", payload, chainAnchorFromItem(projected))
	if errors.Is(err, eventlog.ErrConflict) {
		return ErrConflict
	}
	return err
}

func (r *PostgresRepository) CreateOrGet(ctx context.Context, candidate Workload, maxActive int) (Workload, error) {
	if maxActive < 1 {
		return Workload{}, fmt.Errorf("max active workloads per owner must be at least 1, got %d", maxActive)
	}
	if candidate.OwnerID == "" {
		return Workload{}, errors.New("workload owner is required")
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Workload{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize every submission by this owner. The replay lookup, the
	// active-count check and the insert below must form one unit: without
	// the lock, two parallel submissions could both count 15 active rows
	// and both insert the 16th. The lock is transaction-scoped, so it is
	// released on commit or rollback, and it is taken before any row is
	// read, so a replay from the same owner also waits for the first
	// submission to commit. The key is namespaced so it cannot collide
	// with other advisory-lock users in this database.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "workloadapi.quota:"+candidate.OwnerID); err != nil {
		return Workload{}, err
	}

	// An idempotent replay never consumes quota: a retried submission
	// that already committed returns the stored row even at the limit.
	existing, err := scanWorkload(tx.QueryRow(ctx, selectWorkload+` WHERE request_id=$1`, candidate.RequestID))
	switch {
	case err == nil:
		if err := replayError(existing, candidate); err != nil {
			return Workload{}, err
		}
		return existing, nil
	case errors.Is(err, ErrNotFound):
	default:
		return Workload{}, err
	}

	var active int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM workloads WHERE owner_id=$1 AND (state NOT IN ('STOPPED','COMPLETED','FAILED') OR `+holdsOpenLeaseSQL+`)`, candidate.OwnerID).Scan(&active); err != nil {
		return Workload{}, err
	}
	if active >= int64(maxActive) {
		return Workload{}, fmt.Errorf("%w: owner already has %d active workloads (limit %d)", ErrQuotaExceeded, active, maxActive)
	}

	// The project's quota is checked here, in the transaction that inserts the workload, under the project's quota
	// row lock: a submission in the same project waits for this one to commit, and then counts it.
	if candidate.ProjectID != "" {
		err := projects.CheckQuotaIn(ctx, tx, candidate.ProjectID, projects.Usage{
			CPUMillicores: candidate.ReservedCPUMillicores,
			RAMMB:         candidate.ReservedRAMMB,
			StorageGB:     candidate.ReservedStorageGB,
			Workloads:     1,
		})
		if errors.Is(err, projects.ErrQuotaExceeded) {
			return Workload{}, fmt.Errorf("%w: %v", ErrQuotaExceeded, err)
		}
		if err != nil {
			return Workload{}, err
		}
	}

	command, err := tx.Exec(ctx, `INSERT INTO workloads (workload_id, request_id, owner_id, project_id, request_hash, definition, image, vm_image_sha256, state, created_at, updated_at, reserved_cpu_millicores, reserved_ram_mb, reserved_storage_gb, reserved_ingress_mbps, reserved_egress_mbps) VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''),$9,$10,$11,$12,$13,$14,$15,$16) ON CONFLICT DO NOTHING`, candidate.WorkloadID, candidate.RequestID, candidate.OwnerID, nullableID(candidate.ProjectID), candidate.RequestHash[:], candidate.Definition, candidate.Image, candidate.VmImageSha256, candidate.State, candidate.CreatedAt, candidate.UpdatedAt, candidate.ReservedCPUMillicores, candidate.ReservedRAMMB, candidate.ReservedStorageGB, candidate.ReservedIngressMbps, candidate.ReservedEgressMbps)
	if err != nil {
		return Workload{}, err
	}
	if command.RowsAffected() == 1 {
		if err := tx.Commit(ctx); err != nil {
			return Workload{}, err
		}
		return candidate, nil
	}
	// The insert conflicted with a row the lookup above did not see: a
	// concurrent request from another owner reusing this request_id, or a
	// reused workload_id. Resolve it exactly as a replay, and let the
	// deferred rollback discard the transaction.
	stored, err := scanWorkload(tx.QueryRow(ctx, selectWorkload+` WHERE request_id=$1`, candidate.RequestID))
	if errors.Is(err, ErrNotFound) {
		return Workload{}, ErrConflict
	}
	if err != nil {
		return Workload{}, err
	}
	if err := replayError(stored, candidate); err != nil {
		return Workload{}, err
	}
	return stored, nil
}

// replayError decides whether stored, the row already holding
// candidate.RequestID, is an idempotent replay of candidate. It returns nil
// only for a true replay; anything else is ErrConflict.
func replayError(stored, candidate Workload) error {
	// The owner_id/project_id comparisons matter as much as the others:
	// request_id is globally unique, not per-tenant, so without them a
	// second tenant (or a second project) who happens to reuse (or guess)
	// another tenant's request_id would be handed back that tenant's
	// workload_id/definition/image as if it were an idempotent replay of
	// their own call.
	if stored.RequestHash != candidate.RequestHash || stored.WorkloadID != candidate.WorkloadID || stored.OwnerID != candidate.OwnerID || stored.ProjectID != candidate.ProjectID || !bytes.Equal(stored.Definition, candidate.Definition) || stored.Image != candidate.Image || stored.VmImageSha256 != candidate.VmImageSha256 {
		return ErrConflict
	}
	return nil
}

// nullableID converts an empty-string ID (this package's convention for
// "absent", e.g. Workload.ProjectID when a workload was not created
// through the OpenStack surface) into a genuine SQL NULL, so it can be
// bound against a nullable `uuid` column -- passing "" directly would fail
// uuid parsing instead of storing NULL.
func nullableID(id string) *string {
	if id == "" {
		return nil
	}
	return &id
}

func (r *PostgresRepository) Get(ctx context.Context, workloadID, ownerID string) (Workload, error) {
	return scanWorkload(r.pool.QueryRow(ctx, selectWorkload+` WHERE workload_id=$1 AND owner_id=$2`, workloadID, ownerID))
}

// GetByProject is Get's project-scoped counterpart, for
// internal/openstackapi/nova (ADR-031 §3's "every OpenStack-facing query
// scopes by project_id the same literal way internal/workloadapi already
// scopes by owner_id"). A workload belonging to a different project (or
// not created through the OpenStack surface at all, ProjectID = "") is
// indistinguishable from a nonexistent one -- the same no-existence-oracle
// posture Get's owner_id scoping already provides for OwnerID.
func (r *PostgresRepository) GetByProject(ctx context.Context, workloadID, projectID string) (Workload, error) {
	return scanWorkload(r.pool.QueryRow(ctx, selectWorkload+` WHERE workload_id=$1 AND project_id=$2`, workloadID, projectID))
}

// ListByProject lists every workload scoped to projectID, most recent
// first -- the project-scoped counterpart to internal/dashboard's own
// owner-scoped `myWorkloads` query, backing GET
// /v2.1/{project_id}/servers.
func (r *PostgresRepository) ListByProject(ctx context.Context, projectID string) ([]Workload, error) {
	rows, err := r.pool.Query(ctx, selectWorkload+` WHERE project_id=$1 ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var workloads []Workload
	for rows.Next() {
		workload, err := scanWorkload(rows)
		if err != nil {
			return nil, err
		}
		workloads = append(workloads, workload)
	}
	return workloads, rows.Err()
}

// holdsOpenLeaseSQL is the one rule for when a workload still holds its owner's
// quota place and its provider's reserved capacity: its lease is open on the
// chain (not yet released), which is the case for a FAILED workload, and for a
// STOPPED one whose close was deferred. An order sent to the chain that has no
// lease recorded yet counts too, until the janitor knows what became of it.
// Every quota count and capacity sum uses this rule, so they cannot drift apart.
const holdsOpenLeaseSQL = `((state = 'FAILED' OR (state = 'STOPPED' AND lease_close_deferred)) AND (lease_id IS NOT NULL OR chain_order_sent_at IS NOT NULL) AND lease_released_at IS NULL)`

// ProviderReservedTotals sums reserved_cpu_millicores/ram_mb/storage_gb/
// ingress_mbps/egress_mbps across every currently-open workload assigned
// to providerID -- the exact aggregate AssignLease's own atomic capacity
// check already computes inline (see that method's doc comment). Exported
// as a read-only helper so a caller outside the commit path (e.g.
// internal/openstackapi/nova's Placement-shaped "resource provider usage"
// endpoint) can report the same "how much is committed against this
// provider" figure without duplicating or drifting from that query.
func (r *PostgresRepository) ProviderReservedTotals(ctx context.Context, providerID string) (cpuMillicores, ramMB, storageGB, ingressMbps, egressMbps int64, err error) {
	err = r.pool.QueryRow(ctx, `
		SELECT COALESCE(SUM(reserved_cpu_millicores), 0), COALESCE(SUM(reserved_ram_mb), 0), COALESCE(SUM(reserved_storage_gb), 0),
		       COALESCE(SUM(reserved_ingress_mbps), 0), COALESCE(SUM(reserved_egress_mbps), 0)
		FROM workloads
		WHERE provider_id = $1 AND (state IN ('LEASE_PENDING', 'LEASED', 'DEPLOYING', 'STOPPING', 'RUNNING') OR `+holdsOpenLeaseSQL+`)`,
		providerID).Scan(&cpuMillicores, &ramMB, &storageGB, &ingressMbps, &egressMbps)
	return
}

func (r *PostgresRepository) RequestStop(ctx context.Context, workloadID, requestID, ownerID string, now time.Time) (Workload, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Workload{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Filtering by owner_id here, not just workload_id, means a non-owner
	// never takes the FOR UPDATE row lock on someone else's workload
	// either -- a fetch-then-compare in Go would still briefly lock a row
	// the caller has no right to touch.
	stored, err := scanWorkload(tx.QueryRow(ctx, selectWorkload+` WHERE workload_id=$1 AND owner_id=$2 FOR UPDATE`, workloadID, ownerID))
	if err != nil {
		return Workload{}, err
	}
	if stored.StopRequestID != "" && stored.StopRequestID != requestID {
		return Workload{}, ErrConflict
	}
	if stored.StopRequestID == "" {
		state := stored.State
		switch state {
		case "STOPPED", "COMPLETED", "FAILED":
		default:
			state = "STOPPING"
		}
		command, updateErr := tx.Exec(ctx, `UPDATE workloads SET stop_request_id=$2, stop_requested_at=$3, state=$4, keep_data_stop_due_at=CASE WHEN state='FAILED' AND provider_id IS NOT NULL THEN now() END, version=version+1, updated_at=$3, attempt_count=0, next_attempt_at=NULL, first_refusal_at=NULL, error_code=NULL, last_error=NULL, worker_id=NULL, worker_lease_until=NULL WHERE workload_id=$1 AND stop_request_id IS NULL`, workloadID, requestID, now, state)
		if updateErr != nil {
			var postgresError *pgconn.PgError
			if errors.As(updateErr, &postgresError) && postgresError.Code == "23505" {
				return Workload{}, ErrConflict
			}
			return Workload{}, updateErr
		}
		if command.RowsAffected() != 1 {
			return Workload{}, ErrConflict
		}
		stored.State = state
		stored.StopRequestID = requestID
		stored.UpdatedAt = now
		stored.AttemptCount = 0
	}
	if err := tx.Commit(ctx); err != nil {
		return Workload{}, err
	}
	return stored, nil
}

// RequestStopByProject is RequestStop's project-scoped counterpart, for
// internal/openstackapi/nova's DELETE /v2.1/{project_id}/servers/{id} --
// identical logic, just scoped by project_id instead of owner_id (see
// GetByProject's doc comment for why that is the correct substitution,
// not an addition alongside owner_id: a Nova server's caller is
// identified by which project their token is scoped to, not by which
// individual user created it -- any member of the project may stop it).
func (r *PostgresRepository) RequestStopByProject(ctx context.Context, workloadID, requestID, projectID string, now time.Time) (Workload, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Workload{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	stored, err := scanWorkload(tx.QueryRow(ctx, selectWorkload+` WHERE workload_id=$1 AND project_id=$2 FOR UPDATE`, workloadID, projectID))
	if err != nil {
		return Workload{}, err
	}
	if stored.StopRequestID != "" && stored.StopRequestID != requestID {
		return Workload{}, ErrConflict
	}
	if stored.StopRequestID == "" {
		state := stored.State
		switch state {
		case "STOPPED", "COMPLETED", "FAILED":
		default:
			state = "STOPPING"
		}
		command, updateErr := tx.Exec(ctx, `UPDATE workloads SET stop_request_id=$2, stop_requested_at=$3, state=$4, keep_data_stop_due_at=CASE WHEN state='FAILED' AND provider_id IS NOT NULL THEN now() END, version=version+1, updated_at=$3, attempt_count=0, next_attempt_at=NULL, first_refusal_at=NULL, error_code=NULL, last_error=NULL, worker_id=NULL, worker_lease_until=NULL WHERE workload_id=$1 AND stop_request_id IS NULL`, workloadID, requestID, now, state)
		if updateErr != nil {
			var postgresError *pgconn.PgError
			if errors.As(updateErr, &postgresError) && postgresError.Code == "23505" {
				return Workload{}, ErrConflict
			}
			return Workload{}, updateErr
		}
		if command.RowsAffected() != 1 {
			return Workload{}, ErrConflict
		}
		stored.State = state
		stored.StopRequestID = requestID
		stored.UpdatedAt = now
		stored.AttemptCount = 0
	}
	if err := tx.Commit(ctx); err != nil {
		return Workload{}, err
	}
	return stored, nil
}

func (r *PostgresRepository) byRequestID(ctx context.Context, requestID string) (Workload, error) {
	return scanWorkload(r.pool.QueryRow(ctx, selectWorkload+` WHERE request_id=$1`, requestID))
}

func (r *PostgresRepository) ClaimNext(ctx context.Context, workerID string, lease time.Duration) (Workload, error) {
	if workerID == "" || lease <= 0 {
		return Workload{}, errors.New("worker id and positive claim duration are required")
	}
	query := `WITH candidate AS (
		SELECT workload_id FROM workloads
		WHERE state IN ('REQUESTED','SCHEDULING','LEASE_PENDING','LEASED','DEPLOYING','STOPPING')
		  AND (next_attempt_at IS NULL OR next_attempt_at <= now())
		  AND (worker_lease_until IS NULL OR worker_lease_until <= now())
		ORDER BY created_at
		FOR UPDATE SKIP LOCKED
		LIMIT 1
	)
	UPDATE workloads AS w
	SET worker_id=$1, worker_lease_until=now()+$2::interval, version=w.version+1
	FROM candidate
	WHERE w.workload_id=candidate.workload_id
	RETURNING ` + returningWorkload
	return scanWorkload(r.pool.QueryRow(ctx, query, workerID, lease.String()))
}

const markDeployingSQL = `UPDATE workloads SET state='DEPLOYING',version=version+1,updated_at=now(),worker_id=NULL,worker_lease_until=NULL WHERE workload_id=$1 AND state='LEASED' AND lease_id=$2 AND version=$3 AND worker_id=$4 AND worker_lease_until>now()`

func (r *PostgresRepository) MarkDeploying(ctx context.Context, item Workload, leaseID uint64) error {
	if r.eventLog == nil {
		command, err := r.pool.Exec(ctx, markDeployingSQL, item.WorkloadID, leaseID, item.Version, item.WorkerID)
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, markDeployingSQL, item.WorkloadID, leaseID, item.Version, item.WorkerID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	if err := r.appendEvent(ctx, tx, item, "DEPLOYING", nil); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const markRunningSQL = `UPDATE workloads SET state='RUNNING',container_id=$2,version=version+1,updated_at=now(),next_attempt_at=NULL,first_refusal_at=NULL,error_code=NULL,last_error=NULL,worker_id=NULL,worker_lease_until=NULL WHERE workload_id=$1 AND state='DEPLOYING' AND version=$3 AND worker_id=$4 AND worker_lease_until>now()`

func (r *PostgresRepository) MarkRunning(ctx context.Context, item Workload, containerID string) error {
	if containerID == "" {
		return errors.New("container id is required")
	}
	if r.eventLog == nil {
		command, err := r.pool.Exec(ctx, markRunningSQL, item.WorkloadID, containerID, item.Version, item.WorkerID)
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, markRunningSQL, item.WorkloadID, containerID, item.Version, item.WorkerID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	if err := r.appendEvent(ctx, tx, item, "RUNNING", []byte(containerID)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// The worker has just seen the lease end, so the janitor has nothing left to do.
const markStoppedSQL = `UPDATE workloads SET state='STOPPED',version=version+1,updated_at=now(),lease_released_at=now(),next_attempt_at=NULL,error_code=NULL,last_error=NULL,worker_id=NULL,worker_lease_until=NULL WHERE workload_id=$1 AND state='STOPPING' AND lease_id IS NOT DISTINCT FROM $2 AND version=$3 AND worker_id=$4 AND worker_lease_until>now()`

// markStoppedDeferredSQL is markStoppedSQL for a stop whose lease the chain still reads
// as Created: the workload is STOPPED and the lease is marked for the janitor to close.
const markStoppedDeferredSQL = `UPDATE workloads SET state='STOPPED',lease_close_deferred=true,version=version+1,updated_at=now(),next_attempt_at=NULL,error_code=NULL,last_error=NULL,worker_id=NULL,worker_lease_until=NULL WHERE workload_id=$1 AND state='STOPPING' AND lease_id IS NOT DISTINCT FROM $2 AND version=$3 AND worker_id=$4 AND worker_lease_until>now()`

// markStoppedWithoutLeaseSQL is markStoppedSQL for a row with no lease recorded ($2 is NULL).
// When an order was sent to the chain, its lease may still appear: the row then stays open for the janitor.
const markStoppedWithoutLeaseSQL = `UPDATE workloads SET state='STOPPED',lease_close_deferred=(chain_order_sent_at IS NOT NULL),version=version+1,updated_at=now(),lease_released_at=CASE WHEN chain_order_sent_at IS NULL THEN now() END,next_attempt_at=NULL,error_code=NULL,last_error=NULL,worker_id=NULL,worker_lease_until=NULL WHERE workload_id=$1 AND state='STOPPING' AND lease_id IS NOT DISTINCT FROM $2 AND version=$3 AND worker_id=$4 AND worker_lease_until>now()`

func (r *PostgresRepository) MarkStopped(ctx context.Context, item Workload, leaseID uint64) error {
	return r.markStopped(ctx, item, &leaseID, markStoppedSQL)
}

// MarkStoppedWithoutLease completes a stop requested before a lease was
// recorded. It applies only while the row's lease_id is still NULL, and
// records the same events as MarkStopped. If an order was sent to the chain
// for it, the janitor still has to find out what became of it
// (ListUnresolvedOrders).
func (r *PostgresRepository) MarkStoppedWithoutLease(ctx context.Context, item Workload) error {
	return r.markStopped(ctx, item, nil, markStoppedWithoutLeaseSQL)
}

// markStopped is the shared STOPPING -> STOPPED transition; a nil leaseID
// matches only a row with no lease.
func (r *PostgresRepository) markStopped(ctx context.Context, item Workload, leaseID *uint64, stopSQL string) error {
	if r.eventLog == nil {
		command, err := r.pool.Exec(ctx, stopSQL, item.WorkloadID, leaseID, item.Version, item.WorkerID)
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, stopSQL, item.WorkloadID, leaseID, item.Version, item.WorkerID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	if err := r.appendEvent(ctx, tx, item, "STOPPED", nil); err != nil {
		return err
	}
	// ADR-039 §8: STOPPED is a terminal state -- emit the signed
	// snapshot a recovering witness resumes from, in this same tx.
	if err := r.appendTerminalSnapshot(ctx, tx, item.WorkloadID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const (
	// reconcileFailedSQL is ReconcileFromAgent's errorCode-non-empty (FAILED)
	// variant; reconcileSQL is the RUNNING/STOPPED variant. Both are
	// package-level constants so the SetEventLog-off path (pool) and the
	// dual-write path (tx) run byte-identical SQL from one definition --
	// see reconcileFromAgentExec.
	reconcileFailedSQL = `UPDATE workloads SET state=$1, error_code=$2, last_error=$3, version=version+1, updated_at=now(), next_attempt_at=NULL, worker_id=NULL, worker_lease_until=NULL WHERE workload_id=$4 AND provider_id=$5 AND state=ANY($6)`
	//
	// A FAILED row leaves that state only as runsAgainSQL allows. Its attempts
	// start from zero, since the orchestrator may have to deploy it again.
	//
	// One that the Agent ended by itself keeps its place while its lease is open on
	// the chain, like a stop whose close was deferred.
	reconcileSQL = `UPDATE workloads SET state=$1, lease_close_deferred=(lease_close_deferred OR ($1='STOPPED' AND lease_id IS NOT NULL AND lease_released_at IS NULL)), container_id=COALESCE(NULLIF($2,''), container_id), error_code=NULL, last_error=NULL, attempt_count=CASE WHEN state='FAILED' THEN 0 ELSE attempt_count END, version=version+1, updated_at=now(), next_attempt_at=NULL, first_refusal_at=NULL, worker_id=NULL, worker_lease_until=NULL WHERE workload_id=$3 AND provider_id=$4 AND state=ANY($5) AND (state<>'FAILED' OR ` + runsAgainSQL + `)`

	// runsAgainSQL is a workload that only its Agent reported failed or lost, so
	// it may run again: nobody asked for its stop and its lease was not given
	// back. The delay bounds how many signed events a provider whose reports
	// keep changing can cause.
	runsAgainSQL = `(state='FAILED' AND error_code IN ('AGENT_REPORTED_FAILED','AGENT_REPORTED_LOST') AND stop_request_id IS NULL AND lease_id IS NOT NULL AND lease_released_at IS NULL AND updated_at <= now() - interval '3 minutes')`
)

// workloadExecer is the Exec surface both *pgxpool.Pool and pgx.Tx satisfy,
// so ReconcileFromAgent's transition UPDATE exists exactly once and runs
// against either the pool (SetEventLog off) or the dual-write transaction
// (on) -- the same shape internal/eventlog's execer uses for RecordRejection.
type workloadExecer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func reconcileFromAgentExec(ctx context.Context, exec workloadExecer, workloadID, providerID string, fromStates []string, toState, containerID, errorCode string) (bool, error) {
	if errorCode != "" {
		command, err := exec.Exec(ctx, reconcileFailedSQL, toState, errorCode, "Agent reported "+errorCode, workloadID, providerID, fromStates)
		if err != nil {
			return false, err
		}
		return command.RowsAffected() == 1, nil
	}
	command, err := exec.Exec(ctx, reconcileSQL, toState, containerID, workloadID, providerID, fromStates)
	if err != nil {
		return false, err
	}
	return command.RowsAffected() == 1, nil
}

// ReconcileFromAgent implements Repository.ReconcileFromAgent (ADR-028
// §4). Both providerID and fromStates are part of the WHERE clause, not a
// fetch-then-compare in Go: an Agent can only ever reconcile a row it
// still owns, and only out of the exact precondition state
// reconciliationTransition selected for this phase. errorCode/last_error
// are set only for a FAILED transition (errorCode non-empty); a
// successful RUNNING/STOPPED transition instead clears them, matching
// MarkRunning/MarkStopped's own convention of clearing stale
// error/retry state on a forward transition. worker_id/worker_lease_until
// are always cleared: this write did not come from a worker claim, and
// leaving a stale claim in place could block the next legitimate
// ClaimNext for no reason.
//
// With SetEventLog enabled, the transition and its event_log append share
// one transaction -- ADR-039's dual-write, issue #209: before that fix the
// reconciler was the one lifecycle path that moved workloads without
// leaving a signed event behind, so witnesses never saw heartbeat-driven
// transitions. The event's chain anchor is read back from the row inside
// the same transaction (unlike the Mark* methods, this one has no
// caller-supplied Workload to anchor from), post-transition exactly as
// appendTerminalSnapshot reads it; a terminal toState (STOPPED/FAILED)
// gets ADR-039 §8's SNAPSHOT in the same tx, matching MarkStopped/
// MarkFailed. A sequence conflict on the append surfaces as ErrConflict
// and rolls the transition back with it -- a transition and its event
// either both commit or neither does, and the heartbeat simply retries
// from fresh state on the next tick.
func (r *PostgresRepository) ReconcileFromAgent(ctx context.Context, workloadID, providerID string, fromStates []string, toState, containerID, errorCode string) (bool, error) {
	if workloadID == "" || providerID == "" || toState == "" || len(fromStates) == 0 {
		return false, errors.New("workload id, provider id, target state, and at least one source state are required")
	}
	if r.eventLog == nil {
		return reconcileFromAgentExec(ctx, r.pool, workloadID, providerID, fromStates, toState, containerID, errorCode)
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	applied, err := reconcileFromAgentExec(ctx, tx, workloadID, providerID, fromStates, toState, containerID, errorCode)
	if err != nil || !applied {
		return applied, err
	}
	// The reconciler's own guarded UPDATE just succeeded, so the row exists
	// and is locked by this transaction; reading it back here is what makes
	// the event's chain anchor come from the row itself (this method has no
	// caller-supplied Workload the way MarkLeased & co. do).
	stored, err := scanWorkload(tx.QueryRow(ctx, selectWorkload+` WHERE workload_id=$1`, workloadID))
	if err != nil {
		return false, err
	}
	// Event payloads follow the Mark* convention for the same target state:
	// RUNNING carries the container id the row holds after the update
	// (MarkRunning's convention; #224: the stored row, not the received id,
	// since an empty received id keeps the stored one), STOPPED nothing
	// (MarkStopped), FAILED the error code (MarkFailed's code half -- the
	// row's error_code, i.e. state rather than the last_error diagnostic,
	// mirroring workloadSnapshot's "mirrors state, not diagnostics" rule).
	var payload []byte
	switch toState {
	case "RUNNING":
		payload = []byte(stored.ContainerID)
	case "FAILED":
		payload = []byte(errorCode)
	}
	if err := r.appendEvent(ctx, tx, stored, toState, payload); err != nil {
		return false, err
	}
	if toState == "STOPPED" || toState == "FAILED" {
		// ADR-039 §8: STOPPED/FAILED are terminal states -- emit the signed
		// snapshot a recovering witness resumes from, in this same tx,
		// exactly as MarkStopped/MarkFailed do.
		if err := r.appendTerminalSnapshot(ctx, tx, workloadID); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

const beginSchedulingSQL = `UPDATE workloads SET state='SCHEDULING', version=version+1, updated_at=now(), error_code=NULL, last_error=NULL,worker_id=NULL,worker_lease_until=NULL WHERE workload_id=$1 AND state='REQUESTED' AND version=$2 AND worker_id=$3 AND worker_lease_until>now()`

func (r *PostgresRepository) BeginScheduling(ctx context.Context, item Workload) error {
	if r.eventLog == nil {
		command, err := r.pool.Exec(ctx, beginSchedulingSQL, item.WorkloadID, item.Version, item.WorkerID)
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, beginSchedulingSQL, item.WorkloadID, item.Version, item.WorkerID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	// ADR-039 §11 Out of scope note reflected honestly: this is the
	// workload's very first event_log entry (sequence=1), the
	// "REQUESTED"-equivalent pre-lease event named in ADR-039 §5 as
	// unanchorable by construction -- event_type here is "SCHEDULING"
	// (the state this write actually transitions *to*, matching every
	// other appendEvent call site's convention below), not "REQUESTED"
	// (the state before this write, which never itself gets a row since
	// CreateOrGet's initial insert predates any event-log involvement).
	if err := r.appendEvent(ctx, tx, item, "SCHEDULING", nil); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AssignLease commits this workload to providerID, but only if capacity
// (the ceiling the caller built for this provider -- see ProviderCapacity's
// own doc comment for why that is not always the provider's raw declared
// total capacity verbatim, not the live "available" figure that only
// lives in Redis) still has headroom over every other open workload
// already assigned to it. The check and the commit happen in one
// Serializable transaction: two concurrent AssignLease calls racing to
// fill the same provider's last slot will not both read "capacity still
// free" before either commits -- Postgres aborts the loser with a
// serialization failure. An aborted transaction left nothing behind (no
// lease id on the row, no event), so the whole transaction runs again here,
// up to assignLeaseTries times. After that it is ErrConflict, so the worker
// retries the whole scheduling step (a different, or by-then-recovered,
// provider may be chosen next attempt).
//
// This is deliberately a hard ceiling against capacity as given, not an
// attempt to reconcile with Redis's live "available" number --
// Postgres is the only store this transaction can make atomic guarantees
// about (AGENTS.md: PostgreSQL is authoritative off-chain, Redis is
// reconstructible), and mixing an eventually-consistent Redis read into
// an atomicity argument would not actually prevent overcommit, only look
// like it did.
func (r *PostgresRepository) AssignLease(ctx context.Context, item Workload, providerID string, resourceHash [32]byte, capacity ProviderCapacity) (uint64, error) {
	for try := 1; ; try++ {
		leaseID, err := r.assignLeaseOnce(ctx, item, providerID, resourceHash, capacity)
		if !isSerializationFailure(err) {
			return leaseID, err
		}
		if try == assignLeaseTries {
			return 0, ErrConflict
		}
	}
}

// assignLeaseTries bounds how often AssignLease runs its transaction.
const assignLeaseTries = 3

// assignLeaseOnce is one run of AssignLease's transaction. It returns a
// serialization failure as it is, from whichever statement reported it: the
// event's own statements run in this transaction too.
func (r *PostgresRepository) assignLeaseOnce(ctx context.Context, item Workload, providerID string, resourceHash [32]byte, capacity ProviderCapacity) (leaseID uint64, err error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback(ctx)
		}
	}()

	var reservedCPU, reservedRAM, reservedStorage, reservedIngress, reservedEgress int64
	err = tx.QueryRow(ctx, `
		SELECT COALESCE(SUM(reserved_cpu_millicores), 0), COALESCE(SUM(reserved_ram_mb), 0), COALESCE(SUM(reserved_storage_gb), 0),
		       COALESCE(SUM(reserved_ingress_mbps), 0), COALESCE(SUM(reserved_egress_mbps), 0)
		FROM workloads
		WHERE provider_id = $1 AND (state IN ('LEASE_PENDING', 'LEASED', 'DEPLOYING', 'STOPPING', 'RUNNING') OR `+holdsOpenLeaseSQL+`)`,
		providerID,
	).Scan(&reservedCPU, &reservedRAM, &reservedStorage, &reservedIngress, &reservedEgress)
	if err != nil {
		return 0, err
	}
	if reservedCPU+item.ReservedCPUMillicores > capacity.TotalCPUMillicores ||
		reservedRAM+item.ReservedRAMMB > capacity.TotalRAMMB ||
		reservedStorage+item.ReservedStorageGB > capacity.TotalStorageGB ||
		reservedIngress+item.ReservedIngressMbps > capacity.TotalIngressMbps ||
		reservedEgress+item.ReservedEgressMbps > capacity.TotalEgressMbps {
		return 0, ErrCapacityExceeded
	}

	number, err := freeLeaseID(ctx, tx)
	if err != nil {
		return 0, err
	}
	err = tx.QueryRow(ctx, `
		UPDATE workloads
		SET state='LEASE_PENDING', provider_id=$2, lease_id=$6, resource_hash=$3,
		    version=version+1, updated_at=now(), worker_id=NULL, worker_lease_until=NULL
		WHERE workload_id=$1 AND state='SCHEDULING' AND version=$4 AND worker_id=$5 AND worker_lease_until>now()
		RETURNING lease_id`,
		item.WorkloadID, providerID, resourceHash[:], item.Version, item.WorkerID, number,
	).Scan(&leaseID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrConflict
	}
	if err != nil {
		return 0, err
	}
	// ADR-039 §5's honest pre-lease gap, precisely at its boundary: this
	// event (LEASE_PENDING) is emitted the instant an off-chain lease_id
	// is assigned, before the corresponding chain extrinsic exists --
	// worker.go's LEASE_PENDING case is what actually submits
	// create_lease and confirms the lease in finalized
	// storage (the provider's own activate_lease follows the deploy). So this event's chain_anchor is nil (item.LeaseID is still
	// "" at this point, see chainAnchorFromItem); MarkLeased below is the
	// first WorkloadLifecycle event with a real anchor.
	if err = r.appendEvent(ctx, tx, item, "LEASE_PENDING", []byte(providerID)); err != nil {
		return 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return leaseID, nil
}

// AssignOnChainLease commits this workload to the provider and lease the
// CHAIN decided (ADR-038 §7, issue #50): pallet-scheduling's
// schedule_workload already picked the provider, reserved its capacity in the
// on-chain ledger and created the lease in one atomic dispatch, so -- unlike
// AssignLease -- there is no Go-side capacity ceiling to check here (the
// on-chain ledger is the arbiter; a second, Postgres-side ceiling would be a
// second source of truth that can only drift). Postgres stays authoritative
// for the workload's LIFECYCLE state, not for which provider it runs on.
//
// leaseID is the chain-assigned id (pallet-scheduling's partitioned space),
// not one the Control Plane drew; resourceHash is the lease's
// resource_hash as finalized on-chain. The transition is the same
// SCHEDULING -> LEASE_PENDING CAS AssignLease performs, guarded by the claim
// (version, worker id, unexpired lease), so a worker that lost its claim
// while the chain call was in flight gets ErrConflict -- and the next claimant
// replays the SAME decision (schedule_workload is idempotent per workload
// hash), never a different one.
func (r *PostgresRepository) AssignOnChainLease(ctx context.Context, item Workload, providerID string, leaseID uint64, resourceHash [32]byte) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, `
		UPDATE workloads
		SET state='LEASE_PENDING', provider_id=$2, lease_id=$3, resource_hash=$4,
		    version=version+1, updated_at=now(), worker_id=NULL, worker_lease_until=NULL
		WHERE workload_id=$1 AND state='SCHEDULING' AND version=$5 AND worker_id=$6 AND worker_lease_until>now()`,
		item.WorkloadID, providerID, int64(leaseID), resourceHash[:], item.Version, item.WorkerID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	// Same event as AssignLease's, same pre-anchor caveat: the on-chain
	// decision is final, but this workload's chain_anchor is only
	// established at MarkLeased (the Active observation).
	if err := r.appendEvent(ctx, tx, item, "LEASE_PENDING", []byte(providerID)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// MarkChainOrderSent records, before it is sent, that this workload's order goes to the chain's
// scheduler. It holds the same claim as the step that sends it: a workload whose stop was requested
// meanwhile gets ErrConflict, and nothing is sent.
func (r *PostgresRepository) MarkChainOrderSent(ctx context.Context, item Workload) error {
	command, err := r.pool.Exec(ctx, `
		UPDATE workloads SET chain_order_sent_at=now()
		WHERE workload_id=$1 AND state='SCHEDULING' AND version=$2 AND worker_id=$3 AND worker_lease_until>now()`,
		item.WorkloadID, item.Version, item.WorkerID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

// UnresolvedOrder is an ended workload whose order was sent to the chain and
// whose lease, if the chain made one, is not recorded.
type UnresolvedOrder struct {
	WorkloadID string
	Definition []byte
	Image      string
	// SentFor is the time since the order was last recorded as being sent.
	SentFor time.Duration
	// ExpiresAfter is the finalized block from which the order's remaining life
	// is counted, nil until MarkOrderExpiry records it.
	ExpiresAfter *uint64
}

const unresolvedOrderSQL = `state IN ('STOPPED', 'FAILED') AND lease_id IS NULL AND chain_order_sent_at IS NOT NULL AND lease_released_at IS NULL`

// ListUnresolvedOrders returns up to limit of them, the least recently checked first.
func (r *PostgresRepository) ListUnresolvedOrders(ctx context.Context, limit int) ([]UnresolvedOrder, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := r.pool.Query(ctx, `
		SELECT workload_id::text, definition, image, EXTRACT(EPOCH FROM now() - chain_order_sent_at)::double precision, chain_order_expires_after
		FROM workloads
		WHERE `+unresolvedOrderSQL+`
		ORDER BY lease_checked_at ASC NULLS FIRST, updated_at
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var orders []UnresolvedOrder
	for rows.Next() {
		var order UnresolvedOrder
		var seconds float64
		var expiresAfter *int64
		if err := rows.Scan(&order.WorkloadID, &order.Definition, &order.Image, &seconds, &expiresAfter); err != nil {
			return nil, err
		}
		order.SentFor = time.Duration(seconds * float64(time.Second))
		if expiresAfter != nil {
			block := uint64(*expiresAfter)
			order.ExpiresAfter = &block
		}
		orders = append(orders, order)
	}
	return orders, rows.Err()
}

// MarkOrderExpiry records the finalized block from which an unresolved order's
// remaining life is counted. The first block recorded stands.
func (r *PostgresRepository) MarkOrderExpiry(ctx context.Context, workloadID string, block uint64) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE workloads SET chain_order_expires_after=$2, lease_checked_at=now()
		WHERE workload_id=$1 AND chain_order_expires_after IS NULL AND `+unresolvedOrderSQL, workloadID, int64(block))
	return err
}

// RecordLateLease writes on an ended workload the lease the chain made for its
// order, so that ListOpenLeases returns it and the lease is given back like any
// other. The state does not change. A provider this database does not know is
// left out: the lease is closed by its id.
func (r *PostgresRepository) RecordLateLease(ctx context.Context, workloadID, providerID string, leaseID uint64, resourceHash [32]byte) error {
	command, err := r.pool.Exec(ctx, `
		UPDATE workloads SET lease_id=$2, resource_hash=$3, provider_id=(SELECT provider_id FROM providers WHERE provider_id=$4),
		    lease_close_deferred=(state='STOPPED'), version=version+1, updated_at=now()
		WHERE workload_id=$1 AND `+unresolvedOrderSQL, workloadID, int64(leaseID), resourceHash[:], providerID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

// OnChainLeaseFirstID is the first lease id of pallet-scheduling's
// partitioned id space (blockchain/pallets/scheduling's LEASE_ID_SPACE_BASE,
// 1 << 32): every lease the CHAIN allocated is at or above it, every
// off-chain (Postgres-sequence) lease below. The migration's partial index
// hard-codes the same number.
const OnChainLeaseFirstID uint64 = 1 << 32

// A lease id this Control Plane chooses is drawn at random for each lease, in
// 1..2^32-1. The chain keys leases by id across all accounts and Portals that
// share it do not coordinate (ADR-064), so an id that follows from earlier ones
// could be taken ahead of time, and a database restored from a backup would
// give out ids of its own newer leases.

// leaseIDDraws bounds how often a draw this database already uses is redone.
const leaseIDDraws = 8

func randomLeaseID() (int64, error) {
	offset, err := rand.Int(rand.Reader, big.NewInt(int64(OnChainLeaseFirstID-1)))
	if err != nil {
		return 0, fmt.Errorf("draw a lease id: %w", err)
	}
	return offset.Int64() + 1, nil
}

// freeLeaseID draws an id that no workload of this database holds. The UNIQUE
// constraint on lease_id still refuses a double drawn at the same moment.
func freeLeaseID(ctx context.Context, tx pgx.Tx) (int64, error) {
	for range leaseIDDraws {
		number, err := randomLeaseID()
		if err != nil {
			return 0, err
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM workloads WHERE lease_id=$1)`, number).Scan(&used); err != nil {
			return 0, err
		}
		if !used {
			return number, nil
		}
	}
	return 0, errors.New("no free lease id was drawn")
}

// ReplaceLeaseNumber gives a workload in LEASE_PENDING another lease id, for
// one the chain holds for another account. The new id is stored before anything
// is sent under it.
func (r *PostgresRepository) ReplaceLeaseNumber(ctx context.Context, item Workload) error {
	held, err := strconv.ParseInt(item.LeaseID, 10, 64)
	if err != nil {
		return fmt.Errorf("parse the lease id: %w", err)
	}
	for range leaseIDDraws {
		number, err := randomLeaseID()
		if err != nil {
			return err
		}
		if number == held {
			continue
		}
		command, err := r.pool.Exec(ctx, `
			UPDATE workloads SET lease_id=$5, updated_at=now()
			WHERE workload_id=$1 AND state='LEASE_PENDING' AND lease_id=$2 AND version=$3 AND worker_id=$4 AND worker_lease_until>now()`,
			item.WorkloadID, held, item.Version, item.WorkerID, number)
		var postgresError *pgconn.PgError
		if errors.As(err, &postgresError) && postgresError.Code == "23505" {
			continue
		}
		if err != nil {
			return fmt.Errorf("replace the lease id: %w", err)
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	}
	return errors.New("no free lease id was drawn")
}

// OpenLease is the lease of a workload that no longer runs, not known to have
// ended on chain.
type OpenLease struct {
	WorkloadID string
	LeaseID    uint64
	// ResourceHash is what the workload's lease was created with: a lease under
	// LeaseID with another hash is not this workload's.
	ResourceHash [32]byte
	// KeepToTerm: the workload failed and its tenant did not ask for its stop.
	KeepToTerm bool
}

// ListOpenLeases returns up to limit STOPPED or FAILED workloads holding a lease
// the janitor has not finished with (lease_released_at IS NULL), oldest first.
func (r *PostgresRepository) ListOpenLeases(ctx context.Context, limit int) ([]OpenLease, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := r.pool.Query(ctx, `
		SELECT workload_id, lease_id, state = 'FAILED' AND stop_request_id IS NULL, COALESCE(resource_hash,'\x'::bytea)
		FROM workloads
		WHERE state IN ('STOPPED', 'FAILED') AND lease_id IS NOT NULL AND lease_released_at IS NULL
		ORDER BY lease_checked_at ASC NULLS FIRST, updated_at
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var leases []OpenLease
	for rows.Next() {
		var lease OpenLease
		var leaseID int64
		var resourceHash []byte
		if err := rows.Scan(&lease.WorkloadID, &leaseID, &lease.KeepToTerm, &resourceHash); err != nil {
			return nil, err
		}
		lease.LeaseID = uint64(leaseID)
		copy(lease.ResourceHash[:], resourceHash)
		leases = append(leases, lease)
	}
	return leases, rows.Err()
}

// MarkLeaseReleased records that the janitor is finished with the workload's
// on-chain lease. Idempotent; only a STOPPED or FAILED workload is ever marked.
func (r *PostgresRepository) MarkLeaseReleased(ctx context.Context, workloadID string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE workloads SET lease_released_at = now()
		WHERE workload_id = $1 AND state IN ('STOPPED', 'FAILED') AND lease_released_at IS NULL`, workloadID)
	return err
}

// MarkLeaseChecked records that a sweep looked at an ended workload's lease without finishing with
// it. The sweep reads the least recently checked first.
func (r *PostgresRepository) MarkLeaseChecked(ctx context.Context, workloadID string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE workloads SET lease_checked_at = now()
		WHERE workload_id = $1 AND state IN ('STOPPED', 'FAILED') AND lease_released_at IS NULL`, workloadID)
	return err
}

// KeepDataStop is a workload given up on whose Agent has not confirmed yet that
// its container is stopped.
type KeepDataStop struct {
	WorkloadID string
	ProviderID string
	// TenantAsked: the tenant asked for the stop, before or after the failure,
	// so its data goes with it.
	TenantAsked bool
	// LeaseID is the lease the Agent is told to stop under, "" without one.
	LeaseID string
}

// ListKeepDataStops returns those providers' stops, at most perProvider of each,
// the least recently tried first.
func (r *PostgresRepository) ListKeepDataStops(ctx context.Context, providerIDs []string, perProvider int) ([]KeepDataStop, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT workload_id::text, provider_id, tenant_asked, COALESCE(lease_id::text, '') FROM (
			SELECT workload_id, provider_id, lease_id, keep_data_stop_due_at, stop_request_id IS NOT NULL AS tenant_asked,
			       row_number() OVER (PARTITION BY provider_id ORDER BY keep_data_stop_due_at) AS place
			FROM workloads
			WHERE keep_data_stop_due_at IS NOT NULL AND provider_id = ANY($1)
		) due
		WHERE place <= $2
		ORDER BY keep_data_stop_due_at`, providerIDs, perProvider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var stops []KeepDataStop
	for rows.Next() {
		var stop KeepDataStop
		if err := rows.Scan(&stop.WorkloadID, &stop.ProviderID, &stop.TenantAsked, &stop.LeaseID); err != nil {
			return nil, err
		}
		stops = append(stops, stop)
	}
	return stops, rows.Err()
}

// MarkKeepDataStop records a try: finished, or to be made again after the others.
// A tenant's stop that arrived during a try that kept the data is still to be
// sent, so that try does not finish it.
func (r *PostgresRepository) MarkKeepDataStop(ctx context.Context, stop KeepDataStop, finished bool) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE workloads SET keep_data_stop_due_at = CASE WHEN $2 THEN NULL ELSE now() END
		WHERE workload_id = $1 AND keep_data_stop_due_at IS NOT NULL AND (stop_request_id IS NOT NULL) = $3`,
		stop.WorkloadID, finished, stop.TenantAsked)
	return err
}

// isSerializationFailure reports whether err is Postgres SQLSTATE 40001, the
// error a Serializable transaction can surface on *any* statement -- not
// only at COMMIT -- once it detects a read/write conflict with a concurrent
// transaction. AssignLease runs its transaction again on it, and returns
// ErrConflict (retryable) when it keeps losing, rather than an opaque internal
// error the caller doesn't know how to handle.
func isSerializationFailure(err error) bool {
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && postgresError.Code == "40001"
}

// MarkLeased additionally persists blockHash into workloads.lease_block_hash
// -- the finalized block at which worker.go's LEASE_PENDING case observed
// this lease on-chain (Created or Active) (blockchainbridge.FinalizedLease.
// FinalizedBlockHash from EnsureLeaseCreated). Every later Mark* call for
// this workload_id reads this column back (via chainAnchorFromItem) to
// build its own event_log entry's chain_anchor, so this is the one call
// site that actually establishes ADR-039 §5's anchor for a workload's
// downstream lifecycle -- see LeaseBlockHash's doc comment (service.go).
func (r *PostgresRepository) MarkLeased(ctx context.Context, item Workload, leaseID uint64, blockHash [32]byte) error {
	const sql = `UPDATE workloads SET state='LEASED', lease_block_hash=$5, version=version+1, updated_at=now(), next_attempt_at=NULL, error_code=NULL, last_error=NULL,worker_id=NULL,worker_lease_until=NULL WHERE workload_id=$1 AND state='LEASE_PENDING' AND lease_id=$2 AND version=$3 AND worker_id=$4 AND worker_lease_until>now()`
	if r.eventLog == nil {
		command, err := r.pool.Exec(ctx, sql, item.WorkloadID, leaseID, item.Version, item.WorkerID, blockHash[:])
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, sql, item.WorkloadID, leaseID, item.Version, item.WorkerID, blockHash[:])
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	item.LeaseID = strconv.FormatUint(leaseID, 10)
	item.LeaseBlockHash = blockHash
	if err := r.appendEvent(ctx, tx, item, "LEASED", nil); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// pull_given_up is set when the Agent gave up an image pull of this deployment: its text says "given up"
// (CP6). Any other retry clears it.
const retryLaterSQL = `UPDATE workloads SET attempt_count=attempt_count+1, next_attempt_at=now()+$2::interval, error_code=$3, last_error=$4, pull_given_up=($3='AGENT_DEPLOY_FAILED' AND strpos($4, 'given up') > 0), updated_at=now(),version=version+1,worker_id=NULL,worker_lease_until=NULL,busy_since=NULL WHERE workload_id=$1 AND state IN ('REQUESTED','SCHEDULING','LEASE_PENDING','LEASED','DEPLOYING','STOPPING') AND version=$5 AND worker_id=$6 AND worker_lease_until>now()`

// storedTextLimit is the most characters of an error text a row keeps.
const storedTextLimit = 512

// storedText makes an error text PostgreSQL accepts: no NUL byte, valid UTF-8,
// and at most storedTextLimit characters. An Agent chooses its error text, so
// it is not trusted to be clean. Cutting bytes could split a character, and
// PostgreSQL refuses that, so the cut is by characters.
func storedText(message string) string {
	message = strings.ToValidUTF8(strings.ReplaceAll(message, "\x00", ""), "\uFFFD")
	if runes := []rune(message); len(runes) > storedTextLimit {
		message = string(runes[:storedTextLimit])
	}
	return message
}

func (r *PostgresRepository) RetryLater(ctx context.Context, item Workload, code, message string, delay time.Duration) error {
	message = storedText(message)
	if r.eventLog == nil {
		command, err := r.pool.Exec(ctx, retryLaterSQL, item.WorkloadID, delay.String(), code, message, item.Version, item.WorkerID)
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, retryLaterSQL, item.WorkloadID, delay.String(), code, message, item.Version, item.WorkerID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	if err := r.appendEvent(ctx, tx, item, "RETRY:"+code, []byte(message)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// busyWaitSQL reschedules a workload whose provider account's submission line was full
// (ErrRegistrarBusy). Nothing was sent, so attempt_count does not move (NL7 follow-up).
// CP18: a download (AGENT_PULLING) keeps no wait clock: the limit counts the waiting only, and the Agent bounds the
// download. A pull sent back starts its wait at that answer.
// busy_since is set on the first refusal of a wait and kept while the wait lasts. A wait
// counts only while error_code is REGISTRAR_BUSY: every success clears that code, so a stale
// busy_since from an earlier wait is replaced, never resumed (NL8).
const busyWaitSQL = `UPDATE workloads SET next_attempt_at=now()+$2::interval, error_code=$6, last_error=$3, busy_since=CASE WHEN $6='AGENT_PULLING' THEN NULL WHEN error_code IN ('REGISTRAR_BUSY','AGENT_BUSY') THEN COALESCE(busy_since, now()) ELSE now() END, first_refusal_at=COALESCE(first_refusal_at, now()), updated_at=now(), version=version+1, worker_id=NULL, worker_lease_until=NULL WHERE workload_id=$1 AND state IN ('REQUESTED','SCHEDULING','LEASE_PENDING','LEASED','DEPLOYING','STOPPING') AND version=$4 AND worker_id=$5 AND worker_lease_until>now()`

// busyCodes are the refusals that make a busy wait: the registrar's submission line, and the
// Agent's pull limits. A wait keeps its start while the code stays one of these.
var busyCodes = map[string]bool{"REGISTRAR_BUSY": true, "AGENT_BUSY": true, "AGENT_PULLING": true}

// RetryBusy reschedules item after a busy refusal, recorded under code (REGISTRAR_BUSY,
// AGENT_BUSY or AGENT_PULLING). Only the first refusal of a wait (the workload's error_code was not a busy code)
// appends an event, so a long wait leaves one entry rather than one per retry. The message is
// stored as every other retry's is (storedText).
func (r *PostgresRepository) RetryBusy(ctx context.Context, item Workload, code, message string, delay time.Duration) error {
	if !busyCodes[code] {
		return fmt.Errorf("RetryBusy: %q is not a busy code", code)
	}
	message = storedText(message)
	starting := !busyCodes[item.ErrorCode]
	if r.eventLog == nil {
		command, err := r.pool.Exec(ctx, busyWaitSQL, item.WorkloadID, delay.String(), message, item.Version, item.WorkerID, code)
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, busyWaitSQL, item.WorkloadID, delay.String(), message, item.Version, item.WorkerID, code)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	if starting {
		if err := r.appendEvent(ctx, tx, item, "BUSY_WAIT:"+strings.TrimSuffix(code, "_BUSY"), []byte(message)); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// FirstRefusalSince returns when the workload was first refused in its waits, and whether it was. A later
// download or refusal does not restart it (CP22).
func (r *PostgresRepository) FirstRefusalSince(ctx context.Context, workloadID string) (time.Time, bool, error) {
	var since *time.Time
	if err := r.pool.QueryRow(ctx, `SELECT first_refusal_at FROM workloads WHERE workload_id = $1`, workloadID).Scan(&since); err != nil {
		return time.Time{}, false, err
	}
	if since == nil {
		return time.Time{}, false, nil
	}
	return *since, true, nil
}

// BusyWaitSince returns when the workload's current busy wait began (registrar or Agent), and whether
// it has one.
func (r *PostgresRepository) BusyWaitSince(ctx context.Context, workloadID string) (time.Time, bool, error) {
	var since *time.Time
	if err := r.pool.QueryRow(ctx, `SELECT CASE WHEN error_code IN ('REGISTRAR_BUSY','AGENT_BUSY') THEN busy_since END FROM workloads WHERE workload_id = $1`, workloadID).Scan(&since); err != nil {
		return time.Time{}, false, err
	}
	if since == nil {
		return time.Time{}, false, nil
	}
	return *since, true, nil
}

// MarkFailed is RetryLater's terminal counterpart: it moves a workload out
// of every non-terminal state into FAILED, for orchestrator.Worker.retry
// once its retry cap is reached (issue #138) instead of re-queuing it
// against a dead provider forever. Like RetryLater it accepts any of the
// states that can hit that retry path, including STOPPING -- a stop that
// can never get authoritative confirmation is exactly as stuck as a
// deploy that never proceeds, and FAILED is the same "give up, make it
// observable, let an operator act" terminal outcome for both. Uses the
// same optimistic-concurrency WHERE clause (version/worker_id/lease) as
// every other Mark* method so a worker that lost its claim never
// terminates a workload another worker has since picked back up.
//
// Once a deployment was sent, its container may run whatever the error says: the
// answer can be lost, the overlay can fail. The same write records that the Agent
// has to stop it (ListKeepDataStops).
const markFailedSQL = `UPDATE workloads SET state='FAILED', keep_data_stop_due_at=CASE WHEN state IN ('DEPLOYING','STOPPING') THEN now() END, attempt_count=attempt_count+1, next_attempt_at=NULL, error_code=$2, last_error=$3, updated_at=now(), version=version+1, worker_id=NULL, worker_lease_until=NULL WHERE workload_id=$1 AND state IN ('REQUESTED','SCHEDULING','LEASE_PENDING','LEASED','DEPLOYING','STOPPING') AND version=$4 AND worker_id=$5 AND worker_lease_until>now()`

func (r *PostgresRepository) MarkFailed(ctx context.Context, item Workload, code, message string) error {
	message = storedText(message)
	if r.eventLog == nil {
		command, err := r.pool.Exec(ctx, markFailedSQL, item.WorkloadID, code, message, item.Version, item.WorkerID)
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, markFailedSQL, item.WorkloadID, code, message, item.Version, item.WorkerID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	if err := r.appendEvent(ctx, tx, item, "FAILED", []byte(code+": "+message)); err != nil {
		return err
	}
	// ADR-039 §8: FAILED is a terminal state -- emit the signed
	// snapshot a recovering witness resumes from, in this same tx.
	if err := r.appendTerminalSnapshot(ctx, tx, item.WorkloadID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const workloadColumns = `workload_id::text, request_id::text, request_hash, definition, COALESCE(resource_hash,'\x'::bytea), image, COALESCE(vm_image_sha256,''), state, COALESCE(provider_id,''), COALESCE(lease_id::text,''), COALESCE(container_id,''), COALESCE(error_code,''), COALESCE(stop_request_id::text,''), created_at, updated_at, COALESCE(worker_id,''), worker_lease_until, version, attempt_count, reserved_cpu_millicores, reserved_ram_mb, reserved_storage_gb, COALESCE(owner_id::text,''), reserved_ingress_mbps, reserved_egress_mbps, COALESCE(project_id::text,''), COALESCE(lease_block_hash,'\x'::bytea)`
const selectWorkload = `SELECT ` + workloadColumns + ` FROM workloads`
const returningWorkload = `w.workload_id::text, w.request_id::text, w.request_hash, w.definition, COALESCE(w.resource_hash,'\x'::bytea), w.image, COALESCE(w.vm_image_sha256,''), w.state, COALESCE(w.provider_id,''), COALESCE(w.lease_id::text,''), COALESCE(w.container_id,''), COALESCE(w.error_code,''), COALESCE(w.stop_request_id::text,''), w.created_at, w.updated_at, COALESCE(w.worker_id,''), w.worker_lease_until, w.version, w.attempt_count, w.reserved_cpu_millicores, w.reserved_ram_mb, w.reserved_storage_gb, COALESCE(w.owner_id::text,''), w.reserved_ingress_mbps, w.reserved_egress_mbps, COALESCE(w.project_id::text,''), COALESCE(w.lease_block_hash,'\x'::bytea)`

type scanner interface{ Scan(...any) error }

func scanWorkload(row scanner) (Workload, error) {
	var w Workload
	var hash, resourceHash, leaseBlockHash []byte
	var workerLeaseUntil *time.Time
	err := row.Scan(&w.WorkloadID, &w.RequestID, &hash, &w.Definition, &resourceHash, &w.Image, &w.VmImageSha256, &w.State, &w.ProviderID, &w.LeaseID, &w.ContainerID, &w.ErrorCode, &w.StopRequestID, &w.CreatedAt, &w.UpdatedAt, &w.WorkerID, &workerLeaseUntil, &w.Version, &w.AttemptCount, &w.ReservedCPUMillicores, &w.ReservedRAMMB, &w.ReservedStorageGB, &w.OwnerID, &w.ReservedIngressMbps, &w.ReservedEgressMbps, &w.ProjectID, &leaseBlockHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return Workload{}, ErrNotFound
	}
	if err != nil {
		return Workload{}, err
	}
	if len(hash) != 32 {
		return Workload{}, errors.New("invalid stored request hash")
	}
	copy(w.RequestHash[:], hash)
	if len(resourceHash) != 0 {
		if len(resourceHash) != 32 {
			return Workload{}, errors.New("invalid stored resource hash")
		}
		copy(w.ResourceHash[:], resourceHash)
	}
	if len(leaseBlockHash) != 0 {
		if len(leaseBlockHash) != 32 {
			return Workload{}, errors.New("invalid stored lease block hash")
		}
		copy(w.LeaseBlockHash[:], leaseBlockHash)
	}
	if workerLeaseUntil != nil {
		w.WorkerLeaseUntil = *workerLeaseUntil
	}
	return w, nil
}

// MarkStoppedLeaseDeferred ends a stop whose lease the chain still reads as
// Created. It records the same events as MarkStopped and sets
// lease_close_deferred, which lets the janitor find the lease later.
func (r *PostgresRepository) MarkStoppedLeaseDeferred(ctx context.Context, item Workload, leaseID uint64) error {
	return r.markStopped(ctx, item, &leaseID, markStoppedDeferredSQL)
}

// DeployingLease returns the lease of a workload the provider owns that a RUNNING
// report may move: DEPLOYING, or FAILED as runsAgainSQL says.
func (r *PostgresRepository) DeployingLease(ctx context.Context, workloadID, providerID string) (uint64, bool, error) {
	var leaseID int64
	err := r.pool.QueryRow(ctx, `SELECT lease_id FROM workloads WHERE workload_id=$1 AND provider_id=$2 AND lease_id IS NOT NULL AND (state='DEPLOYING' OR `+runsAgainSQL+`)`, workloadID, providerID).Scan(&leaseID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return uint64(leaseID), true, nil
}
