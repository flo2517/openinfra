package workloadapi

import (
	"context"
	"errors"
	"time"
)

// ClaimScope narrows one claim. StopsOnly takes only STOPPING workloads, so a
// stop can be claimed while every other slot of a worker is busy.
// ExcludeOwners skips the workloads of owners that already hold their share of
// a worker's slots, so one tenant cannot take all of them.
type ClaimScope struct {
	StopsOnly     bool
	ExcludeOwners []string
}

// ClaimWork is ClaimNext with a scope. The claim is the same database claim
// (FOR UPDATE SKIP LOCKED plus a claim lease that expires), so across replicas
// one workload is claimed by one worker at a time.
func (r *PostgresRepository) ClaimWork(ctx context.Context, workerID string, lease time.Duration, scope ClaimScope) (Workload, error) {
	if workerID == "" || lease <= 0 {
		return Workload{}, errors.New("worker id and positive claim duration are required")
	}
	states := `'REQUESTED','SCHEDULING','LEASE_PENDING','LEASED','DEPLOYING','STOPPING'`
	if scope.StopsOnly {
		states = `'STOPPING'`
	}
	// A nil slice would bind as NULL and match nothing, so always send an array.
	excluded := scope.ExcludeOwners
	if excluded == nil {
		excluded = []string{}
	}
	query := `WITH candidate AS (
		SELECT workload_id FROM workloads
		WHERE state IN (` + states + `)
		  AND (next_attempt_at IS NULL OR next_attempt_at <= now())
		  AND (worker_lease_until IS NULL OR worker_lease_until <= now())
		  AND (owner_id IS NULL OR owner_id::text <> ALL($3::text[]))
		ORDER BY created_at
		FOR UPDATE SKIP LOCKED
		LIMIT 1
	)
	UPDATE workloads AS w
	SET worker_id=$1, worker_lease_until=now()+$2::interval, version=w.version+1
	FROM candidate
	WHERE w.workload_id=candidate.workload_id
	RETURNING ` + returningWorkload
	return scanWorkload(r.pool.QueryRow(ctx, query, workerID, lease.String(), excluded))
}

const releaseClaimSQL = `UPDATE workloads SET worker_id=NULL, worker_lease_until=NULL WHERE workload_id=$1 AND worker_id=$2`

// ReleaseClaim gives a claim back once the worker has finished its step, so the
// workload is not left claimed until the claim lease runs out. It only clears a
// claim this worker still holds, so a step that already moved the row on is not
// disturbed.
func (r *PostgresRepository) ReleaseClaim(ctx context.Context, item Workload) error {
	if item.WorkerID == "" {
		return nil
	}
	_, err := r.pool.Exec(ctx, releaseClaimSQL, item.WorkloadID, item.WorkerID)
	return err
}
