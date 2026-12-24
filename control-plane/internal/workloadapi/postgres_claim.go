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
	// ExcludeProviders skips the workloads of providers that already hold
	// their share of a worker's slots, so one provider cannot fill them all.
	// Workloads with no provider yet are never excluded by it.
	ExcludeProviders []string
	// ExcludeOwnerProviders lists "owner|provider" pairs. An owner that already holds a slot on a
	// provider is skipped there until it holds none: one owner has at most one of a provider's
	// slots. A stop is never skipped by it.
	ExcludeOwnerProviders []string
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
	excludedProviders := scope.ExcludeProviders
	if excludedProviders == nil {
		excludedProviders = []string{}
	}
	excludedPairs := scope.ExcludeOwnerProviders
	if excludedPairs == nil {
		excludedPairs = []string{}
	}
	query := `WITH candidate AS (
		SELECT workload_id FROM workloads
		WHERE state IN (` + states + `)
		  AND (next_attempt_at IS NULL OR next_attempt_at <= now())
		  AND (worker_lease_until IS NULL OR worker_lease_until <= now())
		  AND ` + claimRulesSQL("workloads") + `
		  -- CP6, CP15, CP16: the line for one provider is the deployments waiting with AGENT_BUSY and the ones whose
		  -- pull was given up. Only the first of the line that could be claimed is asked; a given-up pull goes last.
		  AND (NOT (state <> 'STOPPING' AND COALESCE(error_code, '') <> 'AGENT_PULLING' AND (COALESCE(error_code, '') = 'AGENT_BUSY' OR pull_given_up)) OR NOT EXISTS (
			SELECT 1 FROM workloads AS ahead
			WHERE ahead.provider_id = workloads.provider_id
			  AND COALESCE(ahead.error_code, '') <> 'AGENT_PULLING'
			  AND (ahead.error_code = 'AGENT_BUSY' OR ahead.pull_given_up)
			  AND ahead.workload_id <> workloads.workload_id
			  AND ahead.state IN ('REQUESTED','SCHEDULING','LEASE_PENDING','LEASED','DEPLOYING')
			  -- A line member holds the line only when it is due within the busy backoff (5 s). A counted backoff can
			  -- run for minutes, and a free place must not stay empty for that long.
			  AND (ahead.next_attempt_at IS NULL OR ahead.next_attempt_at <= now() + interval '5 seconds')
			  AND ` + claimRulesSQL("ahead") + `
			  AND (ahead.pull_given_up, COALESCE(ahead.busy_since, ahead.created_at), ahead.created_at, ahead.workload_id)
			    < (workloads.pull_given_up, COALESCE(workloads.busy_since, workloads.created_at), workloads.created_at, workloads.workload_id)))
		  -- CP4: a marked deployment is never held back by another marked one, so every marked row is
		  -- asked again; an unmarked one still waits behind a marked one of its owner on the provider.
		-- The order is the time a workload became due: a retry goes behind those that waited longer,
		-- so no workload is passed over for ever by newer ones.
		ORDER BY COALESCE(next_attempt_at, created_at), created_at
		FOR UPDATE SKIP LOCKED
		LIMIT 1
	)
	UPDATE workloads AS w
	SET worker_id=$1, worker_lease_until=now()+$2::interval, version=w.version+1
	FROM candidate
	WHERE w.workload_id=candidate.workload_id
	RETURNING ` + returningWorkload
	return scanWorkload(r.pool.QueryRow(ctx, query, workerID, lease.String(), excluded, excludedProviders, excludedPairs))
}

// releaseClaimSQL matches the claim's version too. Two steps of one worker id
// can hold the same workload in turn (a stop takes it over from a deployment
// that is still running), and the old step must not clear the new claim.
const releaseClaimSQL = `UPDATE workloads SET worker_id=NULL, worker_lease_until=NULL WHERE workload_id=$1 AND worker_id=$2 AND version=$3`

// ReleaseClaim gives a claim back once the worker has finished its step, so the
// workload is not left claimed until the claim lease runs out. It only clears a
// claim this worker still holds, so a step that already moved the row on is not
// disturbed.
func (r *PostgresRepository) ReleaseClaim(ctx context.Context, item Workload) error {
	if item.WorkerID == "" {
		return nil
	}
	_, err := r.pool.Exec(ctx, releaseClaimSQL, item.WorkloadID, item.WorkerID, item.Version)
	return err
}

const renewClaimSQL = `UPDATE workloads SET worker_lease_until=now()+$2::interval WHERE workload_id=$1 AND worker_id=$3 AND version=$4 AND worker_lease_until>now()`

// RenewClaim extends a claim the worker still holds, so a step that runs
// longer than one claim keeps its workload. It fails with ErrConflict once the
// claim is gone or the workload has moved on; the step must then stop.
func (r *PostgresRepository) RenewClaim(ctx context.Context, item Workload, lease time.Duration) error {
	command, err := r.pool.Exec(ctx, renewClaimSQL, item.WorkloadID, lease.String(), item.WorkerID, item.Version)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

// claimRulesSQL are the rules that decide whether this claim may take the row named by alias, apart from its
// state, its timing and its worker lease: the scope's owner and provider exclusions, and CP4's owner rule.
// CP15: the line of a provider uses the same rules, so a deployment this claim cannot take never holds the line.
// The line ignores the worker lease on purpose: a deployment being asked now still holds the line for the others.
// Its timing is bounded in ClaimWork.
func claimRulesSQL(alias string) string {
	other := alias + "_other"
	return `(` + alias + `.owner_id IS NULL OR ` + alias + `.owner_id::text <> ALL($3::text[]))
		  AND (` + alias + `.provider_id IS NULL OR ` + alias + `.provider_id = '' OR ` + alias + `.provider_id <> ALL($4::text[]))
		  AND (` + alias + `.state = 'STOPPING' OR NOT (
		        COALESCE(` + alias + `.owner_id::text, '') || '|' || COALESCE(` + alias + `.provider_id, '') = ANY($5::text[])))
		  AND (` + alias + `.state = 'STOPPING' OR ` + alias + `.error_code = 'AGENT_PULLING' OR NOT EXISTS (
			SELECT 1 FROM workloads AS ` + other + `
			WHERE ` + other + `.owner_id = ` + alias + `.owner_id
			  AND ` + other + `.provider_id = ` + alias + `.provider_id
			  AND ` + other + `.workload_id <> ` + alias + `.workload_id
			  AND ` + other + `.error_code = 'AGENT_PULLING'
			  AND ` + other + `.state IN ('REQUESTED','SCHEDULING','LEASE_PENDING','LEASED','DEPLOYING')))`
}
