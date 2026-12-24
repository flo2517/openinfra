package workloadapi_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/workloadapi"
)

// stopDeferred ends a workload STOPPED with its lease queued for the janitor,
// through the same path a real stop takes.
func stopDeferred(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repository *workloadapi.PostgresRepository, leaseID int64) string {
	t.Helper()
	id := insertWorkloadWithLease(t, ctx, pool, "STOPPING", leaseID)
	if _, err := pool.Exec(ctx, `UPDATE workloads SET worker_id='worker-a', worker_lease_until=now()+interval '5 minutes' WHERE workload_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	var version int64
	if err := pool.QueryRow(ctx, `SELECT version FROM workloads WHERE workload_id=$1`, id).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := repository.MarkStoppedLeaseDeferred(ctx, workloadapi.Workload{WorkloadID: id, Version: version, WorkerID: "worker-a"}, uint64(leaseID)); err != nil {
		t.Fatal(err)
	}
	return id
}

// LJ5: a stopped workload whose lease is still open counts toward its owner's
// quota, so the owner cannot keep the chain's lease slots full by stopping
// workloads. Once the lease is released it no longer counts.
func TestAStoppedWorkloadWithAnOpenLeaseCountsTowardItsOwnerQuota(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	owner := insertOwner(t, ctx, pool)
	id := stopDeferred(t, ctx, pool, repository, int64(workloadapi.OnChainLeaseFirstID)+41)
	if _, err := pool.Exec(ctx, `UPDATE workloads SET owner_id=$1 WHERE workload_id=$2`, owner, id); err != nil {
		t.Fatal(err)
	}

	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), 1); err == nil {
		t.Fatal("a stopped workload whose lease is still open did not count toward the quota")
	}

	if err := repository.MarkLeaseReleased(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), 1); err != nil {
		t.Fatalf("a stopped workload whose lease is released still counts: %v", err)
	}
}

// LJ1: the janitor's checked marker moves a deferred stop to the back of the
// queue, so one stuck lease does not starve the others.
func TestMarkLeaseCheckedMovesADeferredStopBehindTheOthers(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	first := stopDeferred(t, ctx, pool, repository, int64(workloadapi.OnChainLeaseFirstID)+51)
	second := stopDeferred(t, ctx, pool, repository, int64(workloadapi.OnChainLeaseFirstID)+52)
	if err := repository.MarkLeaseChecked(ctx, first); err != nil {
		t.Fatal(err)
	}

	var checked bool
	if err := pool.QueryRow(ctx, `SELECT lease_checked_at IS NOT NULL FROM workloads WHERE workload_id=$1`, first).Scan(&checked); err != nil {
		t.Fatal(err)
	}
	if !checked {
		t.Fatal("MarkLeaseChecked did not record the check on a deferred stop")
	}

	leases, err := repository.ListDeferredStopLeases(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 2 || leases[0].WorkloadID != second {
		t.Fatalf("deferred order = %+v, want the unchecked %s first", leases, second)
	}
}
