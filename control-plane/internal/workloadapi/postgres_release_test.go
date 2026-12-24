package workloadapi_test

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"maps"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/workloadapi"
)

// insertWorkloadWithLease seeds a workload in the given state holding an
// explicit lease id (the on-chain id space or the off-chain sequence's).
func insertWorkloadWithLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, state string, leaseID int64) string {
	t.Helper()
	insertProvider(t, ctx, pool, "provider-a")
	workloadID, requestID := uuid.NewString(), uuid.NewString()
	image := "example.invalid/image@sha256:" + fmt.Sprintf("%064d", 0)
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, request_hash, definition, image, state, provider_id, lease_id, container_id)
		VALUES ($1,$2,$3,$4,$5,$6,'provider-a',$7,'container')`,
		workloadID, requestID, make([]byte, 32), []byte{1}, image, state, leaseID); err != nil {
		t.Fatal(err)
	}
	return workloadID
}

// Workloads that no longer run and whose lease is not handled yet are
// candidates, whoever numbered the lease.
func TestListOpenLeasesSelectsEndedWorkloadsNotYetHandled(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	onChain := int64(workloadapi.OnChainLeaseFirstID)
	want := map[string]uint64{
		insertWorkloadWithLease(t, ctx, pool, "FAILED", onChain+5):  uint64(onChain) + 5,
		insertWorkloadWithLease(t, ctx, pool, "STOPPED", onChain+6): uint64(onChain) + 6,
		insertWorkloadWithLease(t, ctx, pool, "FAILED", 77):         77,
		insertWorkloadWithLease(t, ctx, pool, "STOPPED", 78):        78,
	}
	insertWorkloadWithLease(t, ctx, pool, "RUNNING", 79)
	insertWorkloadWithLease(t, ctx, pool, "STOPPING", 80)
	releasedID := insertWorkloadWithLease(t, ctx, pool, "STOPPED", 81)
	if err := repository.MarkLeaseReleased(ctx, releasedID); err != nil {
		t.Fatal(err)
	}

	leases, err := repository.ListOpenLeases(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, lease := range leases {
		got[lease.WorkloadID] = lease.LeaseID
	}
	if !maps.Equal(got, want) {
		t.Fatalf("leases = %v, want %v", got, want)
	}
}

func TestMarkLeaseReleasedIsIdempotentAndOnlyForEndedWorkloads(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	failed := insertWorkloadWithLease(t, ctx, pool, "FAILED", int64(workloadapi.OnChainLeaseFirstID)+1)
	running := insertWorkloadWithLease(t, ctx, pool, "RUNNING", int64(workloadapi.OnChainLeaseFirstID)+2)
	for i := 0; i < 2; i++ {
		if err := repository.MarkLeaseReleased(ctx, failed); err != nil {
			t.Fatal(err)
		}
	}
	if err := repository.MarkLeaseReleased(ctx, running); err != nil {
		t.Fatal(err)
	}
	var runningReleased *string
	if err := pool.QueryRow(ctx, `SELECT lease_released_at::text FROM workloads WHERE workload_id=$1`, running).Scan(&runningReleased); err != nil {
		t.Fatal(err)
	}
	if runningReleased != nil {
		t.Fatal("a RUNNING workload must never be marked released")
	}
	leases, err := repository.ListOpenLeases(ctx, 10)
	if err != nil || len(leases) != 0 {
		t.Fatalf("leases = %+v, err = %v, want none after release", leases, err)
	}
}

func TestListOpenLeasesHonoursTheLimit(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	for i := int64(1); i <= 3; i++ {
		insertWorkloadWithLease(t, ctx, pool, "FAILED", int64(workloadapi.OnChainLeaseFirstID)+i)
	}
	leases, err := repository.ListOpenLeases(ctx, 2)
	if err != nil || len(leases) != 2 {
		t.Fatalf("leases = %d, err = %v, want 2", len(leases), err)
	}
	if none, err := repository.ListOpenLeases(ctx, 0); err != nil || none != nil {
		t.Fatalf("limit 0 must return nothing, got %v, %v", none, err)
	}
}

// Leases that always fail must not fill every sweep and hide the others.
func TestACheckedLeaseGoesBehindTheOthers(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	var ids []string
	for i, state := range []string{"STOPPED", "FAILED", "STOPPED"} {
		ids = append(ids, insertWorkloadWithLease(t, ctx, pool, state, int64(70+i)))
	}
	// Two rounds: every lease comes up again once the others had their turn.
	for i := range 6 {
		leases, err := repository.ListOpenLeases(ctx, 1)
		if err != nil || len(leases) != 1 || leases[0].WorkloadID != ids[i%3] {
			t.Fatalf("sweep %d: leases = %+v, err = %v, want %s", i, leases, err, ids[i%3])
		}
		if err := repository.MarkLeaseChecked(ctx, ids[i%3]); err != nil {
			t.Fatal(err)
		}
	}
}

// The lease of a failed workload is kept to its term until the tenant asks for
// the stop: ending it deletes the tenant's volumes.
func TestAFailedWorkloadsLeaseIsKeptUntilTheTenantStopsIt(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	failed := insertWorkloadWithLease(t, ctx, pool, "FAILED", 70)
	stopped := insertWorkloadWithLease(t, ctx, pool, "STOPPED", 71)
	kept := func() map[string]bool {
		t.Helper()
		leases, err := repository.ListOpenLeases(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, lease := range leases {
			got[lease.WorkloadID] = lease.KeepToTerm
		}
		return got
	}
	if got, want := kept(), map[string]bool{failed: true, stopped: false}; !maps.Equal(got, want) {
		t.Fatalf("kept = %v, want %v", got, want)
	}
	owner := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'tenant')`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE workloads SET owner_id=$2 WHERE workload_id=$1`, failed, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.RequestStop(ctx, failed, uuid.NewString(), owner, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, want := kept(), map[string]bool{failed: false, stopped: false}; !maps.Equal(got, want) {
		t.Fatalf("after the stop: kept = %v, want %v", got, want)
	}
}
