package workloadapi_test

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"testing"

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

// Only FAILED workloads holding a chain-allocated lease and not yet handled
// are candidates: an off-chain lease, a non-FAILED workload and an already
// released one are all skipped.
func TestListFailedOnChainLeasesSelectsOnlyUnreleasedChainLeases(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	onChain := int64(workloadapi.OnChainLeaseFirstID) + 5
	wantID := insertWorkloadWithLease(t, ctx, pool, "FAILED", onChain)
	insertWorkloadWithLease(t, ctx, pool, "FAILED", 77)                                        // off-chain lease
	insertWorkloadWithLease(t, ctx, pool, "RUNNING", int64(workloadapi.OnChainLeaseFirstID)+6) // not FAILED
	releasedID := insertWorkloadWithLease(t, ctx, pool, "FAILED", int64(workloadapi.OnChainLeaseFirstID)+7)
	if err := repository.MarkLeaseReleased(ctx, releasedID); err != nil {
		t.Fatal(err)
	}

	leases, err := repository.ListFailedOnChainLeases(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 1 || leases[0].WorkloadID != wantID || leases[0].LeaseID != uint64(onChain) {
		t.Fatalf("leases = %+v, want exactly workload %s lease %d", leases, wantID, onChain)
	}
}

func TestMarkLeaseReleasedIsIdempotentAndOnlyForFailedWorkloads(t *testing.T) {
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
	leases, err := repository.ListFailedOnChainLeases(ctx, 10)
	if err != nil || len(leases) != 0 {
		t.Fatalf("leases = %+v, err = %v, want none after release", leases, err)
	}
}

func TestListFailedOnChainLeasesHonoursTheLimit(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	for i := int64(1); i <= 3; i++ {
		insertWorkloadWithLease(t, ctx, pool, "FAILED", int64(workloadapi.OnChainLeaseFirstID)+i)
	}
	leases, err := repository.ListFailedOnChainLeases(ctx, 2)
	if err != nil || len(leases) != 2 {
		t.Fatalf("leases = %d, err = %v, want 2", len(leases), err)
	}
	if none, err := repository.ListFailedOnChainLeases(ctx, 0); err != nil || none != nil {
		t.Fatalf("limit 0 must return nothing, got %v, %v", none, err)
	}
}
