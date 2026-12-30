package workloadapi_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openinfra/network/internal/workloadapi"
)

// Each lease draws its own id: none follows from an earlier one, which is what
// lets an id be taken ahead of time, or given again after a restore.
func TestAssignLeaseDrawsAnIDForEachLease(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	insertProvider(t, ctx, pool, "provider-a")
	capacity := workloadapi.ProviderCapacity{TotalCPUMillicores: 4000, TotalRAMMB: 8192, TotalStorageGB: 100}
	var ids []uint64
	for range 4 {
		id, err := repository.AssignLease(ctx, insertSchedulingWorkload(t, ctx, pool, 100, 64, 0), "provider-a", [32]byte{1}, capacity)
		if err != nil {
			t.Fatal(err)
		}
		if id == 0 || id >= workloadapi.OnChainLeaseFirstID {
			t.Fatalf("lease id %d is not one the caller may choose", id)
		}
		ids = append(ids, id)
		// The next claim must take the next workload, not this one again.
		if _, err := pool.Exec(ctx, `UPDATE workloads SET next_attempt_at=now()+interval '1 hour' WHERE lease_id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(ids)
	for i := 1; i < len(ids); i++ {
		// Four draws from four thousand million: within a thousand of each
		// other by chance about once in a million runs.
		if ids[i]-ids[i-1] < 1000 {
			t.Fatalf("lease ids %v follow each other", ids)
		}
	}
}

func TestReplaceLeaseNumberGivesThePendingWorkloadAnotherID(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	insertProvider(t, ctx, pool, "provider-a")
	item := insertSchedulingWorkload(t, ctx, pool, 100, 64, 0)
	capacity := workloadapi.ProviderCapacity{TotalCPUMillicores: 4000, TotalRAMMB: 8192, TotalStorageGB: 100}
	held, err := repository.AssignLease(ctx, item, "provider-a", [32]byte{1}, capacity)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := repository.ClaimNext(ctx, "test-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if claimed.LeaseID != strconv.FormatUint(held, 10) {
		t.Fatalf("claimed lease %s, assigned %d", claimed.LeaseID, held)
	}

	// Another worker's claim changes nothing.
	stale := claimed
	stale.WorkerID = "another-worker"
	if err := repository.ReplaceLeaseNumber(ctx, stale); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("err = %v, want a conflict", err)
	}
	if number, _ := leaseOf(t, ctx, pool, item.WorkloadID); number != held {
		t.Fatalf("lease id = %d, want %d still", number, held)
	}

	if err := repository.ReplaceLeaseNumber(ctx, claimed); err != nil {
		t.Fatal(err)
	}
	number, state := leaseOf(t, ctx, pool, item.WorkloadID)
	if state != "LEASE_PENDING" || number == held || number == 0 || number >= workloadapi.OnChainLeaseFirstID {
		t.Fatalf("state %s, lease id %d after %d: want another id the caller may choose", state, number, held)
	}
	// The claim still holds, so the retry that follows is recorded.
	if err := repository.RetryLater(ctx, claimed, "LEASE_NUMBER_TAKEN", "taken", 0); err != nil {
		t.Fatal(err)
	}
}

func leaseOf(t *testing.T, ctx context.Context, pool *pgxpool.Pool, workloadID string) (number uint64, state string) {
	t.Helper()
	if err := pool.QueryRow(ctx, `SELECT lease_id, state FROM workloads WHERE workload_id=$1`, workloadID).Scan(&number, &state); err != nil {
		t.Fatal(err)
	}
	return number, state
}
