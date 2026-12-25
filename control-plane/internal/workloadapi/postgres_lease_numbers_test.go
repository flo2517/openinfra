package workloadapi_test

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/openinfra/network/internal/workloadapi"
)

func TestLeaseNumbersStartAtARandomPointOnlyWhenUnused(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	if err := repository.StartLeaseNumbers(ctx); err != nil {
		t.Fatal(err)
	}
	next := func() (number uint64) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT nextval('workload_lease_id_seq')`).Scan(&number); err != nil {
			t.Fatal(err)
		}
		return number
	}
	first := next()
	// 1 is a possible draw, at one chance in two thousand million.
	if first <= 1 || first > workloadapi.OnChainLeaseFirstID/2 {
		t.Fatalf("first lease number = %d, want a random one in the lower half of the caller's ids", first)
	}
	if err := repository.StartLeaseNumbers(ctx); err != nil {
		t.Fatal(err)
	}
	if got := next(); got != first+1 {
		t.Fatalf("lease number after a restart = %d, want %d", got, first+1)
	}
}

func TestReplaceLeaseNumberMovesThePendingWorkloadForward(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	// A database that counts from 1, as one made before the random start does.
	insertProvider(t, ctx, pool, "provider-a")
	item := insertSchedulingWorkload(t, ctx, pool, 100, 64, 0)
	capacity := workloadapi.ProviderCapacity{TotalCPUMillicores: 4000, TotalRAMMB: 8192, TotalStorageGB: 100}
	held, err := repository.AssignLease(ctx, item, "provider-a", [32]byte{1}, capacity)
	if err != nil {
		t.Fatal(err)
	}
	read := func() (number int64, state string) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT lease_id, state FROM workloads WHERE workload_id=$1`, item.WorkloadID).Scan(&number, &state); err != nil {
			t.Fatal(err)
		}
		return number, state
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
	if number, _ := read(); number != int64(held) {
		t.Fatalf("lease id = %d, want %d still", number, held)
	}

	if err := repository.ReplaceLeaseNumber(ctx, claimed); err != nil {
		t.Fatal(err)
	}
	number, state := read()
	if state != "LEASE_PENDING" || number <= int64(held)+1000 || number > int64(workloadapi.OnChainLeaseFirstID) {
		t.Fatalf("state %s, lease id %d after %d: want a far higher id the caller may choose", state, number, held)
	}
	// The claim still holds, so the retry that follows is recorded.
	if err := repository.RetryLater(ctx, claimed, "LEASE_NUMBER_TAKEN", "taken", 0); err != nil {
		t.Fatal(err)
	}
}
