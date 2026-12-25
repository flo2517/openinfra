package workloadapi_test

import (
	"testing"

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
