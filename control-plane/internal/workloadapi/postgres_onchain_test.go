package workloadapi_test

import (
	"errors"
	"testing"

	"github.com/openinfra/network/internal/workloadapi"
)

// ADR-038 §7 (issue #50): the chain's decision is recorded verbatim. The
// provider and lease id come from pallet-scheduling's finalized storage, the
// transition is the same SCHEDULING -> LEASE_PENDING CAS AssignLease makes,
// and -- unlike AssignLease -- there is NO Postgres-side capacity ceiling:
// the on-chain ledger is the arbiter.
func TestAssignOnChainLeaseRecordsTheChainsDecisionVerbatim(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	insertProvider(t, ctx, pool, "chain-named-provider")
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 1024, 10)
	chainLeaseID := uint64(1)<<32 + 17 // pallet-scheduling's partitioned id space
	hash := [32]byte{9, 9, 9}

	if err := repository.AssignOnChainLease(ctx, item, "chain-named-provider", chainLeaseID, hash); err != nil {
		t.Fatalf("AssignOnChainLease: %v", err)
	}
	stored, err := repository.Get(ctx, item.WorkloadID, item.OwnerID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.State != "LEASE_PENDING" || stored.ProviderID != "chain-named-provider" {
		t.Fatalf("state/provider = %s/%s", stored.State, stored.ProviderID)
	}
	if stored.LeaseID != "4294967313" {
		t.Fatalf("lease id = %s, want the chain-assigned 4294967313", stored.LeaseID)
	}
	var resourceHash []byte
	if err := pool.QueryRow(ctx, `SELECT resource_hash FROM workloads WHERE workload_id=$1`, item.WorkloadID).Scan(&resourceHash); err != nil {
		t.Fatal(err)
	}
	if len(resourceHash) != 32 || resourceHash[0] != 9 {
		t.Fatalf("resource hash = %x, want the chain's", resourceHash)
	}
}

// No off-chain ceiling: a provider the Postgres ledger considers full is
// still assignable when the CHAIN named it (its own ledger decided there was
// room). Mixing the two ledgers would be a second source of truth that can
// only drift.
func TestAssignOnChainLeaseIgnoresThePostgresCapacityLedger(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	// 4000 millicores already committed off-chain; AssignLease against a
	// 4000 ceiling would reject another 1000.
	insertOpenWorkload(t, ctx, pool, "provider-a", "RUNNING", 4000, 4096, 10)
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 1024, 10)

	if err := repository.AssignOnChainLease(ctx, item, "provider-a", uint64(1)<<32+1, [32]byte{1}); err != nil {
		t.Fatalf("AssignOnChainLease must not apply the off-chain ceiling: %v", err)
	}
}

// A worker that lost its claim while the chain call was in flight gets
// ErrConflict, and the row is untouched (the next claimant replays the same
// idempotent on-chain decision).
func TestAssignOnChainLeaseWithAStaleClaimIsAConflict(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	insertProvider(t, ctx, pool, "provider-a")
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 1024, 10)
	stale := item
	stale.Version--

	err := repository.AssignOnChainLease(ctx, stale, "provider-a", uint64(1)<<32+2, [32]byte{2})
	if !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("err = %v, want ErrConflict", err)
	}
	stored, err := repository.Get(ctx, item.WorkloadID, item.OwnerID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.State != "SCHEDULING" {
		t.Fatalf("a conflicting assignment must not move the row: state = %s", stored.State)
	}
}
