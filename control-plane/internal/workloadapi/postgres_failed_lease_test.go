package workloadapi_test

import (
	"context"
	"testing"

	"github.com/openinfra/network/internal/workloadapi"
)

// LJ6: a FAILED workload keeps its lease, and with it the Agent's slot and the
// volumes, until the lease is released. So it must keep counting toward its
// owner's quota and its provider's reserved capacity. Once the lease is
// released it stops counting.
func TestAFailedWorkloadWithAnOpenLeaseCountsTowardQuotaAndCapacity(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	owner := insertOwner(t, ctx, pool)
	id := insertWorkloadWithLease(t, ctx, pool, "FAILED", int64(workloadapi.OnChainLeaseFirstID)+61)
	if _, err := pool.Exec(ctx, `UPDATE workloads SET owner_id=$1, reserved_cpu_millicores=500, reserved_ram_mb=256, reserved_storage_gb=1, reserved_ingress_mbps=10, reserved_egress_mbps=10 WHERE workload_id=$2`, owner, id); err != nil {
		t.Fatal(err)
	}

	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), 1); err == nil {
		t.Fatal("a failed workload whose lease is still open did not count toward the quota")
	}
	assertReservedCPU(t, ctx, repository, 500, "while the failed workload's lease is open")

	if err := repository.MarkLeaseReleased(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), 1); err != nil {
		t.Fatalf("a failed workload whose lease is released still counts toward the quota: %v", err)
	}
	assertReservedCPU(t, ctx, repository, 0, "after the failed workload's lease is released")
}

func assertReservedCPU(t *testing.T, ctx context.Context, repository *workloadapi.PostgresRepository, want int64, when string) {
	t.Helper()
	cpu, _, _, _, _, err := repository.ProviderReservedTotals(ctx, "provider-a")
	if err != nil {
		t.Fatal(err)
	}
	if cpu != want {
		t.Fatalf("reserved CPU %s = %d, want %d", when, cpu, want)
	}
}

// The same rule for a STOPPED workload whose close was deferred: its lease is
// still open, so its reservation is still held on the provider.
func TestAStoppedWorkloadWithADeferredCloseHoldsCapacity(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	id := stopDeferred(t, ctx, pool, repository, int64(workloadapi.OnChainLeaseFirstID)+71)
	if _, err := pool.Exec(ctx, `UPDATE workloads SET reserved_cpu_millicores=500 WHERE workload_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	assertReservedCPU(t, ctx, repository, 500, "while the stopped workload's deferred close is open")

	if err := repository.MarkLeaseReleased(ctx, id); err != nil {
		t.Fatal(err)
	}
	assertReservedCPU(t, ctx, repository, 0, "after the stopped workload's lease is released")
}

// A normal stop never defers its close: the workload is STOPPED with its lease
// not deferred, so it holds neither its owner's quota place nor its provider's
// capacity, as before.
func TestANormalStopFreesItsPlaceAsBefore(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	owner := insertOwner(t, ctx, pool)
	id := insertWorkloadWithLease(t, ctx, pool, "STOPPED", int64(workloadapi.OnChainLeaseFirstID)+81)
	if _, err := pool.Exec(ctx, `UPDATE workloads SET owner_id=$1, reserved_cpu_millicores=500 WHERE workload_id=$2`, owner, id); err != nil {
		t.Fatal(err)
	}

	assertReservedCPU(t, ctx, repository, 0, "after a normal stop")
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), 1); err != nil {
		t.Fatalf("a normal stop still holds its owner's quota place: %v", err)
	}
}
