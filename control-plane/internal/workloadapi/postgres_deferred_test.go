package workloadapi_test

import (
	"testing"

	"github.com/openinfra/network/internal/workloadapi"
)

// A stop that finds its lease Created ends STOPPED with the lease queued for the
// janitor. A normal stop never queues a lease.
func TestAStopDeferredByAnUnactivatedLeaseIsQueuedForTheJanitorOnly(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	deferredLease := int64(workloadapi.OnChainLeaseFirstID) + 11
	normalLease := int64(workloadapi.OnChainLeaseFirstID) + 12
	deferredID := insertWorkloadWithLease(t, ctx, pool, "STOPPING", deferredLease)
	normalID := insertWorkloadWithLease(t, ctx, pool, "STOPPING", normalLease)
	for _, id := range []string{deferredID, normalID} {
		if _, err := pool.Exec(ctx, `UPDATE workloads SET worker_id='worker-a', worker_lease_until=now()+interval '5 minutes' WHERE workload_id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	var deferredVersion, normalVersion int64
	if err := pool.QueryRow(ctx, `SELECT version FROM workloads WHERE workload_id=$1`, deferredID).Scan(&deferredVersion); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT version FROM workloads WHERE workload_id=$1`, normalID).Scan(&normalVersion); err != nil {
		t.Fatal(err)
	}

	if err := repository.MarkStoppedLeaseDeferred(ctx, workloadapi.Workload{WorkloadID: deferredID, Version: deferredVersion, WorkerID: "worker-a"}, uint64(deferredLease)); err != nil {
		t.Fatal(err)
	}
	if err := repository.MarkStopped(ctx, workloadapi.Workload{WorkloadID: normalID, Version: normalVersion, WorkerID: "worker-a"}, uint64(normalLease)); err != nil {
		t.Fatal(err)
	}

	var state string
	var deferred bool
	if err := pool.QueryRow(ctx, `SELECT state, lease_close_deferred FROM workloads WHERE workload_id=$1`, deferredID).Scan(&state, &deferred); err != nil {
		t.Fatal(err)
	}
	if state != "STOPPED" || !deferred {
		t.Fatalf("deferred stop: state=%s deferred=%v, want STOPPED and true", state, deferred)
	}

	leases, err := repository.ListDeferredStopLeases(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 1 || leases[0].WorkloadID != deferredID || leases[0].LeaseID != uint64(deferredLease) {
		t.Fatalf("deferred leases = %+v, want only workload %s", leases, deferredID)
	}

	if err := repository.MarkLeaseReleased(ctx, deferredID); err != nil {
		t.Fatal(err)
	}
	leases, err = repository.ListDeferredStopLeases(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 0 {
		t.Fatalf("after release the deferred list = %+v, want empty", leases)
	}
}
