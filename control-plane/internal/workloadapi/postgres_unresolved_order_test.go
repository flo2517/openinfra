package workloadapi_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/workloadapi"
)

// A stopped workload whose order was sent keeps its owner's place until the
// order is resolved. One whose order was never sent is finished at once.
func TestAStoppedWorkloadWithAnOrderUnderWayKeepsItsPlace(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	never := claimStopping(t, ctx, pool, repository, insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10))
	if err := repository.MarkStoppedWithoutLease(ctx, never); err != nil {
		t.Fatal(err)
	}
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10)
	if err := repository.MarkChainOrderSent(ctx, item); err != nil {
		t.Fatal(err)
	}
	stopping := claimStopping(t, ctx, pool, repository, item)
	if err := repository.MarkChainOrderSent(ctx, item); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("an order for a stopped workload: err = %v, want ErrConflict", err)
	}
	if err := repository.MarkStoppedWithoutLease(ctx, stopping); err != nil {
		t.Fatal(err)
	}

	orders, err := repository.ListUnresolvedOrders(ctx, 10)
	if err != nil || len(orders) != 1 || orders[0].WorkloadID != item.WorkloadID {
		t.Fatalf("unresolved = %+v err = %v, want only %s", orders, err, item.WorkloadID)
	}
	again := func(ownerID string) error {
		id := uuid.NewString()
		_, err := repository.CreateOrGet(ctx, workloadapi.Workload{WorkloadID: id, RequestID: uuid.NewString(), OwnerID: ownerID, Definition: []byte{1}, Image: "example.invalid/image", State: "REQUESTED"}, 1)
		return err
	}
	if err := again(never.OwnerID); err != nil {
		t.Fatalf("the owner with nothing under way: %v", err)
	}
	if err := again(item.OwnerID); !errors.Is(err, workloadapi.ErrQuotaExceeded) {
		t.Fatalf("the owner with an order under way: err = %v, want ErrQuotaExceeded", err)
	}

	if err := repository.RecordLateLease(ctx, item.WorkloadID, "unknown-provider", 1<<32+5, [32]byte{7}); err != nil {
		t.Fatal(err)
	}
	if err := repository.RecordLateLease(ctx, item.WorkloadID, "unknown-provider", 1<<32+6, [32]byte{7}); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("a second lease: err = %v, want ErrConflict", err)
	}
	open, err := repository.ListOpenLeases(ctx, 10)
	if err != nil || len(open) != 1 || open[0].LeaseID != 1<<32+5 || open[0].ResourceHash != [32]byte{7} || open[0].KeepToTerm {
		t.Fatalf("open leases = %+v err = %v", open, err)
	}
	if err := again(item.OwnerID); !errors.Is(err, workloadapi.ErrQuotaExceeded) {
		t.Fatalf("while the lease is open: err = %v, want ErrQuotaExceeded", err)
	}
	if err := repository.MarkLeaseReleased(ctx, item.WorkloadID); err != nil {
		t.Fatal(err)
	}
	if err := again(item.OwnerID); err != nil {
		t.Fatalf("after the lease was given back: %v", err)
	}
}

// A workload that its Agent ended by itself holds its place while its lease is
// open on the chain, and no longer once the lease is given back.
func TestAWorkloadItsAgentEndedKeepsItsPlaceWhileItsLeaseIsOpen(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	workloadID := insertReconcilableWorkload(t, ctx, pool, "provider-a", "RUNNING")
	reservedRAM := func() int64 {
		t.Helper()
		_, ram, _, _, _, err := repository.ProviderReservedTotals(ctx, "provider-a")
		if err != nil {
			t.Fatal(err)
		}
		return ram
	}
	applied, err := repository.ReconcileFromAgent(ctx, workloadID, "provider-a", []string{"RUNNING"}, "STOPPED", "", "")
	if err != nil || !applied {
		t.Fatalf("applied = %v err = %v", applied, err)
	}
	if ram := reservedRAM(); ram != 1 {
		t.Fatalf("reserved RAM while the lease is open = %d, want 1", ram)
	}
	if err := repository.MarkLeaseReleased(ctx, workloadID); err != nil {
		t.Fatal(err)
	}
	if ram := reservedRAM(); ram != 0 {
		t.Fatalf("reserved RAM after the lease was given back = %d, want 0", ram)
	}
}
