package tenantcall

import "testing"

func TestTenantRequestedNeedsCompletedAndTheCallInTheTerminalBlock(t *testing.T) {
	done := Lease{State: LeaseCompleted}
	if !TenantRequestedHolds(done, 100, 100, Found) {
		t.Fatal("completed, terminal at the anchor, call found: must hold")
	}
	if TenantRequestedHolds(done, 101, 100, Found) {
		t.Fatal("terminal block after the anchor must not hold")
	}
	if TenantRequestedHolds(done, 100, 100, NotVerified) {
		t.Fatal("a wrapped call must not give TENANT_REQUESTED")
	}
	if TenantRequestedHolds(done, 100, 100, NotFound) {
		t.Fatal("no call in the terminal block must not hold")
	}
	if TenantRequestedHolds(Lease{State: LeaseActive}, 100, 100, Found) {
		t.Fatal("a lease that is not Completed must not hold")
	}
}
