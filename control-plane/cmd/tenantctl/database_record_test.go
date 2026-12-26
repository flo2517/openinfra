package main

import (
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
)

// The record is what lets the database run, so it goes only when the lease is proven over. A lease cancelled or
// abandoned before its start still reads Created, and its deposit must come back too.
func TestRecordRemovableOnlyOnceTheLeaseIsOver(t *testing.T) {
	const disputed = 4
	for _, c := range []struct {
		name   string
		state  byte
		reason byte
		found  bool
		ok     bool
	}{
		{"completed", tenantclient.LeaseStateCompleted, tenantclient.EndReasonTenantStopped, true, true},
		{"expired", tenantclient.LeaseStateExpired, tenantclient.EndReasonTermOver, true, true},
		{"completed before reasons were recorded", tenantclient.LeaseStateCompleted, 0, false, true},
		{"cancelled before its start", tenantclient.LeaseStateCreated, tenantclient.EndReasonCancelledBeforeStart, true, true},
		{"abandoned before its start", tenantclient.LeaseStateCreated, tenantclient.EndReasonAbandonedBeforeStart, true, true},
		{"not started yet", tenantclient.LeaseStateCreated, 0, false, false},
		{"created with a reason that is no cancellation", tenantclient.LeaseStateCreated, tenantclient.EndReasonTenantStopped, true, false},
		{"running", tenantclient.LeaseStateActive, 0, false, false},
		{"disputed", disputed, 0, false, false},
	} {
		if err := recordRemovable(7, c.state, c.reason, c.found); (err == nil) != c.ok {
			t.Errorf("%s: got %v, want allowed=%v", c.name, err, c.ok)
		}
	}
}

func TestADatabaseDirectoryIsOneOrder(t *testing.T) {
	dir := t.TempDir()
	first, second := [32]byte{1}, [32]byte{2}
	if err := claimDatabaseDirectory(dir, first); err != nil {
		t.Fatal(err)
	}
	if err := writeDatabaseLease(dir, 42, first); err != nil {
		t.Fatal(err)
	}
	if err := claimDatabaseDirectory(dir, first); err != nil {
		t.Fatalf("a rerun of the same order must go on: %v", err)
	}
	if err := claimDatabaseDirectory(dir, second); err == nil || !strings.Contains(err.Error(), "Nothing is paid") {
		t.Fatalf("a second order from the same directory must be refused before it is paid: %v", err)
	}
	if lease, spec, err := readDatabaseLease(dir); err != nil || lease != 42 || spec != first {
		t.Fatalf("a refused order changed the lease file: %d %x %v", lease, spec, err)
	}
}

func TestTheBalanceCheckCountsTheLocatorsNotTheSpec(t *testing.T) {
	one, two := tenantclient.RequiredDatabaseBalance(1), tenantclient.RequiredDatabaseBalance(2)
	if two <= one || two-one != tenantclient.GroupDepositPerReplica(2)-tenantclient.GroupDepositPerReplica(1) {
		t.Fatalf("one more locator must add exactly its deposit: got %d and %d units", one, two)
	}
}
