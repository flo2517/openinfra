package ownname

import (
	"testing"
)

// A cut closes the connections of one lease on a name. When one of two leases of a shared
// name is revoked, the name stays up, but the revoked lease's connections must still be cut.
func TestARevokedLeaseIsCutWhileTheNameStays(t *testing.T) {
	f := newFixture(10, 10)
	if err := f.t.Open("shared.example.com", Entry{Tenant: "a", Lease: 1, Declaration: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.Open("shared.example.com", Entry{Tenant: "a", Lease: 2, Declaration: "h2"}); err != nil {
		t.Fatal(err)
	}
	if !f.t.RemoveLease("shared.example.com", 1) {
		t.Fatal("lease 1 is in the name")
	}
	f.mu.Lock()
	cuts, leases := append([]string(nil), f.cuts...), append([]uint64(nil), f.cutLeases...)
	f.mu.Unlock()
	if len(leases) != 1 || leases[0] != 1 || cuts[0] != "shared.example.com" {
		t.Fatalf("the revoked lease's connections must be cut: cuts %v leases %v", cuts, leases)
	}
	if _, err := f.t.Serve("shared.example.com"); err != nil {
		t.Fatalf("the name stays up through lease 2: %v", err)
	}
}
