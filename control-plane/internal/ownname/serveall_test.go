package ownname

import (
	"reflect"
	"testing"
)

// A name reaches every live lease that holds it, and no lease that does not.
func TestServeAllGivesEveryLiveLeaseOfTheName(t *testing.T) {
	f := newFixture(10, 10)
	_ = f.t.Open("shop.example.com", Entry{Tenant: "a", Lease: 1, Declaration: "h1"})
	_ = f.t.Open("shop.example.com", Entry{Tenant: "a", Lease: 2, Declaration: "h1"})
	if got := f.t.ServeAll("shop.example.com"); !reflect.DeepEqual(got, []uint64{1, 2}) {
		t.Fatalf("ServeAll = %v, want [1 2]", got)
	}
	f.mu.Lock()
	f.live[1] = false
	f.mu.Unlock()
	if got := f.t.ServeAll("shop.example.com"); !reflect.DeepEqual(got, []uint64{2}) {
		t.Fatalf("a lease that is not live must not be given: %v", got)
	}
	if got := f.t.ServeAll("other.example.com"); got != nil {
		t.Fatalf("an unknown name gives no lease: %v", got)
	}
}
