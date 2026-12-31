package ownname

import (
	"errors"
	"reflect"
	"sort"
	"sync"
	"testing"
)

// fixture is a table with a set of live leases and a record of the names cut.
type fixture struct {
	mu        sync.Mutex
	live      map[uint64]bool
	cuts      []string
	cutLeases []uint64 // the lease of each cut, in the same order
	t         *Table
}

func newFixture(limitAll, limitTenant int) *fixture {
	f := &fixture{live: map[uint64]bool{1: true, 2: true, 3: true}}
	f.t = NewTable(limitAll, limitTenant, 4, "gateway.test",
		func(l uint64) bool { f.mu.Lock(); defer f.mu.Unlock(); return f.live[l] },
		func(name string, lease uint64) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.cuts = append(f.cuts, name)
			f.cutLeases = append(f.cutLeases, lease)
		})
	return f
}

func (f *fixture) cutNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.cuts...)
	sort.Strings(out)
	return out
}

func TestRestartStartsEmpty(t *testing.T) {
	f := newFixture(10, 10)
	if _, err := f.t.Serve("shop.example.com"); !errors.Is(err, ErrNoSuchEntry) {
		t.Fatalf("a fresh table served a name: %v", err)
	}
}

func TestOpenAndServeWhileTheLeaseIsLive(t *testing.T) {
	f := newFixture(10, 10)
	if err := f.t.Open("shop.example.com", Entry{Tenant: "a", Lease: 1, Declaration: "h1"}); err != nil {
		t.Fatal(err)
	}
	if l, err := f.t.Serve("shop.example.com"); err != nil || l != 1 {
		t.Fatalf("serve: lease %d, err %v", l, err)
	}
}

func TestTheNameStopsWhenItsLeaseIsNotLive(t *testing.T) {
	f := newFixture(10, 10)
	_ = f.t.Open("shop.example.com", Entry{Tenant: "a", Lease: 1, Declaration: "h1"})
	f.mu.Lock()
	f.live[1] = false
	f.mu.Unlock()
	if _, err := f.t.Serve("shop.example.com"); !errors.Is(err, ErrNotLive) {
		t.Fatalf("a name served by a dead lease: %v", err)
	}
}

// The four ways a lease stops: each closes its names at once, with the connections cut.
func TestEachLeaseEndingCutsItsNames(t *testing.T) {
	for _, reason := range []string{"ended", "revoked", "pin lost", "key statement lost"} {
		t.Run(reason, func(t *testing.T) {
			f := newFixture(10, 10)
			_ = f.t.Open("a.example.com", Entry{Tenant: "t", Lease: 1, Declaration: "h1"})
			_ = f.t.Open("b.example.com", Entry{Tenant: "t", Lease: 2, Declaration: "h2"})
			if n := f.t.LeaseDown(1, reason); n != 1 {
				t.Fatalf("closed %d names, want 1", n)
			}
			if got := f.cutNames(); !reflect.DeepEqual(got, []string{"a.example.com"}) {
				t.Fatalf("cut %v, want only the name of the ended lease", got)
			}
			if _, err := f.t.Serve("a.example.com"); err == nil {
				t.Fatal("the name still serves after its lease ended")
			}
			if _, err := f.t.Serve("b.example.com"); err != nil {
				t.Fatal("another lease's name was closed too")
			}
		})
	}
}

func TestClosingANameLeavesTheLeaseAlone(t *testing.T) {
	f := newFixture(10, 10)
	_ = f.t.Open("shop.example.com", Entry{Tenant: "a", Lease: 1, Declaration: "h1"})
	f.t.CloseName("shop.example.com")
	if got := f.cutNames(); !reflect.DeepEqual(got, []string{"shop.example.com"}) {
		t.Fatalf("cut %v", got)
	}
	f.mu.Lock()
	stillLive := f.live[1]
	f.mu.Unlock()
	if !stillLive {
		t.Fatal("the lease was touched by a name close")
	}
}

func TestANewRecordOfTheSameAccountAddsAnEntry(t *testing.T) {
	f := newFixture(10, 10)
	_ = f.t.Open("shop.example.com", Entry{Tenant: "a", Lease: 1, Declaration: "h1"})
	if err := f.t.Open("shop.example.com", Entry{Tenant: "a", Lease: 2, Declaration: "h2"}); err != nil {
		t.Fatal(err)
	}
	if got := f.cutNames(); len(got) != 0 {
		t.Fatalf("a new record of the same account cut the name: %v", got)
	}
	if st := f.t.StateOf("shop.example.com"); len(st.Decls) != 2 {
		t.Fatalf("the name holds %v, want both records", st.Decls)
	}
}

func TestANameIsServedByOneKindOnly(t *testing.T) {
	f := newFixture(10, 10)
	if err := f.t.MarkLease("shop.gateway.test", 1); err != nil {
		t.Fatal(err)
	}
	if err := f.t.Open("shop.gateway.test", Entry{Tenant: "a", Lease: 2, Declaration: "h1"}); !errors.Is(err, ErrGatewayName) {
		t.Fatalf("an own-domain entry took a name under the gateway suffix: %v", err)
	}
	g := newFixture(10, 10)
	_ = g.t.Open("other.example.com", Entry{Tenant: "a", Lease: 1, Declaration: "h1"})
	if err := g.t.MarkLease("other.example.com", 1); !errors.Is(err, ErrGatewayName) {
		t.Fatalf("a lease mark took a name outside the gateway suffix: %v", err)
	}
}

func TestAFullTableRefusesNewNamesAndKeepsTheOthers(t *testing.T) {
	f := newFixture(2, 10)
	_ = f.t.Open("a.example.com", Entry{Tenant: "a", Lease: 1, Declaration: "h1"})
	_ = f.t.Open("b.example.com", Entry{Tenant: "b", Lease: 2, Declaration: "h2"})
	if err := f.t.Open("c.example.com", Entry{Tenant: "c", Lease: 3, Declaration: "h3"}); !errors.Is(err, ErrTableFull) {
		t.Fatalf("a full table accepted a new name: %v", err)
	}
	if got := f.cutNames(); len(got) != 0 {
		t.Fatalf("a refusal cut other names: %v", got)
	}
	if _, err := f.t.Serve("a.example.com"); err != nil {
		t.Fatal("an existing name stopped serving when the table refused a new one")
	}
}

func TestThePerTenantLimitHoldsAndIsFreedOnClose(t *testing.T) {
	f := newFixture(10, 1)
	_ = f.t.Open("a.example.com", Entry{Tenant: "t", Lease: 1, Declaration: "h1"})
	if err := f.t.Open("b.example.com", Entry{Tenant: "t", Lease: 2, Declaration: "h2"}); !errors.Is(err, ErrTableFull) {
		t.Fatalf("the tenant went over its limit: %v", err)
	}
	f.t.CloseName("a.example.com")
	if err := f.t.Open("b.example.com", Entry{Tenant: "t", Lease: 2, Declaration: "h2"}); err != nil {
		t.Fatalf("a freed slot was not reusable: %v", err)
	}
}

func TestALeaseServesAtMostFiveNames(t *testing.T) {
	f := newFixture(100, 100)
	names := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com", "f.example.com"}
	for _, n := range names[:MaxNamesPerLease] {
		if err := f.t.Open(n, Entry{Tenant: "t", Lease: 1, Declaration: "h"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.t.Open(names[5], Entry{Tenant: "t", Lease: 1, Declaration: "h"}); !errors.Is(err, ErrLeaseFull) {
		t.Fatalf("a sixth name on one lease was accepted: %v", err)
	}
	if err := f.t.Open(names[5], Entry{Tenant: "t", Lease: 2, Declaration: "h"}); err != nil {
		t.Fatalf("another lease could not take a name: %v", err)
	}
	if n := f.t.LeaseNames(1); n != MaxNamesPerLease {
		t.Fatalf("lease 1 counts %d names", n)
	}
}

func TestAMoveCountsAgainstTheNewLeaseOnly(t *testing.T) {
	f := newFixture(100, 100)
	for _, n := range []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"} {
		_ = f.t.Open(n, Entry{Tenant: "t", Lease: 1, Declaration: "h"})
	}
	_ = f.t.Open("x.example.com", Entry{Tenant: "t", Lease: 2, Declaration: "h"})
	if err := f.t.Open("x.example.com", Entry{Tenant: "t", Lease: 1, Declaration: "h"}); !errors.Is(err, ErrLeaseFull) {
		t.Fatalf("a move onto a full lease was accepted: %v", err)
	}
	if n := f.t.LeaseNames(2); n != 1 {
		t.Fatalf("a refused move changed the old lease's count: %d", n)
	}
}

func TestClosingANameFreesItsLeaseSlot(t *testing.T) {
	f := newFixture(100, 100)
	for _, n := range []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"} {
		_ = f.t.Open(n, Entry{Tenant: "t", Lease: 1, Declaration: "h"})
	}
	f.t.CloseName("a.example.com")
	if err := f.t.Open("f.example.com", Entry{Tenant: "t", Lease: 1, Declaration: "h"}); err != nil {
		t.Fatalf("a freed slot was not reusable: %v", err)
	}
}

// DN20: two leases with the same record share the name; one ending does not cut it.
func TestTwoLeasesOfOneRecordShareTheNameWithoutCuts(t *testing.T) {
	f := newFixture(10, 10)
	_ = f.t.Open("shop.example.com", Entry{Tenant: "t", Lease: 1, Declaration: "h"})
	_ = f.t.Open("shop.example.com", Entry{Tenant: "t", Lease: 2, Declaration: "h"})
	if n := f.t.LeaseDown(1, "ended"); n != 0 {
		t.Fatalf("one lease ending closed %d names while another still holds the record", n)
	}
	// The ending lease's own connections are cut; the name, served by lease 2, is not closed.
	if got := f.cutNames(); len(got) != 1 || got[0] != "shop.example.com" {
		t.Fatalf("the ending lease's connections are cut, the name stays: %v", got)
	}
	if l, err := f.t.Serve("shop.example.com"); err != nil || l != 2 {
		t.Fatalf("serve after one lease ended: lease %d, err %v", l, err)
	}
	f.mu.Lock()
	f.cuts, f.cutLeases = nil, nil
	f.mu.Unlock()
	if n := f.t.LeaseDown(2, "ended"); n != 1 {
		t.Fatalf("the last lease ending closed %d names", n)
	}
	if got := f.cutNames(); !reflect.DeepEqual(got, []string{"shop.example.com"}) || !reflect.DeepEqual(f.cutLeases, []uint64{2}) {
		t.Fatalf("cut %v of leases %v when the last lease ended", got, f.cutLeases)
	}
}

// DN21: marks are bounded, refuse names outside the suffix, and are removed with their lease.
func TestMarksAreBoundedAndEndWithTheirLease(t *testing.T) {
	f := newFixture(10, 10)
	for i, n := range []string{"a.gateway.test", "b.gateway.test", "c.gateway.test", "d.gateway.test"} {
		if err := f.t.MarkLease(n, uint64(i)+1); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.t.MarkLease("e.gateway.test", 9); !errors.Is(err, ErrMarkLimit) {
		t.Fatalf("a mark past the bound was accepted: %v", err)
	}
	f.t.LeaseDown(1, "ended")
	if err := f.t.MarkLease("e.gateway.test", 9); err != nil {
		t.Fatalf("a mark was not freed with its lease: %v", err)
	}
	if err := f.t.MarkLease("x.example.com", 9); !errors.Is(err, ErrGatewayName) {
		t.Fatalf("a mark outside the suffix was accepted: %v", err)
	}
}

// Names that are not canonical are refused, so SHOP.example and shop.example cannot be two entries.
func TestNonCanonicalNamesAreRefused(t *testing.T) {
	f := newFixture(10, 10)
	for _, n := range []string{"SHOP.example.com", "shop.example.com.", "shop"} {
		if err := f.t.Open(n, Entry{Tenant: "t", Lease: 1, Declaration: "h"}); err == nil {
			t.Fatalf("a non-canonical name %q was accepted", n)
		}
	}
}

// DN25: a callback may read the table; no callback runs under the lock.
func TestCallbacksRunOutsideTheLock(t *testing.T) {
	var tbl *Table
	tbl = NewTable(10, 10, 4, "gateway.test", func(uint64) bool { return tbl.Len() >= 0 }, func(string, uint64) { _ = tbl.Len() })
	_ = tbl.Open("shop.example.com", Entry{Tenant: "t", Lease: 1, Declaration: "h"})
	if _, err := tbl.Serve("shop.example.com"); err != nil {
		t.Fatal(err)
	}
	tbl.CloseName("shop.example.com")
}

func TestReplaceMovesOnlyTheExpectedHolder(t *testing.T) {
	f := newFixture(100, 100)
	_ = f.t.Open("shop.example.com", Entry{Tenant: "old", Lease: 1, Declaration: "h1"})
	// Wrong expectation: nothing changes and nothing is cut.
	if err := f.t.Replace("shop.example.com", HolderState{Held: true, Tenant: "someone", Decls: []string{"h1"}}, Entry{Tenant: "new", Lease: 2, Declaration: "h2"}); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("a replace against the wrong holder was accepted: %v", err)
	}
	if got := f.cutNames(); len(got) != 0 {
		t.Fatalf("a refused replace cut %v", got)
	}
	if err := f.t.Replace("shop.example.com", HolderState{Held: true, Tenant: "old", Decls: []string{"h1"}}, Entry{Tenant: "new", Lease: 2, Declaration: "h2"}); err != nil {
		t.Fatal(err)
	}
	if got := f.cutNames(); !reflect.DeepEqual(got, []string{"shop.example.com"}) {
		t.Fatalf("the replace cut %v", got)
	}
	if tenant, _, _ := f.t.Holder("shop.example.com"); tenant != "new" {
		t.Fatal("the name did not pass to the new holder")
	}
}

func TestReplaceRefusedByLimitChangesNothing(t *testing.T) {
	f := newFixture(100, 1)
	_ = f.t.Open("a.example.com", Entry{Tenant: "old", Lease: 1, Declaration: "h1"})
	_ = f.t.Open("b.example.com", Entry{Tenant: "y", Lease: 2, Declaration: "h2"})
	// "y" is at its per-tenant limit of one name: taking a.example.com over would exceed it.
	if err := f.t.Replace("a.example.com", HolderState{Held: true, Tenant: "old", Decls: []string{"h1"}}, Entry{Tenant: "y", Lease: 3, Declaration: "h3"}); !errors.Is(err, ErrTableFull) {
		t.Fatalf("a replace past the tenant limit was accepted: %v", err)
	}
	if got := f.cutNames(); len(got) != 0 {
		t.Fatalf("a refused replace cut %v", got)
	}
	if tenant, _, _ := f.t.Holder("a.example.com"); tenant != "old" {
		t.Fatal("a refused replace changed the holder")
	}
}

// At the limit, a lease may still replace its own record, but not add one.
func TestALeaseReplacesItsRecordAtTheLimit(t *testing.T) {
	f := newFixture(10, 10)
	const name = "a.example.com"
	for lease := uint64(1); lease <= MaxRecordsPerName; lease++ {
		if err := f.t.Open(name, Entry{Tenant: "t", Lease: lease, Declaration: string(rune('a' + lease))}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.t.Open(name, Entry{Tenant: "t", Lease: MaxRecordsPerName + 1, Declaration: "more"}); !errors.Is(err, ErrRecordLimit) {
		t.Fatalf("a fifth record: %v", err)
	}
	if err := f.t.Open(name, Entry{Tenant: "t", Lease: 1, Declaration: "renewed"}); err != nil {
		t.Fatalf("a lease could not replace its own record: %v", err)
	}
	if err := f.t.Open(name, Entry{Tenant: "t", Lease: MaxRecordsPerName + 1, Declaration: "more"}); !errors.Is(err, ErrRecordLimit) {
		t.Fatalf("after the replacement: %v", err)
	}
}
