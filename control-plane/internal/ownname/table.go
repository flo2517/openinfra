package ownname

import (
	"errors"
	"sync"
)

// Kind says how a full name is served. A name is served by one kind only: a name
// already served as a lease route cannot be taken by an own-domain entry, and the
// reverse (ADR-082 Amendment 1, gateway conditions).
type Kind int

const (
	KindLease Kind = iota + 1
	KindOwn
)

var (
	ErrTableFull   = errors.New("ownname: the name table is full")
	ErrNameTaken   = errors.New("ownname: the name is served by another kind of route")
	ErrNotLive     = errors.New("ownname: the lease's own route is not live")
	ErrNoSuchEntry = errors.New("ownname: no such name")
	ErrLeaseFull   = errors.New("ownname: the lease already serves the most names it may")
)

// MaxNamesPerLease bounds the own-domain names one lease serves (ADR-082 Amendment 1,
// quotas: at most 5 names per lease).
const MaxNamesPerLease = 5

// Entry is one own-domain name. It holds a lease, never an address: it works only
// while that lease's own route is live.
type Entry struct {
	Tenant      string
	Lease       uint64
	Declaration string // the declaration's record hash h, as hex (DN19)
}

// Table serves own-domain names by lease. Its callbacks are the only way it reaches
// the outside: live says whether a lease's own route is live, and cut closes the
// open connections of a name in the same step as the change.
type Table struct {
	mu        sync.Mutex
	limitAll  int
	limitTen  int
	live      func(lease uint64) bool
	cut       func(name string)
	entries   map[string]Entry
	kinds     map[string]Kind
	perTenant map[string]int
	perLease  map[uint64]int
}

// NewTable returns an empty table. Nothing is served until the checks have run again
// after a start: the table starts empty by construction.
func NewTable(limitAll, limitPerTenant int, live func(uint64) bool, cut func(string)) *Table {
	return &Table{
		limitAll:  limitAll,
		limitTen:  limitPerTenant,
		live:      live,
		cut:       cut,
		entries:   map[string]Entry{},
		kinds:     map[string]Kind{},
		perTenant: map[string]int{},
		perLease:  map[uint64]int{},
	}
}

// MarkLease records that a full name is served as a lease route. It refuses a name
// that is an own-domain entry.
func (t *Table) MarkLease(name string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.kinds[name] == KindOwn {
		return ErrNameTaken
	}
	t.kinds[name] = KindLease
	return nil
}

// Open serves name for a tenant through a lease. A full table refuses a new name
// without touching the others. A name moved to another lease has the connections
// of its old holder cut, never handed over.
func (t *Table) Open(name string, e Entry) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if k, ok := t.kinds[name]; ok && k == KindLease {
		return ErrNameTaken
	}
	old, existed := t.entries[name]
	if !existed {
		if len(t.entries) >= t.limitAll || t.perTenant[e.Tenant] >= t.limitTen {
			return ErrTableFull
		}
		if t.perLease[e.Lease] >= MaxNamesPerLease {
			return ErrLeaseFull
		}
		t.perTenant[e.Tenant]++
		t.perLease[e.Lease]++
		t.kinds[name] = KindOwn
	} else {
		if old.Tenant != e.Tenant {
			return ErrNameTaken
		}
		if old.Lease != e.Lease {
			if t.perLease[e.Lease] >= MaxNamesPerLease {
				return ErrLeaseFull
			}
			t.releaseLease(old.Lease)
			t.perLease[e.Lease]++
		}
	}
	if existed && old.Lease != e.Lease || existed && old.Declaration != e.Declaration {
		t.cut(name)
	}
	t.entries[name] = e
	return nil
}

// Serve returns the lease that serves name, and only while that lease is live.
func (t *Table) Serve(name string) (uint64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[name]
	if !ok {
		return 0, ErrNoSuchEntry
	}
	if !t.live(e.Lease) {
		return 0, ErrNotLive
	}
	return e.Lease, nil
}

// CloseName is the one close by the record check (DecideName). It leaves the
// lease's own route alone.
func (t *Table) CloseName(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.removeLocked(name)
}

// LeaseDown closes every name served by lease, in the same step. It is called when
// the lease ends, is revoked, or loses its pin or its key statement. The reason is
// for the caller's log; every reason closes the same way.
func (t *Table) LeaseDown(lease uint64, reason string) int {
	_ = reason
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for name, e := range t.entries {
		if e.Lease == lease {
			t.removeLocked(name)
			n++
		}
	}
	return n
}

func (t *Table) removeLocked(name string) {
	e, ok := t.entries[name]
	if !ok {
		return
	}
	t.cut(name)
	delete(t.entries, name)
	delete(t.kinds, name)
	t.perTenant[e.Tenant]--
	if t.perTenant[e.Tenant] == 0 {
		delete(t.perTenant, e.Tenant)
	}
	t.releaseLease(e.Lease)
}

// releaseLease frees one slot of a lease's name count. Callers hold t.mu.
func (t *Table) releaseLease(lease uint64) {
	t.perLease[lease]--
	if t.perLease[lease] <= 0 {
		delete(t.perLease, lease)
	}
}

// LeaseNames is the number of names the table serves through lease.
func (t *Table) LeaseNames(lease uint64) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.perLease[lease]
}

// Len is the number of own-domain names served.
func (t *Table) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}
