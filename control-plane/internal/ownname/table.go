package ownname

import (
	"errors"
	"sort"
	"strings"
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

// MaxNamesPerLease bounds the own-domain names one lease serves (ADR-082 Amendment 1,
// quotas: at most 5 names per lease).
const MaxNamesPerLease = 5

var (
	ErrTableFull   = errors.New("ownname: the name table is full")
	ErrNameTaken   = errors.New("ownname: the name is served by another kind of route")
	ErrNotLive     = errors.New("ownname: the lease's own route is not live")
	ErrNoSuchEntry = errors.New("ownname: no such name")
	ErrLeaseFull   = errors.New("ownname: the lease already serves the most names it may")
	ErrMarkLimit   = errors.New("ownname: the table holds the most lease marks it may")
	ErrGatewayName = errors.New("ownname: the name is under the gateway's own suffix")
)

// Entry is one own-domain name as it is opened: the tenant, the lease that declared
// it, and the declaration's record hash h as hex (DN19).
type Entry struct {
	Tenant      string
	Lease       uint64
	Declaration string
}

// held is what the table keeps for one name. It holds leases, never an address. A
// set of leases can share one record (DN20): they are routed together, and the name
// closes only when the last of them ends.
type held struct {
	tenant string
	decl   string
	leases map[uint64]bool
}

// Table serves own-domain names by lease. Its callbacks are the only way it reaches
// the outside: live says whether a lease's own route is live, and cut closes the
// open connections of a name in the same step as the change. Neither callback runs
// under the table's lock (DN25), so a slow callback stalls only its own caller.
type Table struct {
	mu        sync.Mutex
	limitAll  int
	limitTen  int
	limitMark int
	suffix    string // the gateway's own suffix: no own-domain name may be under it
	live      func(lease uint64) bool
	cut       func(name string)
	names     map[string]*held
	marks     map[string]uint64 // lease route names, each with the lease that marked it
	perTenant map[string]int
	perLease  map[uint64]int // names each lease is in
}

// NewTable returns an empty table. Nothing is served until the checks have run again
// after a start: the table starts empty by construction. limitMarks bounds the lease
// marks; suffix is the gateway's own suffix, without a leading dot.
func NewTable(limitAll, limitPerTenant, limitMarks int, suffix string, live func(uint64) bool, cut func(string)) *Table {
	return &Table{
		limitAll:  limitAll,
		limitTen:  limitPerTenant,
		limitMark: limitMarks,
		suffix:    strings.ToLower(suffix),
		live:      live,
		cut:       cut,
		names:     map[string]*held{},
		marks:     map[string]uint64{},
		perTenant: map[string]int{},
		perLease:  map[uint64]int{},
	}
}

func (t *Table) underSuffix(name string) bool {
	return t.suffix != "" && (name == t.suffix || strings.HasSuffix(name, "."+t.suffix))
}

// MarkLease records that a lease route serves a name under the gateway's own suffix.
// The marks are bounded, and UnmarkLease runs in LeaseDown, so a mark cannot outlive
// its lease. A mark refuses a name that an own-domain entry holds.
func (t *Table) MarkLease(name string, lease uint64) error {
	if err := ValidateFullName(name); err != nil {
		return err
	}
	if !t.underSuffix(name) {
		return ErrGatewayName
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, held := t.names[name]; held {
		return ErrNameTaken
	}
	if l, ok := t.marks[name]; ok && l == lease {
		return nil
	}
	if _, ok := t.marks[name]; !ok && len(t.marks) >= t.limitMark {
		return ErrMarkLimit
	}
	t.marks[name] = lease
	return nil
}

// Open serves name for a tenant through a lease. Only canonical names are accepted,
// and no name under the gateway's own suffix. A full table refuses a new name without
// touching the others. A second lease with the same record joins the name (DN20). A
// different record for the name cuts its old holder: a name moves, it is never handed over.
func (t *Table) Open(name string, e Entry) error {
	if err := ValidateFullName(name); err != nil {
		return err
	}
	if t.underSuffix(name) {
		return ErrGatewayName
	}
	cuts, err := t.open(name, e)
	t.runCuts(cuts)
	return err
}

func (t *Table) open(name string, e Entry) ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, marked := t.marks[name]; marked {
		return nil, ErrNameTaken
	}
	h, ok := t.names[name]
	if !ok {
		if len(t.names) >= t.limitAll || t.perTenant[e.Tenant] >= t.limitTen {
			return nil, ErrTableFull
		}
		if t.perLease[e.Lease] >= MaxNamesPerLease {
			return nil, ErrLeaseFull
		}
		t.names[name] = &held{tenant: e.Tenant, decl: e.Declaration, leases: map[uint64]bool{e.Lease: true}}
		t.perTenant[e.Tenant]++
		t.perLease[e.Lease]++
		return nil, nil
	}
	if h.tenant != e.Tenant {
		return nil, ErrNameTaken
	}
	if h.decl == e.Declaration {
		if h.leases[e.Lease] {
			return nil, nil
		}
		if t.perLease[e.Lease] >= MaxNamesPerLease {
			return nil, ErrLeaseFull
		}
		h.leases[e.Lease] = true
		t.perLease[e.Lease]++
		return nil, nil
	}
	// A different record for the name: the old holder is cut, and the new one replaces it.
	need := t.perLease[e.Lease]
	if h.leases[e.Lease] {
		need--
	}
	if need >= MaxNamesPerLease {
		return nil, ErrLeaseFull
	}
	for l := range h.leases {
		t.releaseLease(l)
	}
	h.decl = e.Declaration
	h.leases = map[uint64]bool{e.Lease: true}
	t.perLease[e.Lease]++
	return []string{name}, nil
}

// Serve returns a lease that serves name, and only while that lease is live.
func (t *Table) Serve(name string) (uint64, error) {
	t.mu.Lock()
	h, ok := t.names[name]
	if !ok {
		t.mu.Unlock()
		return 0, ErrNoSuchEntry
	}
	leases := make([]uint64, 0, len(h.leases))
	for l := range h.leases {
		leases = append(leases, l)
	}
	t.mu.Unlock()
	sort.Slice(leases, func(i, j int) bool { return leases[i] < leases[j] })
	for _, l := range leases {
		if t.live(l) {
			return l, nil
		}
	}
	return 0, ErrNotLive
}

// Holder returns the tenant and record hash of the name's entry, for the record check
// of an old holder (DN23).
func (t *Table) Holder(name string) (tenant, declaration string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h, ok := t.names[name]
	if !ok {
		return "", "", false
	}
	return h.tenant, h.decl, true
}

// CloseName is the one close by the record check (DecideName). It leaves the
// lease's own route alone.
func (t *Table) CloseName(name string) {
	t.mu.Lock()
	cuts := t.removeLocked(name)
	t.mu.Unlock()
	t.runCuts(cuts)
}

// LeaseDown ends one lease in the same step: it leaves every name it is in, and it
// removes its lease marks. A name closes (and its connections are cut) only when no
// lease is left in it. It returns the number of names closed. The reason is for the
// caller's log; every reason closes the same way.
func (t *Table) LeaseDown(lease uint64, reason string) int {
	t.mu.Lock()
	var cuts []string
	for name, h := range t.names {
		if !h.leases[lease] {
			continue
		}
		delete(h.leases, lease)
		t.releaseLease(lease)
		if len(h.leases) == 0 {
			cuts = append(cuts, t.removeLocked(name)...)
		}
	}
	for name, l := range t.marks {
		if l == lease {
			delete(t.marks, name) // UnmarkLease: a mark cannot outlive its lease
		}
	}
	t.mu.Unlock()
	t.runCuts(cuts)
	return len(cuts)
}

// removeLocked deletes a name and returns the cut list for it. Callers hold t.mu.
func (t *Table) removeLocked(name string) []string {
	h, ok := t.names[name]
	if !ok {
		return nil
	}
	delete(t.names, name)
	t.perTenant[h.tenant]--
	if t.perTenant[h.tenant] <= 0 {
		delete(t.perTenant, h.tenant)
	}
	for l := range h.leases {
		t.releaseLease(l)
	}
	return []string{name}
}

// releaseLease frees one slot of a lease's name count. Callers hold t.mu.
func (t *Table) releaseLease(lease uint64) {
	t.perLease[lease]--
	if t.perLease[lease] <= 0 {
		delete(t.perLease, lease)
	}
}

// runCuts calls cut for each name, outside the lock (DN25).
func (t *Table) runCuts(names []string) {
	for _, n := range names {
		t.cut(n)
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
	return len(t.names)
}

// Replace serves name for e in one step, but only when the name is held by exactly the
// expected holder (tenant and record hash), or is free when expectTenant is empty. Limits
// are checked first. Anything else changes nothing (DN26): the old holder is cut only
// when the replacement is certain to be made.
func (t *Table) Replace(name string, expectTenant, expectDecl string, e Entry) error {
	if err := ValidateFullName(name); err != nil {
		return err
	}
	if t.underSuffix(name) {
		return ErrGatewayName
	}
	t.mu.Lock()
	var cuts []string
	err := func() error {
		cur, isHeld := t.names[name]
		if expectTenant == "" {
			if isHeld {
				return ErrNameTaken
			}
		} else if !isHeld || cur.tenant != expectTenant || cur.decl != expectDecl {
			return ErrNameTaken
		}
		if _, marked := t.marks[name]; marked {
			return ErrNameTaken
		}
		if !isHeld {
			if len(t.names) >= t.limitAll || t.perTenant[e.Tenant] >= t.limitTen {
				return ErrTableFull
			}
		} else if cur.tenant != e.Tenant && t.perTenant[e.Tenant] >= t.limitTen {
			return ErrTableFull
		}
		need := t.perLease[e.Lease]
		if isHeld && cur.leases[e.Lease] {
			need--
		}
		if need >= MaxNamesPerLease {
			return ErrLeaseFull
		}
		if isHeld {
			cuts = t.removeLocked(name)
		}
		t.names[name] = &held{tenant: e.Tenant, decl: e.Declaration, leases: map[uint64]bool{e.Lease: true}}
		t.perTenant[e.Tenant]++
		t.perLease[e.Lease]++
		return nil
	}()
	t.mu.Unlock()
	if err != nil {
		return err
	}
	t.runCuts(cuts)
	return nil
}

// RemoveLease takes one lease out of a name (DN33). The name is cut and closed only when no
// lease is left in it. It reports whether the lease was in the name: a withdrawal by a lease
// that is not in the name changes nothing.
func (t *Table) RemoveLease(name string, lease uint64) bool {
	t.mu.Lock()
	cur, ok := t.names[name]
	if !ok || !cur.leases[lease] {
		t.mu.Unlock()
		return false
	}
	delete(cur.leases, lease)
	t.releaseLease(lease)
	var cuts []string
	if len(cur.leases) == 0 {
		cuts = t.removeLocked(name)
	} else {
		cuts = []string{name}
	}
	t.mu.Unlock()
	t.runCuts(cuts)
	return true
}

// HoldsThrough reports whether the name is held by tenant with record decl through lease.
func (t *Table) HoldsThrough(name, tenant, decl string, lease uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	cur, ok := t.names[name]
	return ok && cur.tenant == tenant && cur.decl == decl && cur.leases[lease]
}
