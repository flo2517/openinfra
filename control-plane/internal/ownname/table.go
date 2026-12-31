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

// MaxRecordsPerName bounds the records one name holds at once: a version and its
// replacement while the old one still serves its lease (ADR-082 Amendment 1).
const MaxRecordsPerName = 4

var (
	ErrTableFull   = errors.New("ownname: the name table is full")
	ErrNameTaken   = errors.New("ownname: the name is served by another kind of route")
	ErrNotLive     = errors.New("ownname: the lease's own route is not live")
	ErrNoSuchEntry = errors.New("ownname: no such name")
	ErrLeaseFull   = errors.New("ownname: the lease already serves the most names it may")
	ErrMarkLimit   = errors.New("ownname: the table holds the most lease marks it may")
	ErrGatewayName = errors.New("ownname: the name is under the gateway's own suffix")
	ErrRecordLimit = errors.New("ownname: the name holds the most records it may")
)

// Entry is one own-domain record of a name as it is opened: the tenant, the lease that
// declared it, and the declaration's record hash h as hex (DN19).
type Entry struct {
	Tenant      string
	Lease       uint64
	Declaration string
}

// held is what the table keeps for one name. It holds leases and record hashes, never an
// address. Each record hash is served by the leases that declared it; a lease serves one
// record per name. The name is served while at least one record has a lease (DN36, DN41).
type held struct {
	tenant string
	recs   map[string]map[uint64]bool // record hash -> leases that serve it
}

// HolderState is what the table holds for a name: whether it is held, its tenant and
// every record hash (sorted). Replace checks it against the state the caller judged.
type HolderState struct {
	Held   bool
	Tenant string
	Decls  []string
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
	cut       func(name string, lease uint64)
	names     map[string]*held
	marks     map[string]uint64 // lease route names, each with the lease that marked it
	perTenant map[string]int
	perLease  map[uint64]int // names each lease is in
}

// NewTable returns an empty table. Nothing is served until the checks have run again
// after a start: the table starts empty by construction. limitMarks bounds the lease
// marks; suffix is the gateway's own suffix, without a leading dot.
func NewTable(limitAll, limitPerTenant, limitMarks int, suffix string, live func(uint64) bool, cut func(string, uint64)) *Table {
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

// leaseIn reports whether lease serves any record of h. Callers hold t.mu.
func leaseIn(h *held, lease uint64) bool {
	for _, set := range h.recs {
		if set[lease] {
			return true
		}
	}
	return false
}

// leasesOf returns every lease that serves a record of h. Callers hold t.mu.
func leasesOf(h *held) []uint64 {
	seen := map[uint64]bool{}
	for _, set := range h.recs {
		for l := range set {
			seen[l] = true
		}
	}
	out := make([]uint64, 0, len(seen))
	for l := range seen {
		out = append(out, l)
	}
	return out
}

// stateOf returns the holder state of h. Callers hold t.mu.
func stateOf(h *held) HolderState {
	decls := make([]string, 0, len(h.recs))
	for d := range h.recs {
		decls = append(decls, d)
	}
	sort.Strings(decls)
	return HolderState{Held: true, Tenant: h.tenant, Decls: decls}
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

// Open serves one record of name for a tenant through a lease. Only canonical names are
// accepted, and no name under the gateway's own suffix. A full table refuses a new name
// without touching the others. A lease with a record the name already holds joins it. A new
// record of the same tenant is added beside the others (DN41): the old one keeps serving its
// lease until that lease ends. A different tenant is refused here; a move goes by Replace.
func (t *Table) Open(name string, e Entry) error {
	if err := ValidateFullName(name); err != nil {
		return err
	}
	if t.underSuffix(name) {
		return ErrGatewayName
	}
	return t.open(name, e)
}

func (t *Table) open(name string, e Entry) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, marked := t.marks[name]; marked {
		return ErrNameTaken
	}
	h, ok := t.names[name]
	if !ok {
		if len(t.names) >= t.limitAll || t.perTenant[e.Tenant] >= t.limitTen {
			return ErrTableFull
		}
		if t.perLease[e.Lease] >= MaxNamesPerLease {
			return ErrLeaseFull
		}
		t.names[name] = &held{tenant: e.Tenant, recs: map[string]map[uint64]bool{e.Declaration: {e.Lease: true}}}
		t.perTenant[e.Tenant]++
		t.perLease[e.Lease]++
		return nil
	}
	if h.tenant != e.Tenant {
		return ErrNameTaken
	}
	wasIn := leaseIn(h, e.Lease)
	if !wasIn && t.perLease[e.Lease] >= MaxNamesPerLease {
		return ErrLeaseFull
	}
	if _, has := h.recs[e.Declaration]; !has && len(h.recs)-onlyRecordsOf(h, e.Lease) >= MaxRecordsPerName {
		return ErrRecordLimit
	}
	set := h.recs[e.Declaration]
	if set == nil {
		set = map[uint64]bool{}
		h.recs[e.Declaration] = set
	}
	set[e.Lease] = true
	// DN44: a lease that declares a new record for the name replaces its older ones in this same
	// step: the lease keeps one record per name, the old one is not checked or served any more.
	for decl, leases := range h.recs {
		if decl != e.Declaration && leases[e.Lease] {
			delete(leases, e.Lease)
			if len(leases) == 0 {
				delete(h.recs, decl)
			}
		}
	}
	if !wasIn {
		t.perLease[e.Lease]++
	}
	return nil
}

// Serve returns a lease that serves name, and only while that lease is live.
func (t *Table) Serve(name string) (uint64, error) {
	t.mu.Lock()
	h, ok := t.names[name]
	if !ok {
		t.mu.Unlock()
		return 0, ErrNoSuchEntry
	}
	leases := leasesOf(h)
	t.mu.Unlock()
	sort.Slice(leases, func(i, j int) bool { return leases[i] < leases[j] })
	for _, l := range leases {
		if t.live(l) {
			return l, nil
		}
	}
	return 0, ErrNotLive
}

// ServeAll returns every live lease that holds the name, sorted. A name reaches each of them in
// turn (the same customer's replicas), and no other lease. A name with no live lease gives none.
func (t *Table) ServeAll(name string) []uint64 {
	t.mu.Lock()
	h, ok := t.names[name]
	if !ok {
		t.mu.Unlock()
		return nil
	}
	leases := leasesOf(h)
	t.mu.Unlock()
	sort.Slice(leases, func(i, j int) bool { return leases[i] < leases[j] })
	live := leases[:0]
	for _, l := range leases {
		if t.live(l) {
			live = append(live, l)
		}
	}
	return live
}

// StateOf returns the state of name: its tenant and every record hash held for it.
func (t *Table) StateOf(name string) HolderState {
	t.mu.Lock()
	defer t.mu.Unlock()
	h, ok := t.names[name]
	if !ok {
		return HolderState{}
	}
	return stateOf(h)
}

// Holder returns the tenant and one record hash of the name, for tests and logs. The record
// is the smallest hash held.
func (t *Table) Holder(name string) (tenant, declaration string, ok bool) {
	st := t.StateOf(name)
	if !st.Held {
		return "", "", false
	}
	d := ""
	if len(st.Decls) > 0 {
		d = st.Decls[0]
	}
	return st.Tenant, d, true
}

// CloseName removes a name and all its records. The lease's own route is left alone.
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
	var cuts []cutOf
	closed := 0
	for name, h := range t.names {
		if !leaseIn(h, lease) {
			continue
		}
		dropLease(h, lease)
		t.releaseLease(lease)
		cuts = append(cuts, cutOf{name, lease}) // the lease's connections, even when the name stays
		if len(h.recs) == 0 {
			t.removeLocked(name)
			closed++
		}
	}
	for name, l := range t.marks {
		if l == lease {
			delete(t.marks, name) // UnmarkLease: a mark cannot outlive its lease
		}
	}
	t.mu.Unlock()
	t.runCuts(cuts)
	return closed
}

// dropLease removes lease from every record of h, and drops the records left empty.
func dropLease(h *held, lease uint64) {
	for d, set := range h.recs {
		delete(set, lease)
		if len(set) == 0 {
			delete(h.recs, d)
		}
	}
}

// removeLocked deletes a name and returns the cut list for it: one cut per lease that held it.
// Callers hold t.mu.
func (t *Table) removeLocked(name string) []cutOf {
	h, ok := t.names[name]
	if !ok {
		return nil
	}
	delete(t.names, name)
	t.perTenant[h.tenant]--
	if t.perTenant[h.tenant] <= 0 {
		delete(t.perTenant, h.tenant)
	}
	var cuts []cutOf
	for _, l := range leasesOf(h) {
		t.releaseLease(l)
		cuts = append(cuts, cutOf{name, l})
	}
	return cuts
}

// releaseLease frees one slot of a lease's name count. Callers hold t.mu.
func (t *Table) releaseLease(lease uint64) {
	t.perLease[lease]--
	if t.perLease[lease] <= 0 {
		delete(t.perLease, lease)
	}
}

// cutOf is one connection set to close: a lease's route on a name.
type cutOf struct {
	name  string
	lease uint64
}

// runCuts calls cut for each lease of each name, outside the lock.
func (t *Table) runCuts(cuts []cutOf) {
	for _, c := range cuts {
		t.cut(c.name, c.lease)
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

// sameState reports whether two holder states are the same.
func sameState(a, b HolderState) bool {
	if a.Held != b.Held || a.Tenant != b.Tenant || len(a.Decls) != len(b.Decls) {
		return false
	}
	for i := range a.Decls {
		if a.Decls[i] != b.Decls[i] {
			return false
		}
	}
	return true
}

// Replace serves name for e in one step, but only when the name's state is exactly expect
// (the holder and every record it has, or free when expect is not held). Limits are checked
// first. Anything else changes nothing (DN26): the old holder is cut only when the
// replacement is certain to be made. A move removes every record of the old holder (DN41).
func (t *Table) Replace(name string, expect HolderState, e Entry) error {
	if err := ValidateFullName(name); err != nil {
		return err
	}
	if t.underSuffix(name) {
		return ErrGatewayName
	}
	t.mu.Lock()
	var cuts []cutOf
	err := func() error {
		cur, isHeld := t.names[name]
		var now HolderState
		if isHeld {
			now = stateOf(cur)
		}
		if !sameState(expect, now) {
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
		if isHeld && leaseIn(cur, e.Lease) {
			need--
		}
		if need >= MaxNamesPerLease {
			return ErrLeaseFull
		}
		if isHeld {
			cuts = t.removeLocked(name)
		}
		t.names[name] = &held{tenant: e.Tenant, recs: map[string]map[uint64]bool{e.Declaration: {e.Lease: true}}}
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

// RemoveLease takes one lease out of a name, out of every record it serves (DN33). The name is
// cut and closed only when no lease is left in it. It reports whether the lease was in the name:
// a withdrawal by a lease that is not in the name changes nothing.
func (t *Table) RemoveLease(name string, lease uint64) bool {
	t.mu.Lock()
	cur, ok := t.names[name]
	if !ok || !leaseIn(cur, lease) {
		t.mu.Unlock()
		return false
	}
	dropLease(cur, lease)
	t.releaseLease(lease)
	// The lease's connections are cut, whether or not the name stays.
	cuts := []cutOf{{name, lease}}
	if len(cur.recs) == 0 {
		t.removeLocked(name)
	}
	t.mu.Unlock()
	t.runCuts(cuts)
	return true
}

// RemoveEntry takes one record of a name out, for one lease (DN41): its string has gone, or
// its lease's entry ended. The other records of the name keep serving. The name closes when
// no record is left.
func (t *Table) RemoveEntry(name, declaration string, lease uint64) bool {
	t.mu.Lock()
	cur, ok := t.names[name]
	if !ok {
		t.mu.Unlock()
		return false
	}
	set := cur.recs[declaration]
	if !set[lease] {
		t.mu.Unlock()
		return false
	}
	delete(set, lease)
	if len(set) == 0 {
		delete(cur.recs, declaration)
	}
	if !leaseIn(cur, lease) {
		t.releaseLease(lease)
	}
	// The lease's connections are cut, whether or not the name stays.
	cuts := []cutOf{{name, lease}}
	if len(cur.recs) == 0 {
		t.removeLocked(name)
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
	return ok && cur.tenant == tenant && cur.recs[decl][lease]
}

// HoldsLease reports whether the name is held by tenant through lease, whatever record the lease
// declared (DN47: a withdrawal after a key change names the lease, not the old record).
func (t *Table) HoldsLease(name, tenant string, lease uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	cur, ok := t.names[name]
	return ok && cur.tenant == tenant && leaseIn(cur, lease)
}

// LeaseAccounts maps every lease that holds a name to the account that declared it (hex).
// The builder reads the own-domain leases of these accounts; a lease with no name is absent.
func (t *Table) LeaseAccounts() map[uint64]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[uint64]string{}
	for _, h := range t.names {
		for l := range leasesOfSet(h) {
			out[l] = h.tenant
		}
	}
	return out
}

// leasesOfSet is the set of leases a name holds.
func leasesOfSet(h *held) map[uint64]bool {
	seen := map[uint64]bool{}
	for _, set := range h.recs {
		for l := range set {
			seen[l] = true
		}
	}
	return seen
}

// onlyRecordsOf counts the records of a name that this lease alone declares: a
// new record of the same lease takes their place.
func onlyRecordsOf(h *held, lease uint64) int {
	count := 0
	for _, leases := range h.recs {
		if len(leases) == 1 && leases[lease] {
			count++
		}
	}
	return count
}
