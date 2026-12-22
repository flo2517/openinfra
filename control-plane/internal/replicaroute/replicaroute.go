// Package replicaroute decides which replicas of a group may receive traffic,
// from signed health observations (ADR-056 §2–§3). It is a pure function of its
// inputs: the replica set, the observations, and the clock. It starts nothing,
// moves nothing, and holds no authority over leases.
//
// Scope and gates. This package is library code only. It runs no gateway and
// serves no traffic. ADR-056 §4 gates routing (Phase 2) on the gateway ADR
// (#54, ADR-069 Proposed) and on the mesh (ADR-065, accepted). Nothing here
// activates Phase 2.
//
// Not done here: verifying observer signatures (ADR-050 composite signatures
// over the observation bytes). Callers must verify them before passing an
// Observation in. The quorum size is a parameter because ADR-056 open question
// 4 is undecided; New refuses a zero quorum rather than picking one.
package replicaroute

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

// Observation is one observer's health statement about one replica lease.
// Sequence is per (Observer, Lease); a stale or repeated sequence is ignored.
type Observation struct {
	Lease    uint64
	Observer string
	Sequence uint64
	// Healthy is the observer's probe result.
	Healthy bool
	// Deadline is the last instant the observation is valid (ADR-012 §4).
	Deadline time.Time
}

// Config bounds the decision. Quorum is the number of distinct observers that
// must each report a valid, healthy observation for a replica to be routable.
type Config struct {
	Quorum int
	Now    func() time.Time
}

// ErrNoRoutableReplica is returned when no replica in the group is routable.
// It is an explicit refusal, never an empty success (ADR-056 Tests, item 5).
var ErrNoRoutableReplica = errors.New("no replica of this group is routable")

// Table tracks the latest accepted observation per (observer, lease).
type Table struct {
	cfg    Config
	latest map[key]Observation
}

type key struct {
	observer string
	lease    uint64
}

// New returns a table for the given configuration. A quorum below one, or a
// missing clock, is refused.
func New(cfg Config) (*Table, error) {
	if cfg.Quorum < 1 {
		return nil, fmt.Errorf("quorum must be at least 1, got %d", cfg.Quorum)
	}
	if cfg.Now == nil {
		return nil, errors.New("a clock is required")
	}
	return &Table{cfg: cfg, latest: make(map[key]Observation)}, nil
}

// Record accepts an observation unless it is expired or is not newer than the
// last accepted one from the same observer about the same lease. It reports
// whether the observation was kept.
func (t *Table) Record(obs Observation) bool {
	if obs.Observer == "" || !obs.Deadline.After(t.cfg.Now()) {
		return false
	}
	k := key{observer: obs.Observer, lease: obs.Lease}
	if prev, ok := t.latest[k]; ok && obs.Sequence <= prev.Sequence {
		return false
	}
	t.latest[k] = obs
	return true
}

// Forget drops every observation of a lease at once. A revoked or deregistered
// lease must stop routing at the next refresh, not when its deadlines run out.
func (t *Table) Forget(lease uint64) int {
	removed := 0
	for k := range t.latest {
		if k.lease == lease {
			delete(t.latest, k)
			removed++
		}
	}
	return removed
}

// Prune drops observations whose deadline has passed, so the table keeps only
// what can still matter (GW4). It reports how many entries were removed.
func (t *Table) Prune() int {
	now := t.cfg.Now()
	removed := 0
	for k, obs := range t.latest {
		if !obs.Deadline.After(now) {
			delete(t.latest, k)
			removed++
		}
	}
	return removed
}

// Routable reports whether a lease has at least Quorum distinct observers whose
// latest accepted observation is healthy and still valid now.
func (t *Table) Routable(lease uint64) bool {
	now := t.cfg.Now()
	healthy := 0
	for k, obs := range t.latest {
		if k.lease != lease {
			continue
		}
		if obs.Healthy && obs.Deadline.After(now) {
			healthy++
		}
	}
	return healthy >= t.cfg.Quorum
}

// Route returns the routable subset of a replica group, in ascending lease
// order, so every party given the same inputs produces the same table. If none
// is routable it returns ErrNoRoutableReplica.
func (t *Table) Route(group []uint64) ([]uint64, error) {
	var live []uint64
	for _, lease := range group {
		if t.Routable(lease) {
			live = append(live, lease)
		}
	}
	if len(live) == 0 {
		return nil, ErrNoRoutableReplica
	}
	sort.Slice(live, func(i, j int) bool { return live[i] < live[j] })
	return live, nil
}
