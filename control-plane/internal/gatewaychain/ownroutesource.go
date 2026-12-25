package gatewaychain

import (
	"context"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openinfra/network/internal/gateway"
)

// maxOwnPerRefresh bounds the own-domain leases read in one refresh. The reads start at a
// cursor that moves on each refresh, so every lease is read in turn.
const maxOwnPerRefresh = 256

const (
	// ownFetchConcurrency bounds the own leases read at once in one refresh.
	ownFetchConcurrency = 8
	// ownRecordTimeout bounds one record read of an own lease: a silent mailbox costs its own
	// slot and nothing else, so the other leases of the refresh are still read.
	ownRecordTimeout = time.Second
)

// OwnRouteSource is the route source of the own-domain gateway. It reads the own leases of
// the table at the pinned head, with the chain, records and clock of the group's source (Base),
// and it keeps its own state: its own cursor and its last targets. A group that is missing or
// slow cannot touch it, and it cannot touch the group.
type OwnRouteSource struct {
	// Base is the group's source: the same chain, records, genesis and clock.
	Base *RouteSource
	// Want gives each own lease that a name is declared on, with the account that declared it.
	Want func() map[uint64][32]byte
	// Budget is the most leases read in one refresh. Zero means maxOwnPerRefresh.
	Budget int

	mu       sync.Mutex
	cursor   int
	last     map[uint64]gateway.Target
	lastRead map[uint64]time.Time // when each lease was last read clearly
	number   atomic.Uint64        // the finalized block of the last view; read without mu
}

// carryLimit is how long a lease keeps its last target through failed reads: the gateway's own
// staleness bound, the same 60 seconds the group's routes live by. After it the lease is dropped.
const carryLimit = gateway.StaleHeadBound

// LastNumber is the finalized block of the last view, for the own-domain expiry check.
func (s *OwnRouteSource) LastNumber() uint64 {
	return s.number.Load()
}

// FinalizedView reads the own leases at the head pinned in ctx. Clear answers (ended, another
// account, record refused) leave a lease out. A read that fails keeps the lease's last target,
// and so does a lease that this refresh does not reach: only the builder's own rules end a route.
func (s *OwnRouteSource) FinalizedView(ctx context.Context, _, _ [32]byte) (gateway.FinalizedView, bool, error) {
	head, err := headFor(ctx)
	if err != nil {
		return gateway.FinalizedView{}, false, err
	}
	number, err := s.Base.Chain.HeaderNumberAt(ctx, head)
	if err != nil {
		return gateway.FinalizedView{}, false, err
	}
	at, err := s.Base.Chain.ChainTimeAt(ctx, head)
	if err != nil {
		return gateway.FinalizedView{}, false, err
	}
	var want map[uint64][32]byte
	if s.Want != nil {
		want = s.Want()
	}
	order := fairOrder(want)
	budget := s.Budget
	if budget <= 0 {
		budget = maxOwnPerRefresh
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastRead == nil {
		s.lastRead = map[uint64]time.Time{}
	}
	now := time.Now()
	if s.Base.Now != nil {
		now = s.Base.Now()
	}
	// The reads run in chunks of ownFetchConcurrency, and no chunk starts after the window of
	// recordBudget closes . The cursor then moves past the leases actually reached, so a
	// slow refresh never plans leases it does not read; the rest wait for the next refresh.
	n := len(order)
	start, k := 0, 0
	if n > 0 {
		start = s.cursor % n
		k = budget
		if k > n {
			k = n
		}
	}
	window, cancel := context.WithTimeout(ctx, recordBudget)
	defer cancel()
	type result struct {
		lease  uint64
		target gateway.Target
		reason string
		err    error
	}
	read := map[uint64]gateway.Target{}
	answered := map[uint64]bool{} // a clear answer, served or not: not carried
	pos := 0
	for pos < k && window.Err() == nil {
		end := pos + ownFetchConcurrency
		if end > k {
			end = k
		}
		out := make([]result, end-pos)
		var wg sync.WaitGroup
		for i := range out {
			l := order[(start+pos+i)%n]
			wg.Add(1)
			go func(i int, l uint64) {
				defer wg.Done()
				t, reason, err := s.readOwn(ctx, head, l, number, want[l], now)
				out[i] = result{lease: l, target: t, reason: reason, err: err}
			}(i, l)
		}
		wg.Wait()
		for _, r := range out {
			switch {
			case r.err != nil:
				log.Printf("gateway: own-domain lease %d not read this refresh, keeps its last route: %v", r.lease, r.err)
			case r.reason != "":
				// A clear answer: the lease is not served now (the builder's own rules apply).
				log.Printf("gateway: own-domain lease %d is not served: %s", r.lease, r.reason)
				delete(s.lastRead, r.lease)
				answered[r.lease] = true
			default:
				read[r.lease] = r.target
				s.lastRead[r.lease] = now
				answered[r.lease] = true
			}
		}
		pos = end
	}
	if n > 0 {
		s.cursor = (start + pos) % n
	}
	if n-pos > 0 {
		log.Printf("gateway: own-domain refresh reached %d of %d leases in its window; the rest are read next refresh", pos, n)
	}
	targets := map[uint64]gateway.Target{}
	for _, l := range order {
		if t, ok := read[l]; ok {
			targets[l] = t
			continue
		}
		if answered[l] {
			continue
		}
		// carry keeps a lease's last target while its last clear read is within carryLimit.
		old, ok := s.last[l]
		if !ok {
			continue
		}
		if now.Sub(s.lastRead[l]) > carryLimit {
			log.Printf("gateway: own-domain lease %d has not been read for %v (limit %v): its route is dropped", l, now.Sub(s.lastRead[l]), carryLimit)
			delete(s.lastRead, l)
			continue
		}
		targets[l] = old
	}
	for l := range s.lastRead {
		if _, ok := want[l]; !ok {
			delete(s.lastRead, l)
		}
	}
	s.last = targets
	s.number.Store(number)
	return gateway.FinalizedView{Number: number, ChainTime: at, Targets: targets}, true, nil
}

// readOwn reads one own lease. A returned error is a failed read. A non-empty reason is a clear
// answer that the lease is not served now; an empty reason with a target is a served lease.
func (s *OwnRouteSource) readOwn(ctx context.Context, head string, lease, number uint64, account [32]byte, now time.Time) (gateway.Target, string, error) {
	facts, ok, err := s.Base.Chain.FinalizedLeaseFactsAt(ctx, head, lease)
	if err != nil {
		return gateway.Target{}, "", err
	}
	if !ok || !facts.Active || number >= uint64(facts.End) {
		return gateway.Target{}, "the lease is not active on chain at this head", nil
	}
	if facts.Consumer != account {
		return gateway.Target{}, "the lease belongs to another account than the one that declared the name", nil
	}
	present, err := s.Base.Chain.PresentKeyAt(ctx, head, facts.Provider)
	if err != nil {
		return gateway.Target{}, "", err
	}
	rotations, err := s.Base.Chain.RotationsAt(ctx, head, facts.Provider)
	if err != nil {
		return gateway.Target{}, "", err
	}
	rctx, cancel := context.WithTimeout(ctx, ownRecordTimeout)
	defer cancel()
	t, ok := s.Base.resolve(rctx, lease, number, facts.Provider, present, rotations, now)
	if !ok {
		return gateway.Target{}, "no verified endpoint record for the lease", nil
	}
	return t, "", nil
}

// fairOrder lists the leases round robin across their accounts: the first lease of every
// account, then the second of every account, and so on. Accounts and leases are sorted, so the
// order is the same at every refresh and the cursor moves through it.
func fairOrder(want map[uint64][32]byte) []uint64 {
	byAcct := map[[32]byte][]uint64{}
	for l, a := range want {
		byAcct[a] = append(byAcct[a], l)
	}
	accts := make([][32]byte, 0, len(byAcct))
	for a := range byAcct {
		accts = append(accts, a)
		sort.Slice(byAcct[a], func(i, j int) bool { return byAcct[a][i] < byAcct[a][j] })
	}
	sort.Slice(accts, func(i, j int) bool {
		for k := range accts[i] {
			if accts[i][k] != accts[j][k] {
				return accts[i][k] < accts[j][k]
			}
		}
		return false
	})
	var out []uint64
	for round := 0; ; round++ {
		took := false
		for _, a := range accts {
			if round < len(byAcct[a]) {
				out = append(out, byAcct[a][round])
				took = true
			}
		}
		if !took {
			return out
		}
	}
}
