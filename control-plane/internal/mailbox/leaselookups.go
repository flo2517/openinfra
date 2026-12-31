package mailbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"
)

// A PUT names a lease, and only the chain says whose key signs for it: the node is read before the
// signature can be checked. Three bounds keep those reads small, whoever sends the PUTs:
//
//   - what is read at a finalized head never changes, so a lease is read once per head, and requests
//     that arrive together share the read of the head;
//   - a source has a number of PUTs a minute that end without a valid signature;
//   - the mailbox reads a bounded number of leases a second for all sources together. A part of it is
//     kept for the sources that sent a PUT with a valid signature in the last day.

const (
	// DefaultUnprovenPutsPerSourcePerMinute is the default of the second bound.
	DefaultUnprovenPutsPerSourcePerMinute = 60
	// DefaultLeaseLookupsPerSecond is the default of the third.
	DefaultLeaseLookupsPerSecond = 50

	// lookupBurst is how many seconds of unused lookups can be used at once.
	lookupBurst = 4
	// Of every lookupParts lookups a second, reservedParts are kept for known sources.
	lookupParts, reservedParts = 5, 2
	// A source is known for knownFor after its last PUT with a valid signature. Anyone can send a signed
	// PUT again from another address, so one lease makes at most sourcesPerLease sources known at a time.
	knownFor        = 24 * time.Hour
	sourcesPerLease = 4
	maxKnownSources = 10000
	// The IPv6 prefixes that count as one source are smaller here than for all PUTs: together, the
	// sources of one /48 or one /32 must not use up the bound shared by everyone.
	unprovenSourcesPer48 = 8
	unprovenSourcesPer32 = 16
	// headSpacing is the least time between two reads of the finalized head for PUTs.
	headSpacing = 200 * time.Millisecond
	// headReadTimeout bounds one such read, which no single request owns.
	headReadTimeout = 10 * time.Second
)

// ErrTooManyLookups reports a lease that is not read now because the shared bound is reached.
var ErrTooManyLookups = fmt.Errorf("%w: too many leases are being looked up; retry in a few seconds", ErrChainUnavailable)

// ConfigureUnprovenPutLimit sets how many PUTs without a valid signature a source may send in a
// minute; 0 removes the limit. Call it before the server serves.
func (s *Server) ConfigureUnprovenPutLimit(perMinute int) error {
	if perMinute < 0 {
		return errors.New("mailbox: the limit of PUTs without a valid signature must be 0 or more")
	}
	s.unproven.max = perMinute
	return nil
}

// provePut counts the request against its source's requests without a valid signature, before the chain is
// read for it (the PUTs of the envelopes, layers, ingress and return routes, and the peer-record PUTs and GETs).
// The caller reads with ctx, and calls proven once the signature verifies: the request then counts no more,
// and its source is known. When the source has none left, provePut answers 429 and ok is false.
func (s *Server) provePut(w http.ResponseWriter, r *http.Request, leaseID uint64) (ctx context.Context, proven func(), ok bool) {
	source := sourceOf(r)
	giveBack, ok := s.unproven.take(source)
	if !ok {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "mailbox: too many PUTs without a valid signature from this source; retry in a minute")
		return nil, nil, false
	}
	ctx = r.Context()
	if s.known.has(source, time.Now()) {
		ctx = context.WithValue(ctx, knownSourceKey{}, true)
	}
	return ctx, func() {
		giveBack()
		s.known.add(source, leaseID, time.Now())
	}, true
}

// knownSourceKey marks the context of a read made for a known source.
type knownSourceKey struct{}

// knownSources are the sources that sent a PUT with a valid signature, and the lease that made each known.
type knownSources struct {
	mu       sync.Mutex
	sources  map[string]knownSource
	perLease map[uint64][]string
}

type knownSource struct {
	lease uint64
	at    time.Time
}

func (k *knownSources) has(source string, now time.Time) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	held, ok := k.sources[source]
	return ok && now.Sub(held.at) < knownFor
}

// add makes the source known from now. A source counts for the lease that first made it known. When a lease
// has its number of sources, the one longest without a PUT makes room.
func (k *knownSources) add(source string, lease uint64, now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if held, ok := k.sources[source]; ok {
		held.at = now
		k.sources[source] = held
		return
	}
	if k.sources == nil {
		k.sources, k.perLease = map[string]knownSource{}, map[uint64][]string{}
	}
	if mine := k.perLease[lease]; len(mine) >= sourcesPerLease {
		oldest := mine[0]
		for _, other := range mine[1:] {
			if k.sources[other].at.Before(k.sources[oldest].at) {
				oldest = other
			}
		}
		k.drop(oldest)
	}
	if len(k.sources) >= maxKnownSources {
		for other, held := range k.sources {
			if now.Sub(held.at) >= knownFor {
				k.drop(other)
			}
		}
		if len(k.sources) >= maxKnownSources {
			return
		}
	}
	k.sources[source] = knownSource{lease: lease, at: now}
	k.perLease[lease] = append(k.perLease[lease], source)
}

// drop forgets a source. The caller holds mu.
func (k *knownSources) drop(source string) {
	lease := k.sources[source].lease
	delete(k.sources, source)
	left := slices.DeleteFunc(k.perLease[lease], func(other string) bool { return other == source })
	if len(left) == 0 {
		delete(k.perLease, lease)
		return
	}
	k.perLease[lease] = left
}

// leaseLookups remembers what LeaseSigner read at the newest finalized head, and bounds its reads.
type leaseLookups struct {
	head sharedHead

	mu     sync.Mutex
	at     string
	leases map[uint64]leaseSigner
	// bounded is false when the limit is off. open is for every source, reserved for the known ones.
	bounded        bool
	open, reserved lookupBucket
}

// lookupBucket holds what can be read now, as of refilled. It fills by perSecond, up to lookupBurst seconds.
type lookupBucket struct {
	perSecond int
	left      float64
	refilled  time.Time
}

func (b *lookupBucket) take(now time.Time) bool {
	most := float64(b.perSecond * lookupBurst)
	if b.refilled.IsZero() {
		b.left = most
	} else if since := now.Sub(b.refilled); since > 0 {
		b.left = min(most, b.left+since.Seconds()*float64(b.perSecond))
	}
	b.refilled = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// limit sets the bound, 0 for none.
func (l *leaseLookups) limit(perSecond int) {
	reserved := perSecond * reservedParts / lookupParts
	l.bounded = perSecond > 0
	l.open = lookupBucket{perSecond: perSecond - reserved}
	l.reserved = lookupBucket{perSecond: reserved}
}

type leaseSigner struct {
	facts  LeaseFacts
	exists bool
	key    [32]byte
}

// SetLeaseLookupLimit sets how many leases LeaseSigner reads in a second, for all callers together; 0
// removes the limit. Call it before the first read.
func (v *RPCValidator) SetLeaseLookupLimit(perSecond int) error {
	if perSecond < 0 {
		return errors.New("mailbox: the lease lookup limit must be 0 or more")
	}
	v.lookups.limit(perSecond)
	return nil
}

// held is the lease as read at head, if it was.
func (l *leaseLookups) held(head string, leaseID uint64) (leaseSigner, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.at != head {
		return leaseSigner{}, false
	}
	found, ok := l.leases[leaseID]
	return found, ok
}

// keep remembers a lease read at head. Only one head is kept, so an old one's leases go with it.
func (l *leaseLookups) keep(head string, leaseID uint64, read leaseSigner) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.at != head || len(l.leases) >= maxCachedLeases {
		l.at, l.leases = head, map[uint64]leaseSigner{}
	}
	l.leases[leaseID] = read
}

// take reports whether one more lease may be read now. A known source uses the reserved part first.
func (l *leaseLookups) take(now time.Time, known bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.bounded || (known && l.reserved.take(now)) || l.open.take(now)
}

// sharedHead reads the finalized head for many callers. A caller only gets a head whose read started
// after it asked, so sharing never makes it older; the reads follow one another, headSpacing apart.
type sharedHead struct {
	mu   sync.Mutex
	next *headRead
	// running is held by the read in progress, and guards last, when the latest one started.
	running sync.Mutex
	last    time.Time
}

type headRead struct {
	done chan struct{}
	hash string
	err  error
}

func (h *sharedHead) get(ctx context.Context, read func(context.Context) (string, error)) (string, error) {
	h.mu.Lock()
	call := h.next
	if call == nil {
		call = &headRead{done: make(chan struct{})}
		h.next = call
		go h.run(call, read)
	}
	h.mu.Unlock()
	select {
	case <-call.done:
		return call.hash, call.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (h *sharedHead) run(call *headRead, read func(context.Context) (string, error)) {
	h.running.Lock()
	defer h.running.Unlock()
	time.Sleep(headSpacing - time.Since(h.last))
	// From here a new caller starts the read after this one.
	h.mu.Lock()
	h.next = nil
	h.mu.Unlock()
	h.last = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), headReadTimeout)
	defer cancel()
	call.hash, call.err = read(ctx)
	close(call.done)
}
