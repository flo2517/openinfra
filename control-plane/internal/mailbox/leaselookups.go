package mailbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// A PUT names a lease, and only the chain says whose key signs for it: the node is read before the
// signature can be checked. Three bounds keep those reads small, whoever sends the PUTs:
//
//   - what is read at a finalized head never changes, so a lease is read once per head, and requests
//     that arrive together share the read of the head;
//   - a source has a number of PUTs a minute that end without a valid signature;
//   - the mailbox reads a bounded number of leases a second for all sources together.

const (
	// DefaultUnprovenPutsPerSourcePerMinute is the default of the second bound.
	DefaultUnprovenPutsPerSourcePerMinute = 60
	// DefaultLeaseLookupsPerSecond is the default of the third.
	DefaultLeaseLookupsPerSecond = 50

	// lookupBurst is how many seconds of unused lookups can be used at once.
	lookupBurst = 4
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

// provePut counts the PUT against its source's PUTs without a valid signature, before the chain is read
// for it. The caller calls proven once the signature verifies: the PUT then counts no more. When the
// source has none left, provePut answers 429 and ok is false.
func (s *Server) provePut(w http.ResponseWriter, r *http.Request) (proven func(), ok bool) {
	proven, ok = s.unproven.take(sourceOf(r))
	if !ok {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "mailbox: too many PUTs without a valid signature from this source; retry in a minute")
	}
	return proven, ok
}

// leaseLookups remembers what LeaseSigner read at the newest finalized head, and bounds its reads.
type leaseLookups struct {
	head sharedHead

	mu     sync.Mutex
	at     string
	leases map[uint64]leaseSigner
	// perSecond is the bound, 0 for none. left is what can be read now, as of refilled.
	perSecond int
	left      float64
	refilled  time.Time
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
	v.lookups.perSecond = perSecond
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

// take reports whether one more lease may be read now.
func (l *leaseLookups) take(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.perSecond == 0 {
		return true
	}
	most := float64(l.perSecond * lookupBurst)
	if l.refilled.IsZero() {
		l.left = most
	} else if since := now.Sub(l.refilled); since > 0 {
		l.left = min(most, l.left+since.Seconds()*float64(l.perSecond))
	}
	l.refilled = now
	if l.left < 1 {
		return false
	}
	l.left--
	return true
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
