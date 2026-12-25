package queuenode

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/openinfra/network/internal/callerauth"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Chain reads a caller can cause. Each source address (an IPv6 /64 counts as one) gets readsPerSourcePerMinute real
// reads a minute: a kept answer costs nothing. A read that misses the kept answers waits for no other read, one read
// is in flight per key, and at most maxReadsInFlight run at once. Kept answers last readCacheTTL, about two finalized
// blocks; a failed read is not kept. Old answers and idle sources are dropped, and both maps have a hard cap.
const (
	readsPerSourcePerMinute = 300
	readCacheTTL            = 6 * time.Second
	maxKeptAnswers          = 10000
	maxSources              = 4096
	maxReadsInFlight        = 16
	sweepSourcesEvery       = time.Second
)

// sourceKey is the budget key for an address: the address itself for IPv4, its /64 for IPv6.
func sourceKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// sourceLimits counts the real chain reads a source has made in the last minute.
type sourceLimits struct {
	mu    sync.Mutex
	per   map[string][]time.Time
	swept time.Time
}

// allow records one real read from source if it fits the window. A new source is refused when the table is full.
func (l *sourceLimits) allow(now time.Time, source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.per == nil {
		l.per = map[string][]time.Time{}
	}
	cut := now.Add(-time.Minute)
	if now.Sub(l.swept) >= sweepSourcesEvery || len(l.per) >= maxSources {
		for k, v := range l.per {
			if v = prune(v, cut); len(v) == 0 {
				delete(l.per, k)
			} else {
				l.per[k] = v
			}
		}
		l.swept = now
	}
	stamps, known := l.per[source]
	if !known && len(l.per) >= maxSources {
		return false
	}
	stamps = prune(stamps, cut)
	if len(stamps) >= readsPerSourcePerMinute {
		l.per[source] = stamps
		return false
	}
	l.per[source] = append(stamps, now)
	return true
}

// sourceCount is how many sources the table holds: a test reads it.
func (l *sourceLimits) sourceCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.per)
}

// readCache keeps one answer per key for readCacheTTL, and runs one read per key at a time. Its lock is not held
// while a read runs: a read for another key, or a kept answer, never waits behind it.
type readCache[K comparable, V any] struct {
	mu      sync.Mutex
	entries map[K]readEntry[V]
	flights map[K]*flight[V]
}

type readEntry[V any] struct {
	value V
	at    time.Time
}

type flight[V any] struct {
	done  chan struct{}
	value V
	err   error
}

// get returns the kept answer for key, or waits for the read in flight for it, or runs one: spend is called before the
// read, so only a real read uses the caller's budget. slots bounds the reads in flight across all keys.
func (c *readCache[K, V]) get(now time.Time, key K, slots chan struct{}, spend func() error, read func() (V, error)) (V, error) {
	c.mu.Lock()
	if e, ok := c.entries[key]; ok && now.Sub(e.at) < readCacheTTL {
		c.mu.Unlock()
		return e.value, nil
	}
	if f, ok := c.flights[key]; ok {
		c.mu.Unlock()
		<-f.done
		return f.value, f.err
	}
	if c.entries == nil {
		c.entries = map[K]readEntry[V]{}
		c.flights = map[K]*flight[V]{}
	}
	f := &flight[V]{done: make(chan struct{})}
	c.flights[key] = f
	c.mu.Unlock()

	var value V
	err := spend()
	if err == nil {
		select {
		case slots <- struct{}{}:
			value, err = read()
			<-slots
		default:
			err = status.Error(codes.Unavailable, "too many chain reads in progress; try again")
		}
	}

	c.mu.Lock()
	if err == nil {
		c.store(now, key, value)
	}
	delete(c.flights, key)
	c.mu.Unlock()
	f.value, f.err = value, err
	close(f.done)
	return value, err
}

// store keeps value and drops the answers that have expired. When the table is still full, it is cleared: a hard cap.
// The caller holds the lock.
func (c *readCache[K, V]) store(now time.Time, key K, value V) {
	if len(c.entries) >= maxKeptAnswers {
		for k, e := range c.entries {
			if now.Sub(e.at) >= readCacheTTL {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxKeptAnswers {
			c.entries = map[K]readEntry[V]{}
		}
	}
	c.entries[key] = readEntry[V]{value: value, at: now}
}

// leaseAnswer is one lease read: the consumer, and whether the lease is known and usable.
type leaseAnswer struct {
	consumer [32]byte
	ok       bool
}

// readSourceOf returns the budget key of the address a call came from. A call without an address has one budget.
func readSourceOf(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		host = p.Addr.String()
	}
	if ip := net.ParseIP(host); ip != nil {
		return sourceKey(ip)
	}
	return host
}

// spendRead spends one real read from the caller's source, or refuses it.
func (n *Node) spendRead(req callerauth.Request) error {
	if !n.sourceReads.allow(n.cfg.Now(), req.Source) {
		return status.Error(codes.ResourceExhausted, "too many chain reads from this source; try again later")
	}
	return nil
}

// consumerOf returns the finalized consumer of a lease, kept for readCacheTTL. A caller that misses pays a read.
func (n *Node) consumerOf(req callerauth.Request, id uint64) ([32]byte, bool, error) {
	ans, err := n.leaseCache.get(n.cfg.Now(), id, n.readSlots,
		func() error { return n.spendRead(req) },
		func() (leaseAnswer, error) {
			c, found := n.cfg.Leases.Consumer(id)
			return leaseAnswer{consumer: c, ok: found}, nil
		})
	return ans.consumer, ans.ok, err
}

// keyOf returns the key in force for the caller's account, kept for readCacheTTL. A failed read is an error, never the
// account's own key.
func (n *Node) keyOf(req callerauth.Request) ([32]byte, error) {
	return n.keyCache.get(n.cfg.Now(), req.Account, n.readSlots,
		func() error { return n.spendRead(req) },
		func() ([32]byte, error) { return n.cfg.AccountKey(req.Account) })
}

// nodeKeyRoute reports whether a route is called node to node, signed by a node key.
func nodeKeyRoute(path string) bool {
	return path == PathRepairAnswer || path == PathRepairRead || path == PathSettledState
}
