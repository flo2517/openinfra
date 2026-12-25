package queuenode

import (
	"context"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Chain reads for a caller. A stranger who copies a public account and lease can make the node read the lease and
// the key in force on every call, so two limits stand before the first read: a source address gets at most
// readsPerSourcePerMinute calls a minute, and the answers for a lease and for a key are kept for readCacheTTL, unknown
// leases included. About two finalized blocks at the runtime's slot time. A failed key read is not kept.
const (
	readsPerSourcePerMinute = 300
	readCacheTTL            = 6 * time.Second
)

// sourceLimits counts the calls a source address has made in the last minute.
type sourceLimits struct {
	mu  sync.Mutex
	per map[string][]time.Time
}

// allow records one call from source if it fits the window. A source with no address is one source.
func (l *sourceLimits) allow(now time.Time, source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.per == nil {
		l.per = map[string][]time.Time{}
	}
	l.per[source] = prune(l.per[source], now.Add(-time.Minute))
	if len(l.per[source]) >= readsPerSourcePerMinute {
		return false
	}
	l.per[source] = append(l.per[source], now)
	return true
}

// readCache keeps one answer per key for readCacheTTL. Its lock is held across a read, so reads do not run in parallel.
type readCache[K comparable, V any] struct {
	mu      sync.Mutex
	entries map[K]readEntry[V]
}

type readEntry[V any] struct {
	value V
	at    time.Time
}

// get returns the kept answer for key, or reads it. An error is returned and not kept.
func (c *readCache[K, V]) get(now time.Time, key K, read func() (V, error)) (V, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[K]readEntry[V]{}
	}
	if e, ok := c.entries[key]; ok && now.Sub(e.at) < readCacheTTL {
		return e.value, nil
	}
	v, err := read()
	if err != nil {
		var zero V
		return zero, err
	}
	c.entries[key] = readEntry[V]{value: v, at: now}
	return v, nil
}

// leaseAnswer is one lease read: the consumer, and whether the lease is known and usable.
type leaseAnswer struct {
	consumer [32]byte
	ok       bool
}

// readSourceOf returns the address the call came from, without its port.
func readSourceOf(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		return p.Addr.String()
	}
	return host
}

// readAllowed spends one read from source, or refuses the call before any chain read.
func (n *Node) readAllowed(ctx context.Context) error {
	if !n.sourceReads.allow(n.cfg.Now(), readSourceOf(ctx)) {
		return status.Error(codes.ResourceExhausted, "too many chain reads from this source; try again later")
	}
	return nil
}

// consumerOf returns the finalized consumer of a lease, kept for readCacheTTL.
func (n *Node) consumerOf(id uint64) (consumer [32]byte, ok bool) {
	ans, _ := n.leaseCache.get(n.cfg.Now(), id, func() (leaseAnswer, error) {
		c, found := n.cfg.Leases.Consumer(id)
		return leaseAnswer{consumer: c, ok: found}, nil
	})
	return ans.consumer, ans.ok
}

// keyOf returns the key in force for an account, kept for readCacheTTL. A failed read is an error, never the account.
func (n *Node) keyOf(account [32]byte) ([32]byte, error) {
	return n.keyCache.get(n.cfg.Now(), account, func() ([32]byte, error) {
		return n.cfg.AccountKey(account)
	})
}
