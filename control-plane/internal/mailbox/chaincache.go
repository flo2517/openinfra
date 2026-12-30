package mailbox

import (
	"context"
	"sync"
	"time"
)

// Two ways of not reading the chain twice for the same fact: a short cache in
// front of the requests, and a memory that lasts one sweep.

// maxCachedLeases bounds each of the cache's maps; a full one is emptied.
const maxCachedLeases = 4096

type cachedLease struct {
	facts  LeaseFacts
	exists bool
	at     time.Time
}

type cachedFlag struct {
	value bool
	at    time.Time
}

// cachingValidator reuses what it read less than ttl ago. A failed read is not
// kept. The genesis hash never changes, so it is read once.
type cachingValidator struct {
	inner ChainValidator
	ttl   time.Duration

	mu        sync.Mutex
	leases    map[uint64]cachedLease
	confirmed map[uint64]cachedFlag
	head      uint64
	headAt    time.Time
	genesis   *[32]byte
}

// NewCachingValidator wraps inner with a cache of the given lifetime, so that
// requests for one lease in quick succession are one chain read. A ttl of 0 or
// less returns inner.
func NewCachingValidator(inner ChainValidator, ttl time.Duration) ChainValidator {
	if ttl <= 0 {
		return inner
	}
	return &cachingValidator{inner: inner, ttl: ttl, leases: map[uint64]cachedLease{}, confirmed: map[uint64]cachedFlag{}}
}

func (c *cachingValidator) Lease(ctx context.Context, leaseID uint64) (LeaseFacts, bool, error) {
	c.mu.Lock()
	held, ok := c.leases[leaseID]
	c.mu.Unlock()
	if ok && time.Since(held.at) < c.ttl {
		return held.facts, held.exists, nil
	}
	at := time.Now()
	facts, exists, err := c.inner.Lease(ctx, leaseID)
	if err != nil {
		return facts, exists, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.leases) >= maxCachedLeases {
		c.leases = map[uint64]cachedLease{}
	}
	c.leases[leaseID] = cachedLease{facts: facts, exists: exists, at: at}
	return facts, exists, nil
}

// LeaseSigner is not cached here: the key in force is read at a head asked for after the request came in.
// RPCValidator keeps what it read at the newest head.
func (c *cachingValidator) LeaseSigner(ctx context.Context, leaseID uint64) (LeaseFacts, bool, [32]byte, error) {
	return c.inner.LeaseSigner(ctx, leaseID)
}

func (c *cachingValidator) Confirmed(ctx context.Context, leaseID uint64) (bool, error) {
	c.mu.Lock()
	held, ok := c.confirmed[leaseID]
	c.mu.Unlock()
	if ok && time.Since(held.at) < c.ttl {
		return held.value, nil
	}
	at := time.Now()
	value, err := c.inner.Confirmed(ctx, leaseID)
	if err != nil {
		return value, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.confirmed) >= maxCachedLeases {
		c.confirmed = map[uint64]cachedFlag{}
	}
	c.confirmed[leaseID] = cachedFlag{value: value, at: at}
	return value, nil
}

func (c *cachingValidator) FinalizedBlock(ctx context.Context) (uint64, error) {
	c.mu.Lock()
	head, headAt := c.head, c.headAt
	c.mu.Unlock()
	if !headAt.IsZero() && time.Since(headAt) < c.ttl {
		return head, nil
	}
	at := time.Now()
	head, err := c.inner.FinalizedBlock(ctx)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.head, c.headAt = head, at
	return head, nil
}

func (c *cachingValidator) Genesis(ctx context.Context) ([32]byte, error) {
	c.mu.Lock()
	held := c.genesis
	c.mu.Unlock()
	if held != nil {
		return *held, nil
	}
	genesis, err := c.inner.Genesis(ctx)
	if err != nil {
		return genesis, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.genesis = &genesis
	return genesis, nil
}

// sweepReads is the chain as one sweep sees it: the finalized head and each
// lease are read once, failures included, however many stores ask. One sweep
// uses it from one goroutine.
type sweepReads struct {
	ChainValidator
	leases  map[uint64]sweepLease
	head    uint64
	headErr error
	hasHead bool
}

type sweepLease struct {
	facts  LeaseFacts
	exists bool
	err    error
}

func newSweepReads(inner ChainValidator) *sweepReads {
	return &sweepReads{ChainValidator: inner, leases: map[uint64]sweepLease{}}
}

func (r *sweepReads) Lease(ctx context.Context, leaseID uint64) (LeaseFacts, bool, error) {
	held, ok := r.leases[leaseID]
	if !ok {
		held.facts, held.exists, held.err = r.ChainValidator.Lease(ctx, leaseID)
		r.leases[leaseID] = held
	}
	return held.facts, held.exists, held.err
}

func (r *sweepReads) FinalizedBlock(ctx context.Context) (uint64, error) {
	if !r.hasHead {
		r.head, r.headErr = r.ChainValidator.FinalizedBlock(ctx)
		r.hasHead = true
	}
	return r.head, r.headErr
}
