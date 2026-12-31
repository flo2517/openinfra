package queuenode

import (
	"context"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Chain reads for a repair certificate (QG-cache). A stranger's forged certificate that names a
// member must not make the node ask the chain without end, so the present key of each member is
// read at most once every presentRefreshEvery, shared by every request, with one read in flight at
// a time. A key is used only while its last successful read is no older than presentMaxAge: when
// the chain cannot be read and the last key is older than that, the repair is refused.
const (
	presentRefreshEvery = 5 * time.Second
	presentMaxAge       = 60 * time.Second
)

type presentEntry struct {
	key   [32]byte
	at    time.Time // last successful read
	tried time.Time // last attempt, successful or not (QG105)
	ok    bool
}

// presentReadTimeout bounds one chain read. The read runs on its own clock, not on any caller's, so a caller that
// leaves does not cancel it for the others waiting on it.
const presentReadTimeout = 5 * time.Second

// presentRead is one chain read in flight for a provider. Its result is stored in the cache, and every waiter takes
// it from done.
type presentRead struct {
	done chan struct{}
	key  [32]byte
	err  error
}

// presentCache holds the cached present keys of the replica set's members. The mutex guards the maps only; it is
// never held across a chain read, so one provider's read that hangs does not hold up another provider's, nor a
// caller that could use a key already in hand.
type presentCache struct {
	mu       sync.Mutex
	entries  map[[32]byte]presentEntry
	inflight map[[32]byte]*presentRead
}

// get returns the present key of provider, a member of the replica set. A chain read starts at most once every
// presentRefreshEvery per provider, and a failed attempt counts like a successful one for that window (QG105).
// A key is used while its last successful read started no more than presentMaxAge ago: a key that is fresh is
// returned at once, and a read that is due starts in the background. Without a fresh key, the caller joins the read
// in flight, or starts one if one is due, and waits for it or for its own ctx. A failed attempt in the last window,
// with no fresh key, is refused at once. The caller checks membership before calling.
func (c *presentCache) get(ctx context.Context, now time.Time, provider [32]byte,
	read func(context.Context, [32]byte) ([32]byte, error)) ([32]byte, error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[[32]byte]presentEntry{}
		c.inflight = map[[32]byte]*presentRead{}
	}
	e, have := c.entries[provider]
	fresh := e.ok && now.Sub(e.at) <= presentMaxAge
	due := !have || now.Sub(e.tried) >= presentRefreshEvery
	running := c.inflight[provider]
	switch {
	case fresh && !due:
		key := e.key
		c.mu.Unlock()
		return key, nil
	case fresh && due:
		if running == nil {
			c.startLocked(now, provider, read)
		}
		key := e.key
		c.mu.Unlock()
		return key, nil
	}
	// No fresh key.
	if running == nil {
		if !due {
			c.mu.Unlock()
			return [32]byte{}, status.Error(codes.Unavailable, "the provider's present key cannot be read, and no key is fresh enough; refusing")
		}
		running = c.startLocked(now, provider, read)
	}
	c.mu.Unlock()
	select {
	case <-running.done:
		if running.err != nil {
			return [32]byte{}, status.Error(codes.Unavailable, "the provider's present key cannot be read; refusing")
		}
		return running.key, nil
	case <-ctx.Done():
		return [32]byte{}, status.FromContextError(ctx.Err()).Err()
	}
}

// startLocked starts one read of provider and records the attempt at now. Its result is dated from now, so a key
// read here is never fresher than its read. The caller holds c.mu.
func (c *presentCache) startLocked(now time.Time, provider [32]byte,
	read func(context.Context, [32]byte) ([32]byte, error)) *presentRead {
	r := &presentRead{done: make(chan struct{})}
	c.inflight[provider] = r
	e := c.entries[provider]
	e.tried = now
	c.entries[provider] = e
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), presentReadTimeout)
		defer cancel()
		key, err := read(ctx, provider)
		c.mu.Lock()
		defer c.mu.Unlock()
		r.key, r.err = key, err
		if err == nil {
			stored := c.entries[provider]
			stored.key, stored.at, stored.ok = key, now, true
			c.entries[provider] = stored
		}
		delete(c.inflight, provider)
		close(r.done)
	}()
	return r
}
