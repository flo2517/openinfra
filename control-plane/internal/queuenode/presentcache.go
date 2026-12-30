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

// presentCache holds the cached present keys of the replica set's members. The mutex is held across
// a read, so there is one read in flight at a time.
type presentCache struct {
	mu      sync.Mutex
	entries map[[32]byte]presentEntry
}

// get returns the present key of provider, a member of the replica set. A chain read is attempted
// at most once every presentRefreshEvery, and a failed attempt counts like a successful one for that
// window (QG105): while the chain does not answer, requests use the last key if it is no older than
// presentMaxAge, and are refused otherwise. The caller checks membership before calling.
func (c *presentCache) get(ctx context.Context, now time.Time, provider [32]byte,
	read func(context.Context, [32]byte) ([32]byte, error)) ([32]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[[32]byte]presentEntry{}
	}
	e, have := c.entries[provider]
	if !have || now.Sub(e.tried) >= presentRefreshEvery {
		e.tried = now
		key, err := read(ctx, provider)
		if err == nil {
			e.key, e.at, e.ok = key, now, true
		}
		c.entries[provider] = e
		if err != nil && !e.ok {
			return [32]byte{}, status.Error(codes.Unavailable, "the provider's present key cannot be read; refusing")
		}
	}
	if e.ok && now.Sub(e.at) <= presentMaxAge {
		return e.key, nil
	}
	return [32]byte{}, status.Error(codes.Unavailable, "the provider's present key cannot be read, and no key is fresh enough; refusing")
}
