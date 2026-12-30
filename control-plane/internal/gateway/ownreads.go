package gateway

import (
	"encoding/hex"
	"net/http"
	"sync"
	"time"
)

// A declaration, a pair or a status request costs chain reads: the head, the lease and the
// account's key. Its signature is checked before any read, so a key cannot be faked, but a caller
// with keys of its own could otherwise make reads without end. Each signing key has a budget of
// requests a minute, whatever the route. All the keys together have one too, in two parts: a key
// that has proved an active lease here does not share its part with keys that never did, so a
// stranger with many keys cannot stop the customers already served. Over a budget the request is
// answered 429 and reads nothing.
//
// A new customer's first request is in the strangers' part. A limit per source, in front of this
// listener, is what keeps that part open.
const (
	maxReadsPerKeyMinute = 20
	maxReadsPerMinute    = 300 // for each of the two parts
	maxProvedKeys        = 4096
	provedKeyLife        = 24 * time.Hour
)

type readBudget struct {
	mu        sync.Mutex
	keys      map[[32]byte][]time.Time // requests of the last minute, at most one key per request
	strangers []time.Time
	customers []time.Time
	provedAt  map[[32]byte]time.Time
}

// readKey is the Ed25519 key, the first 32 bytes of a composite key: another second half does not
// make another caller.
func readKey(key []byte) (id [32]byte) {
	copy(id[:], key)
	return id
}

// take spends one request of key's budget and of its part of the total, or refuses the request.
func (b *readBudget) take(key []byte, now time.Time) int {
	id := readKey(key)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.keys == nil {
		b.keys = map[[32]byte][]time.Time{}
	}
	total := &b.strangers
	if at, ok := b.provedAt[id]; ok && now.Sub(at) < provedKeyLife {
		total = &b.customers
	}
	*total = recentTimes(*total, now)
	recent := recentTimes(b.keys[id], now)
	if len(*total) >= maxReadsPerMinute || len(recent) >= maxReadsPerKeyMinute {
		return http.StatusTooManyRequests
	}
	// Two parts of 300 a minute admit at most 600 keys a minute: the table is swept when it is
	// larger, and stays small.
	if len(b.keys) >= 4*maxReadsPerMinute {
		for k, ts := range b.keys {
			if now.Sub(ts[len(ts)-1]) >= time.Minute {
				delete(b.keys, k)
			}
		}
	}
	b.keys[id] = append(recent, now)
	*total = append(*total, now)
	return 0
}

// proved records that key is the key in force of an active lease's account.
func (b *readBudget) proved(key []byte, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.provedAt == nil {
		b.provedAt = map[[32]byte]time.Time{}
	}
	id := readKey(key)
	if _, ok := b.provedAt[id]; !ok && len(b.provedAt) >= maxProvedKeys {
		for k, at := range b.provedAt {
			if now.Sub(at) >= provedKeyLife {
				delete(b.provedAt, k)
			}
		}
		if len(b.provedAt) >= maxProvedKeys {
			return // it stays in the strangers' part
		}
	}
	b.provedAt[id] = now
}

// seed takes the keys of the declarations read from the saved state, so a restart does not send
// the customers already served back to the strangers' part.
func (b *readBudget) seed(held map[uint64]ownV1Rec, now time.Time) {
	for _, rec := range held {
		if key, err := hex.DecodeString(rec.Account); err == nil && len(key) == 32 {
			b.proved(key, now)
		}
	}
}

// recentTimes keeps the times within the last minute, reusing the slice's storage.
func recentTimes(ts []time.Time, now time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < time.Minute {
			out = append(out, t)
		}
	}
	return out
}
