package gateway

import (
	"crypto/sha256"
	"net/http"
	"time"
)

// A declaration costs chain reads: the head, the lease and the account's key. Its signature is
// checked before any read, so a key cannot be faked, but a caller with keys of its own could
// otherwise make reads without end. Each declared key has a budget of reads a minute, and all
// keys together have one too. Over a budget the declaration is answered 429 and reads nothing.
const (
	maxChainReadsPerKeyMinute = 20
	maxChainReadsPerMinute    = 300
	maxChainReadKeys          = 4096
)

// takeChainRead spends one read of key's budget and of the total, or refuses the declaration.
func (in *OwnIntake) takeChainRead(key []byte) int {
	now := in.now()
	id := sha256.Sum256(key)
	in.mu.Lock()
	defer in.mu.Unlock()
	in.allReads = recentTimes(in.allReads, now)
	if len(in.allReads) >= maxChainReadsPerMinute {
		return http.StatusTooManyRequests
	}
	if _, known := in.keyReads[id]; !known && len(in.keyReads) >= maxChainReadKeys {
		in.pruneKeyReadsLocked(now)
		if len(in.keyReads) >= maxChainReadKeys {
			return http.StatusTooManyRequests // a new key is refused rather than unbounded memory
		}
	}
	recent := recentTimes(in.keyReads[id], now)
	if len(recent) >= maxChainReadsPerKeyMinute {
		in.keyReads[id] = recent
		return http.StatusTooManyRequests
	}
	in.keyReads[id] = append(recent, now)
	in.allReads = append(in.allReads, now)
	return 0
}

// pruneKeyReadsLocked drops the keys with no read in the last minute. The caller holds in.mu.
func (in *OwnIntake) pruneKeyReadsLocked(now time.Time) {
	for id, ts := range in.keyReads {
		if recent := recentTimes(ts, now); len(recent) == 0 {
			delete(in.keyReads, id)
		} else {
			in.keyReads[id] = recent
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
