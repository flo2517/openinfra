package mailbox

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

// A PUT makes the mailbox read the chain before it can check who signed it, so
// each source gets a bounded number of PUTs a minute. A source is the peer's
// address (an IPv6 one by its /64), so no proxy may sit in front of a mailbox
// that keeps the limit on. The endpoint and lease endpoint record routes have
// their own limits.

// DefaultPutsPerSourcePerMinute is the default limit.
const DefaultPutsPerSourcePerMinute = 600

// maxPutSources bounds the sources counted in one minute. A source beyond it is
// refused until the next one, so no counted source is forgotten.
const maxPutSources = 10000

// putLimit counts the PUTs of each source in the current minute.
type putLimit struct {
	mu     sync.Mutex
	max    int
	since  time.Time
	counts map[string]int
}

func (l *putLimit) allow(source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max == 0 {
		return true
	}
	if l.counts == nil || time.Since(l.since) >= time.Minute {
		l.since, l.counts = time.Now(), map[string]int{}
	}
	count, known := l.counts[source]
	if count >= l.max || (!known && len(l.counts) >= maxPutSources) {
		return false
	}
	l.counts[source] = count + 1
	return true
}

// ConfigurePutLimit sets how many PUTs a source may send in a minute; 0 removes
// the limit. Call it before the server serves.
func (s *Server) ConfigurePutLimit(perMinute int) error {
	if perMinute < 0 {
		return errors.New("mailbox: the PUT limit must be 0 or more")
	}
	s.puts.max = perMinute
	return nil
}

// limitPuts applies the per-source limit in front of next.
func (s *Server) limitPuts(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut &&
			!strings.HasPrefix(r.URL.Path, endpointRecordsPathBase) &&
			!strings.HasPrefix(r.URL.Path, leaseEndpointRecordsPathBase) &&
			!s.puts.allow(sourceOf(r)) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "mailbox: too many PUTs from this source; retry in a minute")
			return
		}
		next.ServeHTTP(w, r)
	})
}
