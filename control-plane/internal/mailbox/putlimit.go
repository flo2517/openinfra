package mailbox

import (
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// A PUT makes the mailbox read the chain before it can check who signed it, so
// each source gets a bounded number of PUTs a minute. A source is the peer's
// address (an IPv6 one by its /64, and the /64s of one /48 beyond a few count as
// one), so no proxy may sit in front of a mailbox that keeps the limit on. The endpoint and lease endpoint record routes have
// their own limits.

// DefaultPutsPerSourcePerMinute is the default limit.
const DefaultPutsPerSourcePerMinute = 600

const (
	// maxPutSources bounds the sources counted in one minute. No counted source
	// is forgotten: those beyond it share one budget.
	maxPutSources = 10000
	// putOverflowShare is that budget, in per-source limits.
	putOverflowShare = 10
	// maxSourcesPer48 is how many /64s of one IPv6 /48 are counted each on its
	// own; the others of that /48 are counted together as one source.
	maxSourcesPer48 = 64
)

// putLimit counts the PUTs of each source in the current minute.
type putLimit struct {
	mu     sync.Mutex
	max    int
	since  time.Time
	counts map[string]int
	// per48 counts the /64s of each IPv6 /48 that have their own entry, and
	// overflow the PUTs of the sources the table had no room for.
	per48    map[string]int
	overflow int
}

func (l *putLimit) allow(source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max == 0 {
		return true
	}
	if l.counts == nil || time.Since(l.since) >= time.Minute {
		l.since, l.counts, l.per48, l.overflow = time.Now(), map[string]int{}, map[string]int{}, 0
	}
	count, known := l.counts[source]
	site := siteOf(source)
	if !known && site != "" && l.per48[site] >= maxSourcesPer48 {
		source, site = site, ""
		count, known = l.counts[source]
	}
	if !known && len(l.counts) >= maxPutSources {
		if l.overflow >= putOverflowShare*l.max {
			return false
		}
		l.overflow++
		return true
	}
	if count >= l.max {
		return false
	}
	if !known && site != "" {
		l.per48[site]++
	}
	l.counts[source] = count + 1
	return true
}

// siteOf is the /48 of an IPv6 source, or "" for any other source.
func siteOf(source string) string {
	ip := net.ParseIP(source)
	if ip == nil || ip.To4() != nil {
		return ""
	}
	return ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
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
