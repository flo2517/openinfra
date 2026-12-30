package mailbox

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A PUT makes the mailbox read the chain before it can check who signed it, so
// each source gets a bounded number of PUTs a minute. A source is the peer's
// address (an IPv6 one by its /64; the /64s of one /48 beyond a few count as
// one, and so do those of one /32), so no proxy may sit in front of a mailbox
// that keeps the limit on. The endpoint and lease endpoint record routes have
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
	// maxSourcesPer32 is how many entries one IPv6 /32 may hold in the table,
	// whatever /48 they are in; what comes after counts as one source.
	maxSourcesPer32 = 1024
)

// putLimit counts the PUTs of each source in the current minute.
type putLimit struct {
	mu     sync.Mutex
	max    int
	since  time.Time
	counts map[string]int
	// per48 counts the /64s of each IPv6 /48 that have their own entry, per32
	// the entries of each IPv6 /32, and overflow the PUTs of the sources the
	// table had no room for.
	per48    map[string]int
	per32    map[string]int
	overflow int
}

func (l *putLimit) allow(source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max == 0 {
		return true
	}
	if l.counts == nil || time.Since(l.since) >= time.Minute {
		l.since, l.overflow = time.Now(), 0
		l.counts, l.per48, l.per32 = map[string]int{}, map[string]int{}, map[string]int{}
	}
	count, known := l.counts[source]
	site, block := prefixOf(source, 48), prefixOf(source, 32)
	if !known && site != "" && l.per48[site] >= maxSourcesPer48 {
		source, site = site, ""
		count, known = l.counts[source]
	}
	if !known && block != "" && l.per32[block] >= maxSourcesPer32 {
		source, site, block = block, "", ""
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
	if !known && block != "" {
		l.per32[block]++
	}
	l.counts[source] = count + 1
	return true
}

// prefixOf is the prefix of that length of an IPv6 source, or "" for any other
// source.
func prefixOf(source string, bits int) string {
	ip := net.ParseIP(source)
	if ip == nil || ip.To4() != nil {
		return ""
	}
	return ip.Mask(net.CIDRMask(bits, 128)).String() + "/" + strconv.Itoa(bits)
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
