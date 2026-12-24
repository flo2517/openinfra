package gateway

import (
	"log"
	"sync"
	"time"
)

// refusalWindow is the span in which one refusal reason writes at most one line.
const refusalWindow = time.Minute

// refusalLog writes at most one line per reason in each refusalWindow. The lines
// of a reason that come after it in the same window are counted, and the count is
// written when the next window starts. The reasons are fixed strings in the code,
// so the table is bounded: a sender chooses how often a refusal happens, never a key.
type refusalLog struct {
	mu         sync.Mutex
	now        func() time.Time
	windowFrom time.Time
	written    map[string]bool
	suppressed map[string]int
}

func newRefusalLog(now func() time.Time) *refusalLog {
	if now == nil {
		now = time.Now
	}
	return &refusalLog{now: now, written: map[string]bool{}, suppressed: map[string]int{}}
}

// Logf writes the line for reason, unless this reason already wrote one in this window.
func (r *refusalLog) Logf(reason, format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.windowFrom.IsZero() || now.Sub(r.windowFrom) >= refusalWindow {
		for k, n := range r.suppressed {
			if n > 0 {
				log.Printf("gateway: %d more %s refusals in the last %v were not logged", n, k, refusalWindow)
			}
		}
		r.written = map[string]bool{}
		r.suppressed = map[string]int{}
		r.windowFrom = now
	}
	if !r.written[reason] {
		r.written[reason] = true
		log.Printf(format, args...)
		return
	}
	r.suppressed[reason]++
}
