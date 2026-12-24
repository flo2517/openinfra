package gateway

import (
	"log"
	"sync"
	"time"
)

// refusalWindow is the span in which one refusal reason writes at most one line.
const refusalWindow = time.Minute

// refusalLog writes at most one line per reason in each refusalWindow. The refusals of a
// reason that come after its line in the same window are counted, and the count is written
// when the window ends, by a timer, so a count is never held back for a later refusal.
// The reasons are fixed strings in the code, so the table is bounded: a sender chooses how
// often a refusal happens, never a key.
type refusalLog struct {
	mu         sync.Mutex
	now        func() time.Time
	windowFrom time.Time
	timer      *time.Timer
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
		r.flushLocked()
		r.windowFrom = now
		r.timer = time.AfterFunc(refusalWindow, r.flush)
	}
	if !r.written[reason] {
		r.written[reason] = true
		log.Printf(format, args...)
		return
	}
	r.suppressed[reason]++
}

// flush writes the counts of the window that has ended and opens the next one.
func (r *refusalLog) flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flushLocked()
}

func (r *refusalLog) flushLocked() {
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	for reason, n := range r.suppressed {
		if n > 0 {
			log.Printf("gateway: %d more %s refusals in the last %v were not logged", n, reason, refusalWindow)
		}
	}
	r.written = map[string]bool{}
	r.suppressed = map[string]int{}
	r.windowFrom = time.Time{}
}
