package orchestrator

import (
	"log/slog"
	"sync"
	"time"
)

// takenLeaseAlertAbove is how many lease ids found held by another account
// within takenLeaseWindow raise the alert. Ids are drawn at random, so one is
// taken by chance very rarely: several mean someone is taking them.
const (
	takenLeaseAlertAbove = 3
	takenLeaseWindow     = time.Hour
)

// takenLeases counts the lease ids lately found held by another account.
type takenLeases struct {
	mu    sync.Mutex
	times []time.Time
}

// note records one such id and reports whether it raised the alert, which is
// logged for each further id while the count stays above the threshold.
func (t *takenLeases) note(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	kept := t.times[:0]
	for _, seen := range t.times {
		if now.Sub(seen) < takenLeaseWindow {
			kept = append(kept, seen)
		}
	}
	// Only as many as the threshold needs are kept.
	if len(kept) > takenLeaseAlertAbove {
		kept = kept[len(kept)-takenLeaseAlertAbove:]
	}
	t.times = append(kept, now)
	if len(t.times) <= takenLeaseAlertAbove {
		return false
	}
	slog.Error("ALERT: lease ids are often found held by other accounts; someone may be taking them to stop new workloads",
		"more_than", takenLeaseAlertAbove, "within", takenLeaseWindow.String())
	return true
}
