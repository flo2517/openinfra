package metering

import "time"

// stopMargin is how long after the customer asked for a stop usage is still
// billed, when the stop is recorded later than that.
const stopMargin = time.Minute

// Run is one interval during which a workload ran. To is zero while it may
// still be running.
type Run struct {
	From, To time.Time
}

// lifecycleEntry is one entry of a workload's event log that this Control
// Plane signed.
type lifecycleEntry struct {
	eventType string
	at        time.Time
}

// runsFrom returns when a workload ran, from its event log entries in order.
// A run opens at a RUNNING entry and closes at the next STOPPED or FAILED one.
// The first opens at the last DEPLOYING before it, which is written before the
// Agent is asked to start, so never after the start.
//
// A workload whose log has entries but no RUNNING one never ran: it counts for
// nothing, whether it failed while deploying or waited in the queue first. Only
// a workload with no entries at all falls back to the row: it counts from its
// creation, and one that is stopped or failed with a run still open left
// running when its row last changed.
func runsFrom(entries []lifecycleEntry, createdAt time.Time, state string, updatedAt time.Time) []Run {
	var runs []Run
	var deployingAt, from, firstEnd time.Time
	ran, running := false, false
	for _, entry := range entries {
		switch entry.eventType {
		case "DEPLOYING":
			if !ran {
				deployingAt = entry.at
			}
		case "RUNNING":
			if running {
				continue
			}
			from = entry.at
			if !ran && !deployingAt.IsZero() {
				from = deployingAt
			}
			ran, running = true, true
		case "STOPPED", "FAILED":
			if firstEnd.IsZero() {
				firstEnd = entry.at
			}
			if running {
				runs = append(runs, Run{From: from, To: entry.at})
				running = false
			}
		}
	}
	ended := state == "STOPPED" || state == "FAILED"
	switch {
	case !ran && len(entries) > 0:
		// Non-nil: an empty list, not nil, so billingBound does not fall back
		// to the creation time.
		return []Run{}
	case !ran:
		run := Run{From: createdAt}
		if ended {
			run.To = updatedAt
			if !firstEnd.IsZero() {
				run.To = firstEnd
			}
		}
		return []Run{run}
	case running:
		run := Run{From: from}
		if ended {
			run.To = updatedAt
		}
		return append(runs, run)
	case !ended:
		// Running again, with no entry for it: count from the last end.
		return append(runs, Run{From: runs[len(runs)-1].To})
	}
	return runs
}
