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
// With no RUNNING entry, the workload may still have run: its container can be
// up while the lease is not yet seen active, and the Agent's answer can be lost.
// It then counts from the DEPLOYING entry. One that no Agent was ever asked to
// start counts for nothing (neverDeployed).
//
// Where the log does not say, the row does: a workload counts from its creation,
// and one that is stopped or failed with a run still open left running when its
// row last changed.
func runsFrom(entries []lifecycleEntry, createdAt time.Time, state string, updatedAt time.Time) []Run {
	var runs []Run
	var deployingAt, from, firstEnd time.Time
	ran, running, scheduled := false, false, false
	for _, entry := range entries {
		switch entry.eventType {
		case "SCHEDULING":
			scheduled = true
		case "DEPLOYING":
			if !ran {
				deployingAt, firstEnd = entry.at, time.Time{}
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
	case !ran && deployingAt.IsZero() && neverDeployed(state, scheduled, !firstEnd.IsZero()):
		// Empty, not nil: billingBound counts nil from the creation.
		return []Run{}
	case !ran:
		run := Run{From: createdAt}
		if !deployingAt.IsZero() {
			run.From = deployingAt
		}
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

// neverDeployed says that no Agent was asked to start a workload with no
// DEPLOYING and no RUNNING entry. Its state proves it before the deployment.
// Later, only a log that was kept from the first step to the end does: a row
// that moved on without an entry was written while the log was off.
func neverDeployed(state string, scheduled, endRecorded bool) bool {
	switch state {
	case "REQUESTED", "SCHEDULING", "LEASE_PENDING", "LEASED":
		return true
	case "STOPPING":
		return scheduled
	case "STOPPED", "FAILED":
		return scheduled && endRecorded
	}
	return false
}
