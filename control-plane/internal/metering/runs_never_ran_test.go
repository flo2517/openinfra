package metering

import (
	"testing"
	"time"
)

// TestAWorkloadThatNeverRanIsNotBilledForItsQueueTime proves the billing bound
// of a workload with lifecycle entries and no RUNNING one is empty, so a
// signed statement cannot bill its reservation from creation.
func TestAWorkloadThatNeverRanIsNotBilledForItsQueueTime(t *testing.T) {
	created := time.Unix(1_700_000_000, 0).UTC()
	entries := []lifecycleEntry{{eventType: "FAILED", at: created.Add(3 * time.Hour)}}
	ref := WorkloadRef{CreatedAt: created, Reservation: Reservation{CPUMillicores: 1000, RAMMB: 512},
		Runs: runsFrom(entries, created, "FAILED", created.Add(3*time.Hour))}

	bound := ref.billingBound(created.Add(4 * time.Hour))
	if got := bound.ran(time.Time{}); got != 0 {
		t.Fatalf("a workload that never ran has %v of billable time, want none", got)
	}
}

// TestAWorkloadWithNoLifecycleRecordFallsBackToItsRow keeps the old rule for
// rows with no lifecycle record at all: they count from their creation.
func TestAWorkloadWithNoLifecycleRecordFallsBackToItsRow(t *testing.T) {
	created := time.Unix(1_700_000_000, 0).UTC()
	ref := WorkloadRef{CreatedAt: created, Reservation: Reservation{CPUMillicores: 1000}}

	bound := ref.billingBound(created.Add(time.Hour))
	if got := bound.ran(time.Time{}); got != time.Hour {
		t.Fatalf("billable time = %v, want the hour from creation", got)
	}
}
