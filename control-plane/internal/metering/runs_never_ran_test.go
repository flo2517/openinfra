package metering

import (
	"testing"
	"time"
)

// TestAWorkloadThatNeverRanIsNotBilledForItsQueueTime proves the billing bound
// of a workload that no Agent was asked to start is empty, so a signed
// statement cannot bill its reservation from creation.
func TestAWorkloadThatNeverRanIsNotBilledForItsQueueTime(t *testing.T) {
	created := time.Unix(1_700_000_000, 0).UTC()
	entries := []lifecycleEntry{{eventType: "SCHEDULING", at: created}, {eventType: "FAILED", at: created.Add(3 * time.Hour)}}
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

// TestAContainerUpBeforeItsLeaseIsActiveIsBilled keeps the time a container is
// up while the workload still reads DEPLOYING. A statement accepted then moves
// the baseline, so what it does not bill would never be billed.
func TestAContainerUpBeforeItsLeaseIsActiveIsBilled(t *testing.T) {
	f := newTestFixture(t)
	created := f.now.Add(-time.Hour)
	entries := []lifecycleEntry{{eventType: "SCHEDULING", at: created}, {eventType: "DEPLOYING", at: f.now.Add(-100 * time.Second)}}
	f.repository.workloads[f.workloadID] = WorkloadRef{ProviderID: f.providerID, LeaseID: 42, CreatedAt: created,
		Runs: runsFrom(entries, created, "DEPLOYING", f.now), Reservation: Reservation{CPUMillicores: 1000}}
	f.service.WithEpoch(Epoch{Set: true, Start: created})

	if result := f.statement(t, 1, 1<<40, 0); result.TotalAmount != 100 {
		t.Fatalf("amount %d, want 100, the time since the deployment and not since the creation", result.TotalAmount)
	}
}
