package metering

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

// fakeAgent answers the way the real one does: at any time, with the period
// from its last cut to min(its clock, start+3600), and totals since the lease
// began. It accrues one CPU core-second per second while the workload runs, and
// signs a final statement once the workload is stopped and the period has
// caught up.
type fakeAgent struct {
	f          *testFixture
	leaseAt    time.Time
	cut        time.Time // end of the last period handed over
	sequence   uint64
	now        time.Time
	behind     time.Duration // how far its clock is behind
	stoppedAt  time.Time
	outageFrom time.Time
	outageTo   time.Time
	reads      int
}

func newFakeAgent(f *testFixture, leaseAt time.Time) *fakeAgent {
	f.repository.workloads[f.workloadID] = WorkloadRef{ProviderID: f.providerID, LeaseID: 42, CreatedAt: leaseAt, Reservation: amplReservation}
	return &fakeAgent{f: f, leaseAt: leaseAt, cut: leaseAt, now: leaseAt}
}

func (a *fakeAgent) fetch(_ context.Context, _, _ string) (*agentv1.GetUsageSummaryResponse, error) {
	if !a.outageFrom.IsZero() && !a.now.Before(a.outageFrom) && a.now.Before(a.outageTo) {
		return nil, fmt.Errorf("agent unreachable")
	}
	a.reads++
	clock := a.now.Add(-a.behind)
	end := clock
	if limit := a.cut.Add(time.Hour); end.After(limit) {
		end = limit
	}
	if end.Before(a.cut) {
		end = a.cut
	}
	a.sequence++
	used := end
	if !a.stoppedAt.IsZero() && used.After(a.stoppedAt) {
		used = a.stoppedAt
	}
	summary := &sharedv1.MeteringSummary{
		WorkloadId: a.f.workloadID, LeaseId: "42", Sequence: a.sequence,
		PeriodStart: uint64(a.cut.Unix()), PeriodEnd: uint64(end.Unix()), MeteringSchemaVersion: 1,
		CpuCoreSeconds: uint64(used.Sub(a.leaseAt) / time.Second),
		FinalStatement: !a.stoppedAt.IsZero() && !end.Before(clock),
	}
	signature := ed25519.Sign(a.f.privateKey, signedBytes([32]byte{}, summary))
	a.cut = end
	return &agentv1.GetUsageSummaryResponse{Summary: summary, Signature: signature}, nil
}

// runSweeps drives the collector every 5 minutes, with the Agent's clock and
// the service's clock moved together, from start to end.
func runSweeps(t *testing.T, a *fakeAgent, collector *Collector, start, end time.Time) {
	t.Helper()
	for tick := start; tick.Before(end); tick = tick.Add(5 * time.Minute) {
		a.now = tick
		a.f.service.now = func() time.Time { return a.now }
		collector.now = func() time.Time { return a.now }
		if err := collector.Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *testFixture) storedCPU() uint64 {
	return f.repository.totals[f.providerID+"/42/"+f.workloadID].CPUCoreSeconds
}

// The billed total follows the Agent's totals: after an outage of 3 h, the
// Control Plane's stored total catches up with the Agent's within one period,
// and the catch-up leaves one rejection row.
func TestBilledTotalCatchesUpAfterAThreeHourOutage(t *testing.T) {
	f := newTestFixture(t)
	leaseAt := f.now.Add(-12 * time.Hour)
	a := newFakeAgent(f, leaseAt)
	a.outageFrom, a.outageTo = f.now.Add(-3*time.Hour), f.now
	lister := &fakeLister{workloads: []RunningWorkload{{WorkloadID: f.workloadID, ProviderID: f.providerID}}}
	collector := NewCollector(lister, a.fetch, f.service, 0)
	runSweeps(t, a, collector, leaseAt.Add(290*time.Second), f.now.Add(3*time.Hour))

	agentTotal := uint64(a.now.Sub(leaseAt) / time.Second)
	if lag := agentTotal - f.storedCPU(); lag > uint64(time.Hour/time.Second) {
		t.Fatalf("billed total is %d s behind the Agent's; want at most one period", lag)
	}
	if got := len(f.repository.rejections); got != 1 {
		t.Fatalf("rejection rows = %d, want 1 for the one catch-up", got)
	}
}

// A workload stopped during an outage still gets its final statement: the
// collector reads its backlog within the sweep.
func TestAStoppedWorkloadCatchesUpToItsFinalStatement(t *testing.T) {
	f := newTestFixture(t)
	leaseAt := f.now.Add(-12 * time.Hour)
	a := newFakeAgent(f, leaseAt)
	a.outageFrom, a.outageTo = f.now.Add(-6*time.Hour), f.now
	lister := &fakeLister{workloads: []RunningWorkload{{WorkloadID: f.workloadID, ProviderID: f.providerID}}}
	collector := NewCollector(lister, a.fetch, f.service, 0)
	runSweeps(t, a, collector, leaseAt.Add(290*time.Second), f.now)

	a.stoppedAt = f.now.Add(-20 * time.Minute)
	lister.stopped, lister.workloads = lister.workloads, nil
	runSweeps(t, a, collector, f.now, f.now.Add(time.Minute))

	if want := uint64(a.stoppedAt.Sub(leaseAt) / time.Second); f.storedCPU() != want {
		t.Fatalf("stored total = %d, want %d, the usage up to the stop", f.storedCPU(), want)
	}
}

// A backlog longer than one round's reads is finished by the following rounds.
func TestALongBacklogIsBoundedPerRoundAndFinishedLater(t *testing.T) {
	f := newTestFixture(t)
	leaseAt := f.now.Add(-60 * time.Hour)
	a := newFakeAgent(f, leaseAt)
	lister := &fakeLister{workloads: []RunningWorkload{{WorkloadID: f.workloadID, ProviderID: f.providerID}}}
	collector := NewCollector(lister, a.fetch, f.service, 0)

	runSweeps(t, a, collector, f.now, f.now.Add(time.Minute))
	if a.reads != maxCatchUpReads {
		t.Fatalf("reads in the first round = %d, want %d", a.reads, maxCatchUpReads)
	}
	runSweeps(t, a, collector, f.now.Add(5*time.Minute), f.now.Add(11*time.Minute))
	if lag := uint64(a.now.Sub(leaseAt)/time.Second) - f.storedCPU(); lag > uint64(time.Hour/time.Second) {
		t.Fatalf("billed total is %d s behind after three rounds", lag)
	}
	if got := len(f.repository.rejections); got != 1 {
		t.Fatalf("rejection rows = %d, want 1", got)
	}
}

// An Agent that keeps answering with the same old period has no backlog that
// advances: it is read twice, then again only after the usual spacing.
func TestABacklogThatDoesNotAdvanceKeepsTheSpacing(t *testing.T) {
	f := newTestFixture(t)
	a := newFakeAgent(f, f.now.Add(-12*time.Hour))
	start := a.cut
	stuck := func(ctx context.Context, providerID, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		a.cut = start
		return a.fetch(ctx, providerID, workloadID)
	}
	lister := &fakeLister{workloads: []RunningWorkload{{WorkloadID: f.workloadID, ProviderID: f.providerID}}}
	collector := NewCollector(lister, stuck, f.service, 0)
	runSweeps(t, a, collector, f.now, f.now.Add(11*time.Minute))
	if a.reads != 2 {
		t.Fatalf("reads = %d, want 2", a.reads)
	}
	if got := len(f.repository.rejections); got != 1 {
		t.Fatalf("rejection rows = %d, want 1", got)
	}
}

// Nor has one whose old period only moves by a second: a backlog advances by
// whole periods.
func TestAPeriodThatOnlyCreepsKeepsTheSpacing(t *testing.T) {
	f := newTestFixture(t)
	a := newFakeAgent(f, f.now.Add(-12*time.Hour))
	start := a.cut
	creeping := func(ctx context.Context, providerID, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		a.cut = start.Add(time.Duration(a.reads) * time.Second)
		return a.fetch(ctx, providerID, workloadID)
	}
	lister := &fakeLister{workloads: []RunningWorkload{{WorkloadID: f.workloadID, ProviderID: f.providerID}}}
	collector := NewCollector(lister, creeping, f.service, 0)
	runSweeps(t, a, collector, f.now, f.now.Add(11*time.Minute))
	if a.reads != 2 {
		t.Fatalf("reads = %d, want 2", a.reads)
	}
}

// An Agent whose clock is wrong has no backlog to hand over: it is read once,
// and again only after the usual spacing.
func TestAWrongClockIsNotReadAgainAtOnce(t *testing.T) {
	for name, behind := range map[string]time.Duration{"slow": 20 * time.Minute, "fast": -20 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			f := newTestFixture(t)
			a := newFakeAgent(f, f.now.Add(-10*time.Minute))
			a.behind = behind
			lister := &fakeLister{workloads: []RunningWorkload{{WorkloadID: f.workloadID, ProviderID: f.providerID}}}
			collector := NewCollector(lister, a.fetch, f.service, 0)
			runSweeps(t, a, collector, f.now, f.now.Add(11*time.Minute))
			if a.reads != 1 {
				t.Fatalf("reads = %d, want 1", a.reads)
			}
		})
	}
}
