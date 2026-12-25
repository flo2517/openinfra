package metering

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"
)

// statement signs a statement of the fixture's lease with these totals,
// received now.
func (f *testFixture) statement(t *testing.T, sequence, cpu, ram uint64) Result {
	t.Helper()
	response := f.signedResponse(sequence, uint64(f.service.now().Unix()))
	response.Summary.CpuCoreSeconds, response.Summary.RamMbSeconds = cpu, ram
	response.Summary.StorageGbSeconds, response.Summary.NetworkEgressMb, response.Summary.NetworkIngressMb = 0, 0, 0
	response.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, response.Summary))
	result, err := f.service.RecordUsage(context.Background(), f.providerID, response)
	if err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	return result
}

// A lease is billed at most its reservation over the time since the workload
// was created, on its totals: what is above is not refused, and is billed once
// the elapsed time covers it.
func TestBillingStaysWithinTheReservationOverTime(t *testing.T) {
	f := newTestFixture(t)
	created := f.now.Add(-1000 * time.Second)
	f.repository.workloads[f.workloadID] = WorkloadRef{ProviderID: f.providerID, LeaseID: 42, CreatedAt: created,
		Reservation: Reservation{CPUMillicores: 500, RAMMB: 10}}
	f.service.WithEpoch(Epoch{Set: true, Start: created})

	// 0.5 core and 10 MB over 1000 s: 500 core-seconds and 10000 MB-seconds.
	first := f.statement(t, 1, 800, 4000)
	if first.Outcome != OutcomeAccepted || first.TotalAmount != 500+4000 {
		t.Fatalf("outcome %s amount %d, want accepted and 4500", first.Outcome, first.TotalAmount)
	}
	// 100 s later the limit in all is 550: the lease gets 50 more, although its
	// totals did not move as much, and RAM is billed for what it added.
	f.service.now = func() time.Time { return f.now.Add(100 * time.Second) }
	second := f.statement(t, 2, 801, 5000)
	if second.Outcome != OutcomeAccepted || second.TotalAmount != 50+1000 {
		t.Fatalf("outcome %s amount %d, want accepted and 1050", second.Outcome, second.TotalAmount)
	}
}

func TestAReservationLimitsEachCounter(t *testing.T) {
	reservation := Reservation{CPUMillicores: 1500, RAMMB: 100, StorageGB: 2}
	got := reservation.Over(10*time.Second + 900*time.Millisecond)
	want := Limit{CPUCoreSeconds: 15, RAMMBSeconds: 1000, StorageGBSeconds: 20}
	if got != want {
		t.Fatalf("limit = %+v, want %+v", got, want)
	}
	reservation.IngressMbps, reservation.EgressMbps = 8, 16
	if got := reservation.Over(10 * time.Second).NetworkMB; got != 30 {
		t.Fatalf("network limit = %d, want 30", got)
	}
	if got := reservation.Over(-time.Minute); got != (Limit{}) {
		t.Fatalf("limit before the workload exists = %+v, want nothing", got)
	}

	totals := Usage{NetworkEgressMB: 25, NetworkIngressMB: 25}
	billable := totals.Billable(Limit{NetworkMB: 30}, Usage{NetworkEgressMB: 20})
	if billable != (Usage{NetworkEgressMB: 5, NetworkIngressMB: 5}) {
		t.Fatalf("billable = %+v, want 5 out and 5 in", billable)
	}
}

// Time a workload did not use stays unused: after 30 days of which only 10 s
// were used, one statement an hour later adds at most that hour.
func TestAStatementAddsAtMostTheTimeSinceTheLastOne(t *testing.T) {
	f := newTestFixture(t)
	created := f.now.Add(-30 * 24 * time.Hour)
	f.repository.workloads[f.workloadID] = WorkloadRef{ProviderID: f.providerID, LeaseID: 42, CreatedAt: created,
		Reservation: Reservation{CPUMillicores: 1000, RAMMB: 1}}
	f.service.WithEpoch(Epoch{Set: true, Start: created})

	f.statement(t, 1, 10, 0)
	f.service.now = func() time.Time { return f.now.Add(time.Hour) }
	later := f.statement(t, 2, 1<<40, 0)
	if later.Outcome != OutcomeAccepted || later.TotalAmount != 3600 {
		t.Fatalf("outcome %s amount %d, want accepted and 3600", later.Outcome, later.TotalAmount)
	}
}

// The bound counts from the start of the run to its end.
func TestBillingCountsFromTheStartToTheStop(t *testing.T) {
	f := newTestFixture(t)
	f.repository.workloads[f.workloadID] = WorkloadRef{ProviderID: f.providerID, LeaseID: 42, CreatedAt: f.now.Add(-time.Hour),
		RunningSince: f.now.Add(-600 * time.Second), LeftRunningAt: f.now.Add(-100 * time.Second),
		Reservation: Reservation{CPUMillicores: 1000}}
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})

	if result := f.statement(t, 1, 1<<40, 0); result.TotalAmount != 500 {
		t.Fatalf("amount %d, want 500, one core from the start to the stop", result.TotalAmount)
	}
	f.service.now = func() time.Time { return f.now.Add(time.Hour) }
	if result := f.statement(t, 2, 1<<41, 0); result.TotalAmount != 0 {
		t.Fatalf("amount %d after the stop, want nothing", result.TotalAmount)
	}
}

// Network without reserved bandwidth is measured and not billed, also when the
// owner prices network.
func TestUnreservedNetworkIsNotBilled(t *testing.T) {
	f := newTestFixture(t)
	f.repository.workloads[f.workloadID] = WorkloadRef{ProviderID: f.providerID, LeaseID: 42, CreatedAt: f.now.Add(-time.Hour),
		Reservation: Reservation{CPUMillicores: 1000, RAMMB: 100, StorageGB: 100}}
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour), NetworkCharges: true})

	result, err := f.service.RecordUsage(context.Background(), f.providerID, f.signedResponse(1, uint64(f.now.Unix())))
	if err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	// 10 CPU, 20 RAM and 30 storage units; the 10 MB of network are left out.
	if result.TotalAmount != 60 {
		t.Fatalf("amount %d, want 60", result.TotalAmount)
	}
}
