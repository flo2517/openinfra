package metering

import (
	"context"
	"crypto/ed25519"
	"reflect"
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
		Runs:        []Run{{From: f.now.Add(-600 * time.Second), To: f.now.Add(-100 * time.Second)}},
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

// A stop the customer asked for ends the billed time shortly after, however
// late the stop is recorded.
func TestBillingEndsShortlyAfterTheStopRequest(t *testing.T) {
	f := newTestFixture(t)
	f.repository.workloads[f.workloadID] = WorkloadRef{ProviderID: f.providerID, LeaseID: 42, CreatedAt: f.now.Add(-time.Hour),
		Runs: []Run{{From: f.now.Add(-600 * time.Second)}}, StopRequestedAt: f.now.Add(-400 * time.Second),
		Reservation: Reservation{CPUMillicores: 1000}}
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})

	if result := f.statement(t, 1, 1<<40, 0); result.TotalAmount != 260 {
		t.Fatalf("amount %d, want 260: the 200 s before the request and one minute", result.TotalAmount)
	}
}

// Time between two runs is not billed, whatever the totals claim.
func TestTimeBetweenRunsIsNotBilled(t *testing.T) {
	f := newTestFixture(t)
	created := f.now.Add(-10 * 24 * time.Hour)
	f.repository.workloads[f.workloadID] = WorkloadRef{ProviderID: f.providerID, LeaseID: 42, CreatedAt: created,
		Runs: []Run{
			{From: created, To: created.Add(100 * time.Second)},
			{From: f.now.Add(-50 * time.Second)},
		},
		Reservation: Reservation{CPUMillicores: 1000}}
	f.service.WithEpoch(Epoch{Set: true, Start: created})

	if result := f.statement(t, 1, 1<<40, 0); result.TotalAmount != 150 {
		t.Fatalf("amount %d, want 150, the two runs", result.TotalAmount)
	}
}

func TestRunsFollowTheLifecycleEntries(t *testing.T) {
	created := time.Unix(1_700_000_000, 0).UTC()
	at := func(seconds int) time.Time { return created.Add(time.Duration(seconds) * time.Second) }
	entries := func(list ...any) []lifecycleEntry {
		var out []lifecycleEntry
		for i := 0; i < len(list); i += 2 {
			out = append(out, lifecycleEntry{eventType: list[i].(string), at: at(list[i+1].(int))})
		}
		return out
	}
	for name, test := range map[string]struct {
		entries []lifecycleEntry
		state   string
		want    []Run
	}{
		"nothing recorded, running":         {nil, "RUNNING", []Run{{From: created}}},
		"nothing recorded, stopped":         {nil, "STOPPED", []Run{{From: created, To: at(900)}}},
		"failed before it ran":              {entries("SCHEDULING", 5, "DEPLOYING", 10, "FAILED", 20), "FAILED", []Run{{From: at(10), To: at(20)}}},
		"failed after waiting in the queue": {entries("SCHEDULING", 5, "FAILED", 20), "FAILED", []Run{}},
		"stopped before a provider":         {entries("SCHEDULING", 5, "STOPPED", 20), "STOPPED", []Run{}},
		"waiting for its lease":             {entries("SCHEDULING", 5), "LEASED", []Run{}},
		"waiting, nothing recorded":         {nil, "LEASE_PENDING", []Run{}},
		"up, its lease not yet seen active": {entries("SCHEDULING", 5, "DEPLOYING", 10), "DEPLOYING", []Run{{From: at(10)}}},
		"deployed again after a failure": {entries("DEPLOYING", 10, "FAILED", 20, "DEPLOYING", 500), "DEPLOYING",
			[]Run{{From: at(500)}}},
		"the log came on late": {entries("STOPPED", 20), "STOPPED", []Run{{From: created, To: at(20)}}},
		"the log went off":     {entries("SCHEDULING", 5), "STOPPED", []Run{{From: created, To: at(900)}}},
		"opens at the last deploy": {entries("DEPLOYING", 10, "DEPLOYING", 30, "RUNNING", 500), "RUNNING",
			[]Run{{From: at(30)}}},
		"two runs": {entries("DEPLOYING", 10, "RUNNING", 20, "FAILED", 30, "RUNNING", 700, "STOPPED", 800), "STOPPED",
			[]Run{{From: at(10), To: at(30)}, {From: at(700), To: at(800)}}},
		"stopped with no entry for it": {entries("RUNNING", 20), "STOPPED", []Run{{From: at(20), To: at(900)}}},
		"running again with no entry for it": {entries("RUNNING", 20, "FAILED", 30), "RUNNING",
			[]Run{{From: at(20), To: at(30)}, {From: at(30)}}},
	} {
		if got := runsFrom(test.entries, created, test.state, at(900)); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: runs = %v, want %v", name, got, test.want)
		}
	}
}
