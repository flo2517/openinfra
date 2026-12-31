package metering

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// fakeLister serves a fixed set: RUNNING workloads sorted by id, page by page,
// and a fixed stopped list.
type fakeLister struct {
	workloads []RunningWorkload
	stopped   []RunningWorkload
	err       error
	afters    []string
}

func (f *fakeLister) CountFinalStatementWindows(context.Context, time.Duration) error { return f.err }

func (f *fakeLister) ListRunningWorkloads(_ context.Context, after string, limit int) ([]RunningWorkload, error) {
	f.afters = append(f.afters, after)
	if f.err != nil {
		return nil, f.err
	}
	var page []RunningWorkload
	for _, w := range f.workloads {
		if w.WorkloadID > after && len(page) < limit {
			page = append(page, w)
		}
	}
	return page, nil
}

func (f *fakeLister) LookupWorkloads(_ context.Context, ids []string) ([]RunningWorkload, error) {
	var found []RunningWorkload
	for _, id := range ids {
		for _, w := range f.workloads {
			if w.WorkloadID == id {
				found = append(found, w)
			}
		}
		for _, w := range f.stopped {
			if w.WorkloadID == id {
				found = append(found, w)
			}
		}
	}
	return found, nil
}

func (f *fakeLister) ListFinalStatementWorkloads(_ context.Context, after string, limit int) ([]RunningWorkload, error) {
	if f.err != nil {
		return nil, f.err
	}
	var page []RunningWorkload
	for _, w := range f.stopped {
		if w.WorkloadID > after && len(page) < limit {
			page = append(page, w)
		}
	}
	return page, nil
}

// recorder notes the order of fetches, safely across providers.
type recorder struct {
	mu    sync.Mutex
	reads []string
}

func (r *recorder) note(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads = append(r.reads, id)
}

func (r *recorder) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.reads...)
}

func okResponse() (*agentv1.GetUsageSummaryResponse, error) {
	return &agentv1.GetUsageSummaryResponse{}, nil
}

// A failed fetch for one workload must not stop the sweep.
func TestSweepContinuesPastFailedFetch(t *testing.T) {
	lister := &fakeLister{workloads: []RunningWorkload{
		{WorkloadID: "w-1", ProviderID: "p-1"},
		{WorkloadID: "w-2", ProviderID: "p-2"},
	}}
	rec := &recorder{}
	fetch := func(_ context.Context, _, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		rec.note(workloadID)
		if workloadID == "w-1" {
			return nil, errors.New("agent unreachable")
		}
		return okResponse()
	}
	collector := NewCollector(lister, fetch, NewService(newMemoryRepository()), 0)
	if err := collector.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep returned error: %v", err)
	}
	got := rec.list()
	sort.Strings(got)
	if len(got) != 2 || got[0] != "w-1" || got[1] != "w-2" {
		t.Fatalf("fetched %v, want both workloads", got)
	}
}

// Across successive sweeps the cursor reaches every RUNNING workload, and wraps
// back to the first page after a short one.
func TestCursorCoversEveryWorkloadAndWraps(t *testing.T) {
	var workloads []RunningWorkload
	for i := 0; i < collectorBatch+3; i++ {
		workloads = append(workloads, RunningWorkload{WorkloadID: fmtID(i), ProviderID: "p-1"})
	}
	lister := &fakeLister{workloads: workloads}
	rec := &recorder{}
	fetch := func(_ context.Context, _, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		rec.note(workloadID)
		return okResponse()
	}
	collector := NewCollector(lister, fetch, NewService(newMemoryRepository()), 0)
	for i := 0; i < 3; i++ {
		if err := collector.Sweep(context.Background()); err != nil {
			t.Fatalf("sweep %d: %v", i, err)
		}
	}
	seen := map[string]bool{}
	for _, id := range rec.list() {
		seen[id] = true
	}
	if len(seen) != len(workloads) {
		t.Fatalf("reached %d of %d workloads over two sweeps", len(seen), len(workloads))
	}
	want := []string{"", fmtID(collectorBatch - 1), ""}
	if len(lister.afters) != len(want) || lister.afters[0] != want[0] || lister.afters[1] != want[1] || lister.afters[2] != want[2] {
		t.Fatalf("cursor sequence %q, want %q", lister.afters, want)
	}
}

// A provider whose read times out is skipped for the rest of the round, and
// its unreached workloads are retried first next round. Other providers are
// still read.
func TestTimedOutProviderIsSkippedForTheRound(t *testing.T) {
	lister := &fakeLister{workloads: []RunningWorkload{
		{WorkloadID: "a-1", ProviderID: "p-slow"},
		{WorkloadID: "a-2", ProviderID: "p-slow"},
		{WorkloadID: "a-3", ProviderID: "p-slow"},
		{WorkloadID: "b-1", ProviderID: "p-ok"},
	}}
	rec := &recorder{}
	fetch := func(ctx context.Context, providerID, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		rec.note(workloadID)
		if providerID == "p-slow" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return okResponse()
	}
	collector := NewCollector(lister, fetch, NewService(newMemoryRepository()), 0)
	collector.fetchTimeout = 20 * time.Millisecond
	if err := collector.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	reads := rec.list()
	slowReads, okRead := 0, false
	for _, id := range reads {
		if id == "b-1" {
			okRead = true
		}
		if id[0] == 'a' {
			slowReads++
		}
	}
	if slowReads != 1 || !okRead {
		t.Fatalf("reads %v: slow provider read %d times (want 1), healthy read %t", reads, slowReads, okRead)
	}
	// The timed-out read and the two behind it all wait for the next round.
	if len(collector.pending) != 3 {
		t.Fatalf("pending = %d, want the timed-out workload and the two behind it", len(collector.pending))
	}
}

// MU2: a provider that answers slowly, under the read limit, runs out its share
// of the round, and the rest of its workloads wait. A healthy provider is not
// held by it.
func TestSlowProviderRunsOutItsShareWithoutHoldingOthers(t *testing.T) {
	var workloads []RunningWorkload
	for i := 0; i < 10; i++ {
		workloads = append(workloads, RunningWorkload{WorkloadID: "s-" + fmtID(i), ProviderID: "p-slow"})
	}
	workloads = append(workloads,
		RunningWorkload{WorkloadID: "h-1", ProviderID: "p-ok"},
		RunningWorkload{WorkloadID: "h-2", ProviderID: "p-ok"},
	)
	lister := &fakeLister{workloads: workloads}
	rec := &recorder{}
	fetch := func(_ context.Context, providerID, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		rec.note(workloadID)
		if providerID == "p-slow" {
			time.Sleep(30 * time.Millisecond)
		}
		return okResponse()
	}
	collector := NewCollector(lister, fetch, NewService(newMemoryRepository()), 0)
	collector.providerShare = 100 * time.Millisecond
	collector.fetchTimeout = time.Second
	if err := collector.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	reads := rec.list()
	healthy, slow := 0, 0
	for _, id := range reads {
		if id[0] == 'h' {
			healthy++
		} else {
			slow++
		}
	}
	if healthy != 2 {
		t.Fatalf("healthy provider read %d of 2 workloads", healthy)
	}
	if slow >= 10 {
		t.Fatalf("slow provider read all %d workloads inside one share", slow)
	}
	if len(collector.pending) == 0 {
		t.Fatalf("the slow provider's unreached workloads must wait for the next round")
	}
}

// MU6: stopped workloads are read before the RUNNING batch, so a long running
// page cannot push a stopped workload past its grace window.
func TestStoppedWorkloadsAreReadBeforeRunning(t *testing.T) {
	lister := &fakeLister{
		workloads: []RunningWorkload{{WorkloadID: "r-1", ProviderID: "p-1"}},
		stopped:   []RunningWorkload{{WorkloadID: "s-1", ProviderID: "p-1"}},
	}
	rec := &recorder{}
	fetch := func(_ context.Context, _, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		rec.note(workloadID)
		return okResponse()
	}
	collector := NewCollector(lister, fetch, NewService(newMemoryRepository()), 0)
	if err := collector.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	reads := rec.list()
	if len(reads) != 2 || reads[0] != "s-1" || reads[1] != "r-1" {
		t.Fatalf("reads %v, want the stopped workload first", reads)
	}
}

// MU4: a RUNNING workload is read once per spacing, not on every sweep.
func TestRunningWorkloadIsReadOncePerSpacing(t *testing.T) {
	lister := &fakeLister{workloads: []RunningWorkload{{WorkloadID: "r-1", ProviderID: "p-1"}}}
	rec := &recorder{}
	fetch := func(_ context.Context, _, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		rec.note(workloadID)
		return okResponse()
	}
	collector := NewCollector(lister, fetch, NewService(newMemoryRepository()), 0)
	clock := time.Unix(1_700_000_000, 0)
	collector.now = func() time.Time { return clock }
	for i := 0; i < 2; i++ {
		if err := collector.Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(rec.list()); n != 1 {
		t.Fatalf("read %d times within one spacing, want 1", n)
	}
	clock = clock.Add(collectorReadSpacing)
	if err := collector.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(rec.list()); n != 2 {
		t.Fatalf("read %d times after one spacing, want 2", n)
	}
}

func TestSweepReturnsListerError(t *testing.T) {
	want := errors.New("database down")
	collector := NewCollector(&fakeLister{err: want}, func(context.Context, string, string) (*agentv1.GetUsageSummaryResponse, error) {
		t.Fatal("fetch must not run when listing fails")
		return nil, nil
	}, NewService(newMemoryRepository()), 0)
	if err := collector.Sweep(context.Background()); !errors.Is(err, want) {
		t.Fatalf("Sweep error = %v, want %v", err, want)
	}
}

func TestNewCollectorDefaultsInterval(t *testing.T) {
	collector := NewCollector(&fakeLister{}, nil, nil, -1)
	if collector.interval != DefaultCollectorInterval {
		t.Fatalf("interval = %s, want %s", collector.interval, DefaultCollectorInterval)
	}
}

func fmtID(i int) string {
	const digits = "0123456789"
	id := []byte("w-00000")
	for p := len(id) - 1; p >= 2 && i > 0; p-- {
		id[p] = digits[i%10]
		i /= 10
	}
	return string(id)
}

// MU9: a retry is asked of the provider the fresh lists name. A retry that no
// list names any more is dropped, so it is never asked of a stale provider.
func TestRetryIsAskedOfTheProviderTheListsNameNow(t *testing.T) {
	collector := NewCollector(&fakeLister{}, nil, NewService(newMemoryRepository()), 0)
	collector.pending["moved"] = RunningWorkload{WorkloadID: "moved", ProviderID: "old"}
	collector.pending["gone"] = RunningWorkload{WorkloadID: "gone", ProviderID: "old"}

	work := collector.takeWork(nil, []RunningWorkload{{WorkloadID: "moved", ProviderID: "new"}}, nil)

	if len(work) != 1 || work[0].WorkloadID != "moved" || work[0].ProviderID != "new" {
		t.Fatalf("work = %+v, want the retried workload with its current provider", work)
	}
	if len(collector.pending) != 0 {
		t.Fatalf("pending = %d, want every retry consumed", len(collector.pending))
	}
}

// MU10: a retry the page no longer holds is looked up by id and still asked,
// so a page that moves on does not drop it.
func TestRetryOutsideThePageIsStillAsked(t *testing.T) {
	lister := &fakeLister{workloads: []RunningWorkload{{WorkloadID: "late", ProviderID: "p-1"}}}
	rec := &recorder{}
	fetch := func(_ context.Context, _, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		rec.note(workloadID)
		return okResponse()
	}
	collector := NewCollector(lister, fetch, NewService(newMemoryRepository()), 0)
	// The page now starts after "late", so the running list cannot hold it.
	collector.cursor = "zzz"
	collector.pending["late"] = RunningWorkload{WorkloadID: "late", ProviderID: "p-1"}
	if err := collector.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	reads := rec.list()
	if len(reads) != 1 || reads[0] != "late" {
		t.Fatalf("reads %v, want the retry asked once", reads)
	}
}
