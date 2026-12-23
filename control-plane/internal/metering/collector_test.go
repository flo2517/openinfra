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

// fakeLister serves a fixed, workload_id-sorted set, page by page.
type fakeLister struct {
	workloads []RunningWorkload
	err       error
	afters    []string
}

func (f *fakeLister) ListCollectableWorkloads(_ context.Context, after string, limit int) ([]RunningWorkload, error) {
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

func okFetch(_ context.Context, _, _ string) (*agentv1.GetUsageSummaryResponse, error) {
	return &agentv1.GetUsageSummaryResponse{}, nil
}

// A failed fetch for one workload must not stop the sweep.
func TestSweepContinuesPastFailedFetch(t *testing.T) {
	lister := &fakeLister{workloads: []RunningWorkload{
		{WorkloadID: "w-1", ProviderID: "p-1"},
		{WorkloadID: "w-2", ProviderID: "p-2"},
	}}
	var mu sync.Mutex
	var fetched []string
	fetch := func(_ context.Context, providerID, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		mu.Lock()
		fetched = append(fetched, workloadID)
		mu.Unlock()
		if workloadID == "w-1" {
			return nil, errors.New("agent unreachable")
		}
		return &agentv1.GetUsageSummaryResponse{}, nil
	}
	collector := NewCollector(lister, fetch, NewService(newMemoryRepository()), 0)
	if err := collector.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep returned error: %v", err)
	}
	sort.Strings(fetched)
	if len(fetched) != 2 || fetched[0] != "w-1" || fetched[1] != "w-2" {
		t.Fatalf("fetched %v, want both workloads", fetched)
	}
}

// MU1: with more workloads than one batch, successive sweeps reach all of
// them, and the cursor wraps back to the first page.
func TestCursorCoversEveryWorkloadAndWraps(t *testing.T) {
	var workloads []RunningWorkload
	for i := 0; i < collectorBatch+3; i++ {
		workloads = append(workloads, RunningWorkload{WorkloadID: fmtID(i), ProviderID: "p-1"})
	}
	lister := &fakeLister{workloads: workloads}
	var mu sync.Mutex
	seen := map[string]bool{}
	fetch := func(_ context.Context, _, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		mu.Lock()
		seen[workloadID] = true
		mu.Unlock()
		return &agentv1.GetUsageSummaryResponse{}, nil
	}
	collector := NewCollector(lister, fetch, NewService(newMemoryRepository()), 0)
	for i := 0; i < 3; i++ {
		if err := collector.Sweep(context.Background()); err != nil {
			t.Fatalf("sweep %d: %v", i, err)
		}
	}
	if len(seen) != len(workloads) {
		t.Fatalf("reached %d of %d workloads over the first two sweeps", len(seen), len(workloads))
	}
	want := []string{"", fmtID(collectorBatch - 1), ""}
	if len(lister.afters) != len(want) || lister.afters[0] != want[0] || lister.afters[1] != want[1] || lister.afters[2] != want[2] {
		t.Fatalf("cursor sequence %q, want %q (first page, the tail after a full page, then wrap)", lister.afters, want)
	}
}

// MU2: a provider whose read times out is skipped for the rest of the sweep,
// while other providers are still read.
func TestTimedOutProviderIsSkippedForTheSweep(t *testing.T) {
	lister := &fakeLister{workloads: []RunningWorkload{
		{WorkloadID: "a-1", ProviderID: "p-slow"},
		{WorkloadID: "a-2", ProviderID: "p-slow"},
		{WorkloadID: "a-3", ProviderID: "p-slow"},
		{WorkloadID: "b-1", ProviderID: "p-ok"},
	}}
	var mu sync.Mutex
	var fetched []string
	fetch := func(ctx context.Context, providerID, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		if providerID == "p-slow" {
			mu.Lock()
			fetched = append(fetched, workloadID)
			mu.Unlock()
			<-ctx.Done()
			return nil, ctx.Err()
		}
		mu.Lock()
		fetched = append(fetched, workloadID)
		mu.Unlock()
		return &agentv1.GetUsageSummaryResponse{}, nil
	}
	collector := NewCollector(lister, fetch, NewService(newMemoryRepository()), 0)
	collector.fetchTimeout = 20 * time.Millisecond
	if err := collector.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	slowReads := 0
	okRead := false
	for _, id := range fetched {
		if id == "b-1" {
			okRead = true
		}
		if id[0] == 'a' {
			slowReads++
		}
	}
	if slowReads != 1 {
		t.Fatalf("slow provider was read %d times, want 1 (then skipped)", slowReads)
	}
	if !okRead {
		t.Fatalf("healthy provider was not read")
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
