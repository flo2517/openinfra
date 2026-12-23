package metering

import (
	"context"
	"errors"
	"testing"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

type fakeLister struct {
	workloads []RunningWorkload
	err       error
	limit     int
}

func (f *fakeLister) ListRunningWorkloads(_ context.Context, limit int) ([]RunningWorkload, error) {
	f.limit = limit
	return f.workloads, f.err
}

// A failed fetch for one workload must not stop the sweep: the next workload
// is still fetched and handed to RecordUsage.
func TestSweepContinuesPastFailedFetch(t *testing.T) {
	lister := &fakeLister{workloads: []RunningWorkload{
		{WorkloadID: "w-1", ProviderID: "p-1"},
		{WorkloadID: "w-2", ProviderID: "p-2"},
	}}
	var fetched []string
	fetch := func(_ context.Context, providerID, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
		fetched = append(fetched, providerID+"/"+workloadID)
		if workloadID == "w-1" {
			return nil, errors.New("agent unreachable")
		}
		return &agentv1.GetUsageSummaryResponse{}, nil
	}
	service := NewService(newMemoryRepository())
	collector := NewCollector(lister, fetch, service, 0)
	if err := collector.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep returned error: %v", err)
	}
	if len(fetched) != 2 || fetched[0] != "p-1/w-1" || fetched[1] != "p-2/w-2" {
		t.Fatalf("fetched %v, want both workloads in order", fetched)
	}
	if lister.limit != collectorBatch {
		t.Fatalf("lister limit = %d, want %d", lister.limit, collectorBatch)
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
