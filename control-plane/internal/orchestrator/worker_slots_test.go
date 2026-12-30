package orchestrator

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/workloadapi"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/protobuf/proto"
)

// slotStore serves scoped claims from two queues and records what was claimed
// and released. Everything else comes from recordingStore.
type slotStore struct {
	recordingStore
	mu       sync.Mutex
	stops    []workloadapi.Workload
	works    []workloadapi.Workload
	claimed  []string
	released []string
	scopes   []workloadapi.ClaimScope
	retried  []string
	running  []string
	stopped  chan string
}

func (s *slotStore) ClaimWork(_ context.Context, workerID string, _ time.Duration, scope workloadapi.ClaimScope) (workloadapi.Workload, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scopes = append(s.scopes, scope)
	queue := &s.works
	if scope.StopsOnly {
		queue = &s.stops
	}
	for i, item := range *queue {
		if slices.Contains(scope.ExcludeOwners, item.OwnerID) || (item.ProviderID != "" && slices.Contains(scope.ExcludeProviders, item.ProviderID)) {
			continue
		}
		*queue = append((*queue)[:i:i], (*queue)[i+1:]...)
		item.WorkerID = workerID
		s.claimed = append(s.claimed, item.WorkloadID)
		return item, nil
	}
	return workloadapi.Workload{}, workloadapi.ErrNotFound
}

// MarkRunning is overridden for the same reason as RetryLater.
func (s *slotStore) MarkRunning(_ context.Context, item workloadapi.Workload, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running = append(s.running, item.WorkloadID)
	return nil
}

// RetryLater is overridden because hanging deployments end with a retry on
// every goroutine at once; the shared recordingStore fields are not locked.
func (s *slotStore) RetryLater(_ context.Context, item workloadapi.Workload, _, _ string, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retried = append(s.retried, item.WorkloadID)
	return nil
}

func (s *slotStore) ReleaseClaim(_ context.Context, item workloadapi.Workload) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.released = append(s.released, item.WorkloadID)
	return nil
}

func (s *slotStore) MarkStoppedWithoutLease(_ context.Context, item workloadapi.Workload) error {
	s.stopped <- item.WorkloadID
	return nil
}

// hangingDispatcher holds every deployment until its context ends, the way an
// Agent that never answers would.
type hangingDispatcher struct{ started chan string }

func (d hangingDispatcher) DeployAndConfirm(ctx context.Context, _ agentmanager.RegisteredProvider, request *agentv1.DeployRequest) (string, error) {
	d.started <- request.WorkloadId
	<-ctx.Done()
	return "", ctx.Err()
}

func (hangingDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	return nil
}

func slotTestProvider(t *testing.T) (agentmanager.SchedulableProvider, []byte) {
	t.Helper()
	definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{
		DurationSeconds: 60,
		Requirements:    &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256},
	})
	if err != nil {
		t.Fatal(err)
	}
	provider := agentmanager.SchedulableProvider{
		RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)},
		Capabilities:       &sharedv1.ResourceCapability{CpuAvailable: 2, RamAvailableMb: 1024},
	}
	return provider, definition
}

func deployingWorkload(id, owner string, definition []byte) workloadapi.Workload {
	return workloadapi.Workload{WorkloadID: id, OwnerID: owner, State: "DEPLOYING", Definition: definition, Image: "image@sha256:digest", ProviderID: "provider", LeaseID: "42", Version: 7}
}

func startSlotWorker(t *testing.T, store *slotStore, dispatcher hangingDispatcher, provider agentmanager.SchedulableProvider, stops, work, perOwner int) (context.CancelFunc, chan struct{}) {
	t.Helper()
	worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, dispatcher, testRanker())
	if err := worker.SetConcurrency(stops, work, perOwner, work); err != nil {
		t.Fatal(err)
	}
	worker.interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		worker.Run(ctx)
		close(done)
	}()
	return cancel, done
}

// A stop is not held up by deployments that never finish: with every work slot
// busy, the stop still gets a reserved slot and finishes.
func TestAStopFinishesWhileEveryWorkSlotIsBusy(t *testing.T) {
	provider, definition := slotTestProvider(t)
	store := &slotStore{stopped: make(chan string, 4)}
	dispatcher := hangingDispatcher{started: make(chan string, 8)}
	store.works = []workloadapi.Workload{deployingWorkload("hang-1", "tenant-a", definition), deployingWorkload("hang-2", "tenant-a", definition)}
	store.stops = []workloadapi.Workload{{WorkloadID: "stop-me", OwnerID: "tenant-b", State: "STOPPING"}}

	cancel, done := startSlotWorker(t, store, dispatcher, provider, 1, 2, 2)
	for range 2 {
		select {
		case <-dispatcher.started:
		case <-time.After(5 * time.Second):
			t.Fatal("the deployments did not start")
		}
	}
	select {
	case id := <-store.stopped:
		if id != "stop-me" {
			t.Fatalf("stopped %q, want stop-me", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stop waited behind deployments that are still running")
	}
	cancel()
	waitRunDone(t, done)
}

// One owner cannot take every work slot: with one slot per owner, the second
// owner's deployment starts while the first owner's others wait.
func TestOneOwnerCannotTakeEveryWorkSlot(t *testing.T) {
	provider, definition := slotTestProvider(t)
	store := &slotStore{stopped: make(chan string, 4)}
	dispatcher := hangingDispatcher{started: make(chan string, 8)}
	store.works = []workloadapi.Workload{
		deployingWorkload("a-1", "tenant-a", definition),
		deployingWorkload("a-2", "tenant-a", definition),
		deployingWorkload("a-3", "tenant-a", definition),
		deployingWorkload("b-1", "tenant-b", definition),
	}

	cancel, done := startSlotWorker(t, store, dispatcher, provider, 1, 3, 1)
	started := map[string]bool{}
	for range 2 {
		select {
		case id := <-dispatcher.started:
			started[id] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("only %v started; tenant-b's deployment must start while tenant-a holds its one slot", started)
		}
	}
	if !started["a-1"] || !started["b-1"] {
		t.Fatalf("started %v, want a-1 and b-1", started)
	}
	select {
	case id := <-dispatcher.started:
		t.Fatalf("%s started: tenant-a took a second slot", id)
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
	waitRunDone(t, done)
}

// Shutdown leaves nothing claimed: every claim taken before the worker stopped
// is released, including the ones whose deployments were still hanging.
func TestShutdownReleasesEveryClaim(t *testing.T) {
	provider, definition := slotTestProvider(t)
	store := &slotStore{stopped: make(chan string, 4)}
	dispatcher := hangingDispatcher{started: make(chan string, 8)}
	store.works = []workloadapi.Workload{deployingWorkload("hang-1", "tenant-a", definition), deployingWorkload("hang-2", "tenant-b", definition)}
	store.stops = []workloadapi.Workload{{WorkloadID: "stop-1", OwnerID: "tenant-c", State: "STOPPING"}}

	cancel, done := startSlotWorker(t, store, dispatcher, provider, 1, 2, 2)
	for range 2 {
		select {
		case <-dispatcher.started:
		case <-time.After(5 * time.Second):
			t.Fatal("the deployments did not start")
		}
	}
	cancel()
	waitRunDone(t, done)

	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.claimed) != 3 {
		t.Fatalf("claimed %v, want three claims", store.claimed)
	}
	claimed := slices.Clone(store.claimed)
	released := slices.Clone(store.released)
	slices.Sort(claimed)
	slices.Sort(released)
	if !slices.Equal(claimed, released) {
		t.Fatalf("claimed %v but released %v: a claim was left behind", claimed, released)
	}
}

func waitRunDone(t *testing.T, done chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after shutdown")
	}
}
