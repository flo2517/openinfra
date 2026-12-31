package orchestrator

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// activeLeases serves WaitLeaseActive: a listed lease is active at once, any
// other waits until the look's context ends, as a lease the provider never
// activates does.
type activeLeases struct{ active map[uint64]bool }

func (l activeLeases) EnsureLeaseCreated(context.Context, uint64, [32]byte, [32]byte, uint32) (blockchainbridge.FinalizedLease, error) {
	return blockchainbridge.FinalizedLease{}, nil
}
func (l activeLeases) WaitLeaseActive(ctx context.Context, leaseID uint64, _, _ [32]byte, _ uint32) (blockchainbridge.FinalizedLease, error) {
	if l.active[leaseID] {
		return blockchainbridge.FinalizedLease{}, nil
	}
	<-ctx.Done()
	return blockchainbridge.FinalizedLease{}, ctx.Err()
}
func (l activeLeases) EnsureLeaseCompleted(context.Context, uint64, [32]byte) (blockchainbridge.FinalizedLease, error) {
	return blockchainbridge.FinalizedLease{}, nil
}

// quickDispatcher confirms every deployment at once.
type quickDispatcher struct{}

func (quickDispatcher) DeployAndConfirm(context.Context, agentmanager.RegisteredProvider, *agentv1.DeployRequest) (string, error) {
	return "container", nil
}
func (quickDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	return nil
}

// failingDispatcher reports every deployment as failed, at once.
type failingDispatcher struct{ failed chan string }

func (d failingDispatcher) DeployAndConfirm(_ context.Context, _ agentmanager.RegisteredProvider, request *agentv1.DeployRequest) (string, error) {
	d.failed <- request.WorkloadId
	return "", errors.New("agent refused the deployment")
}
func (failingDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	return nil
}

// slowDispatcher confirms a deployment after delay.
type slowDispatcher struct{ delay time.Duration }

func (d slowDispatcher) DeployAndConfirm(ctx context.Context, _ agentmanager.RegisteredProvider, _ *agentv1.DeployRequest) (string, error) {
	select {
	case <-time.After(d.delay):
		return "container", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
func (slowDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	return nil
}

// renewingStore counts the claim renewals its worker makes.
type renewingStore struct {
	*slotStore
	renewals atomic.Int32
}

func (s *renewingStore) RenewClaim(context.Context, workloadapi.Workload, time.Duration) error {
	s.renewals.Add(1)
	return nil
}

// unrecordedStore cannot record a retry: the database refuses it.
type unrecordedStore struct{ *slotStore }

func (s *unrecordedStore) RetryLater(context.Context, workloadapi.Workload, string, string, time.Duration) error {
	return errors.New("database refused the retry")
}

func defaultProvider(t *testing.T) agentmanager.SchedulableProvider {
	t.Helper()
	provider, _ := slotTestProvider(t)
	return provider
}

func providerNamed(t *testing.T, id string) agentmanager.SchedulableProvider {
	t.Helper()
	provider := defaultProvider(t)
	provider.RegisteredProvider.ProviderID = id
	return provider
}

func deployingOn(id, owner, provider, lease string, definition []byte) workloadapi.Workload {
	item := deployingWorkload(id, owner, definition)
	item.ProviderID = provider
	item.LeaseID = lease
	return item
}

// Leases the provider never activates hold their slot for one look only, so
// other tenants' deployments and stops still get through.
func TestNeverActivatedLeasesDoNotHoldEverySlot(t *testing.T) {
	_, definition := slotTestProvider(t)
	store := &slotStore{stopped: make(chan string, 4)}
	for i := range 6 {
		store.works = append(store.works, deployingOn("stuck-"+string(rune('a'+i)), "tenant-a", "provider", "10"+string(rune('0'+i)), definition))
	}
	store.works = append(store.works, deployingOn("b-1", "tenant-b", "provider", "200", definition))
	store.stops = []workloadapi.Workload{{WorkloadID: "c-stop", OwnerID: "tenant-c", State: "STOPPING"}}

	worker := NewWorker(store, staticDirectory{defaultProvider(t)}, activeLeases{active: map[uint64]bool{200: true}}, quickDispatcher{}, testRanker())
	if err := worker.SetConcurrency(2, 4, 4, 4); err != nil {
		t.Fatal(err)
	}
	worker.interval = 5 * time.Millisecond
	worker.activationBudget = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		worker.Run(ctx)
		close(done)
	}()

	select {
	case id := <-store.stopped:
		if id != "c-stop" {
			t.Fatalf("stopped %q, want c-stop", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stop waited behind leases that never activate")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		store.mu.Lock()
		done := slices.Contains(store.running, "b-1")
		store.mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("tenant-b's deployment never got a slot while leases of tenant-a were not active")
		}
		time.Sleep(5 * time.Millisecond)
	}
	store.mu.Lock()
	retried := len(store.retried)
	var running []string
	running = append(running, store.running...)
	store.mu.Unlock()
	if retried == 0 {
		t.Fatal("the never-activated leases were not retried")
	}
	for _, id := range running {
		if id != "b-1" {
			t.Fatalf("%s reported RUNNING although its lease never became Active", id)
		}
	}
	cancel()
	waitRunDone(t, done)
}

// One provider can hold only its share of the work slots, so a provider whose
// deployments hang cannot fill them all.
func TestOneProviderCannotFillTheWorkSlots(t *testing.T) {
	_, definition := slotTestProvider(t)
	store := &slotStore{stopped: make(chan string, 4)}
	store.works = []workloadapi.Workload{
		deployingOn("x-1", "tenant-1", "provider-x", "1", definition),
		deployingOn("x-2", "tenant-2", "provider-x", "2", definition),
		deployingOn("x-3", "tenant-3", "provider-x", "3", definition),
		deployingOn("y-1", "tenant-4", "provider-y", "4", definition),
	}
	dispatcher := hangingDispatcher{started: make(chan string, 8)}
	directory := staticDirectory{providerNamed(t, "provider-x"), providerNamed(t, "provider-y")}
	worker := NewWorker(store, directory, successfulLeases{}, dispatcher, testRanker())
	if err := worker.SetConcurrency(1, 4, 4, 2); err != nil {
		t.Fatal(err)
	}
	worker.interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		worker.Run(ctx)
		close(done)
	}()

	started := map[string]bool{}
	for range 3 {
		select {
		case id := <-dispatcher.started:
			started[id] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("only %v started; two of provider-x and one of provider-y were due", started)
		}
	}
	if !started["y-1"] {
		t.Fatalf("started %v: provider-y's deployment must start while provider-x holds its share", started)
	}
	select {
	case id := <-dispatcher.started:
		t.Fatalf("%s started: provider-x took a third work slot", id)
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
	waitRunDone(t, done)
}

// A step longer than one claim keeps its claim: the claim is renewed while the
// step runs.
func TestAClaimIsRenewedWhileItsStepRuns(t *testing.T) {
	_, definition := slotTestProvider(t)
	base := &slotStore{stopped: make(chan string, 4)}
	base.works = []workloadapi.Workload{deployingOn("slow-1", "tenant-a", "provider", "7", definition)}
	store := &renewingStore{slotStore: base}
	worker := NewWorker(store, staticDirectory{defaultProvider(t)}, activeLeases{active: map[uint64]bool{7: true}}, slowDispatcher{delay: 300 * time.Millisecond}, testRanker())
	if err := worker.SetConcurrency(1, 2, 2, 2); err != nil {
		t.Fatal(err)
	}
	worker.claimDuration = 60 * time.Millisecond
	worker.interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		worker.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		base.mu.Lock()
		running := slices.Contains(base.running, "slow-1")
		base.mu.Unlock()
		if running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the slow deployment never finished")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := store.renewals.Load(); n < 3 {
		t.Fatalf("the claim was renewed %d times during a step of 300ms with a 60ms claim, want at least 3", n)
	}
	cancel()
	waitRunDone(t, done)
}

// When neither the step's result nor its retry can be recorded, the claim is
// kept until it expires, and is not released for the next tick to take again.
func TestAClaimIsKeptWhenTheOutcomeIsNotRecorded(t *testing.T) {
	_, definition := slotTestProvider(t)
	base := &slotStore{stopped: make(chan string, 4)}
	base.works = []workloadapi.Workload{deployingOn("refused-1", "tenant-a", "provider", "9", definition)}
	store := &unrecordedStore{slotStore: base}
	dispatcher := failingDispatcher{failed: make(chan string, 4)}
	worker := NewWorker(store, staticDirectory{defaultProvider(t)}, successfulLeases{}, dispatcher, testRanker())
	if err := worker.SetConcurrency(1, 2, 2, 2); err != nil {
		t.Fatal(err)
	}
	worker.interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		worker.Run(ctx)
		close(done)
	}()

	select {
	case <-dispatcher.failed:
	case <-time.After(5 * time.Second):
		t.Fatal("the deployment was never attempted")
	}
	time.Sleep(100 * time.Millisecond)
	base.mu.Lock()
	released := slices.Contains(base.released, "refused-1")
	base.mu.Unlock()
	if released {
		t.Fatal("the claim was released although the retry could not be recorded")
	}
	cancel()
	waitRunDone(t, done)
}

// A pool counts owners and providers separately, and caps each.
func TestSlotPoolCapsOwnersAndProvidersSeparately(t *testing.T) {
	pool := newSlotPool(4, 2, 1)
	pool.start("a", "p")
	pool.start("a", "q")
	if got := pool.cappedOwners(); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("capped owners = %v, want [a]", got)
	}
	capped := pool.cappedProviders()
	slices.Sort(capped)
	if !slices.Equal(capped, []string{"p", "q"}) {
		t.Fatalf("capped providers = %v, want [p q]", capped)
	}
	pool.finish("a", "p")
	pool.finish("a", "q")
	if len(pool.cappedOwners()) != 0 || len(pool.cappedProviders()) != 0 {
		t.Fatal("a finished pool still reports caps")
	}
}

// badIDDispatcher confirms a deployment with a container id of an unusual form.
type badIDDispatcher struct{}

func (badIDDispatcher) DeployAndConfirm(context.Context, agentmanager.RegisteredProvider, *agentv1.DeployRequest) (string, error) {
	return "abc\x00def", nil
}
func (badIDDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	return nil
}

// A container id of an unusual form is retried, never recorded as RUNNING.
func TestAContainerIDOfAnUnusualFormIsRetriedNotRecorded(t *testing.T) {
	_, definition := slotTestProvider(t)
	base := &slotStore{stopped: make(chan string, 4)}
	base.works = []workloadapi.Workload{deployingOn("odd-1", "tenant-a", "provider", "5", definition)}
	worker := NewWorker(base, staticDirectory{defaultProvider(t)}, activeLeases{active: map[uint64]bool{5: true}}, badIDDispatcher{}, testRanker())
	if err := worker.SetConcurrency(1, 2, 2, 2); err != nil {
		t.Fatal(err)
	}
	worker.interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		worker.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		base.mu.Lock()
		retried := slices.Contains(base.retried, "odd-1")
		released := slices.Contains(base.released, "odd-1")
		running := len(base.running)
		base.mu.Unlock()
		if retried && released {
			if running != 0 {
				t.Fatalf("a container id of an unusual form was recorded as RUNNING")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the unusual container id was not retried and released (retried=%v released=%v)", retried, released)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	waitRunDone(t, done)
}

// A step past its limit still has its retry recorded, and its claim released.
func TestAStepPastItsLimitIsRecordedAndReleased(t *testing.T) {
	_, definition := slotTestProvider(t)
	base := &slotStore{stopped: make(chan string, 4)}
	base.works = []workloadapi.Workload{deployingOn("long-1", "tenant-a", "provider", "6", definition)}
	worker := NewWorker(base, staticDirectory{defaultProvider(t)}, activeLeases{active: map[uint64]bool{6: true}}, slowDispatcher{delay: 10 * time.Second}, testRanker())
	if err := worker.SetConcurrency(1, 2, 2, 2); err != nil {
		t.Fatal(err)
	}
	worker.stepLimit = 50 * time.Millisecond
	worker.interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		worker.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		base.mu.Lock()
		retried := slices.Contains(base.retried, "long-1")
		released := slices.Contains(base.released, "long-1")
		base.mu.Unlock()
		if retried && released {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a step past its limit was not recorded and released (retried=%v released=%v)", retried, released)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	waitRunDone(t, done)
}

// LeaseIsActive: the lease is Active on chain.
func (activeLeases) LeaseIsActive(context.Context, uint64) (bool, error) { return true, nil }
