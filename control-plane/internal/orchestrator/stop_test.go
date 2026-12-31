package orchestrator

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/protobuf/proto"
)

func TestStoppingWithoutALeaseIsStoppedWithoutTouchingAgentOrChain(t *testing.T) {
	store := &recordingStore{item: workloadapi.Workload{WorkloadID: "workload", State: "STOPPING", Version: 5}}
	// Nil directory, leases and dispatcher: any call to them would panic.
	worker := NewWorker(store, nil, nil, nil, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.action != "mark-stopped-without-lease" {
		t.Fatalf("action = %q, want mark-stopped-without-lease", store.action)
	}
	if store.mutated.Version != 5 || store.mutated.WorkerID != worker.workerID {
		t.Fatalf("claim identity not propagated: %+v", store.mutated)
	}
}

// Rows the worker cannot act on consume the retry budget and end FAILED,
// instead of returning a bare error and being claimed again indefinitely.
func TestUnreadableRowsGoThroughTheBoundedRetryPolicy(t *testing.T) {
	definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{DurationSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
	invalid := []byte("invalid")
	rows := []struct {
		name string
		item workloadapi.Workload
	}{
		{"lease pending with a bad lease id", workloadapi.Workload{State: "LEASE_PENDING", LeaseID: "x", Definition: definition}},
		{"lease pending with a bad definition", workloadapi.Workload{State: "LEASE_PENDING", LeaseID: "42", Definition: invalid}},
		{"leased with a bad lease id", workloadapi.Workload{State: "LEASED", LeaseID: "x", Definition: definition}},
		{"deploying with a bad definition", workloadapi.Workload{State: "DEPLOYING", LeaseID: "42", Definition: invalid}},
	}
	attempts := []struct {
		name, action string
		count        int
	}{{"below the cap", "retry", 0}, {"at the cap", "mark-failed", 9}}
	for _, row := range rows {
		for _, attempt := range attempts {
			t.Run(row.name+" "+attempt.name, func(t *testing.T) {
				item := row.item
				item.WorkloadID, item.ProviderID, item.AttemptCount = "workload", "provider", attempt.count
				store := &recordingStore{item: item}
				worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, successfulDispatcher{}, testRanker())
				if err := worker.processOne(context.Background()); err == nil {
					t.Fatal("expected the cause to be reported")
				}
				if store.action != attempt.action {
					t.Fatalf("action = %q, want %q", store.action, attempt.action)
				}
			})
		}
	}
}

type failingCompletion struct{ successfulLeases }

func (failingCompletion) EnsureLeaseCompleted(context.Context, uint64, [32]byte) (blockchainbridge.FinalizedLease, error) {
	return blockchainbridge.FinalizedLease{}, errors.New("lease is not active")
}

// A stop that holds a lease is never reported STOPPED until the provider and
// the chain confirm it. Past the retry cap it keeps retrying, never FAILED.
func TestStoppingWithALeaseThatCannotBeConfirmedIsNotReportedStopped(t *testing.T) {
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052"}}
	cases := []struct {
		name      string
		directory staticDirectory
		leases    LeaseRegistrar
	}{
		{"provider no longer available", staticDirectory{}, successfulLeases{}},
		{"lease completion fails", staticDirectory{provider}, failingCompletion{}},
	}
	for _, test := range cases {
		for count, action := range map[int]string{0: "retry", 9: "retry", 500: "retry"} {
			store := &recordingStore{item: workloadapi.Workload{WorkloadID: "workload", State: "STOPPING", ProviderID: "provider", LeaseID: "4294967301", AttemptCount: count}}
			worker := NewWorker(store, test.directory, test.leases, successfulDispatcher{}, testRanker())
			if err := worker.processOne(context.Background()); err == nil {
				t.Fatalf("%s: expected an error", test.name)
			}
			if store.action != action {
				t.Fatalf("%s after %d attempts: action = %q, want %q", test.name, count, store.action, action)
			}
		}
	}
}

type rejectingAssignStore struct{ recordingStore }

func (*rejectingAssignStore) AssignOnChainLease(context.Context, workloadapi.Workload, string, uint64, [32]byte) error {
	return errors.New("provider is not registered in the store")
}

func TestAnOnChainDecisionThatCannotBeStoredIsRetriedWithBackoff(t *testing.T) {
	chain := &fakeOnChain{enabled: true, decision: blockchainbridge.ScheduledDecision{LeaseID: 1 << 32, Provider: chainAccount(3)}}
	store := &rejectingAssignStore{recordingStore{item: schedulingItem(t, basicDefinition())}}
	worker := NewWorker(store, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.SetOnChainScheduler(chain)
	if err := worker.processOne(context.Background()); err == nil {
		t.Fatal("expected the store error")
	}
	if store.action != "retry" {
		t.Fatalf("action = %q, want retry", store.action)
	}
}

// End to end against Postgres: a workload stopped before scheduling reaches
// STOPPED, and the workload queued behind it is then processed.
func TestStopBeforeSchedulingFinishesAndDoesNotHoldTheQueue(t *testing.T) {
	ctx, pool := newVolumeDispatchTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	ownerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'stop-test-owner')`, ownerID); err != nil {
		t.Fatal(err)
	}
	insert := func(createdAt time.Time) string {
		t.Helper()
		id := uuid.NewString()
		if _, err := pool.Exec(ctx, `
			INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state, created_at)
			VALUES ($1,$2,$3,$4,$5,'example.invalid/image','REQUESTED',$6)`,
			id, uuid.NewString(), ownerID, make([]byte, 32), []byte{}, createdAt); err != nil {
			t.Fatal(err)
		}
		return id
	}
	stopped := insert(time.Now().Add(-time.Minute))
	queued := insert(time.Now())
	if _, err := repository.RequestStop(ctx, stopped, uuid.NewString(), ownerID, time.Now()); err != nil {
		t.Fatal(err)
	}

	worker := NewWorker(repository, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	for range 2 {
		if err := worker.processOne(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for id, want := range map[string]string{stopped: "STOPPED", queued: "SCHEDULING"} {
		got, err := repository.Get(ctx, id, ownerID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != want {
			t.Fatalf("workload state = %q, want %q", got.State, want)
		}
	}
}

// silentAgentDispatcher is an Agent that never answers the stop.
type silentAgentDispatcher struct{ successfulDispatcher }

func (silentAgentDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	return errors.New("the Agent did not answer")
}

// countingDispatcher records whether the Agent was asked to stop at all.
type countingDispatcher struct{ asked *bool }

func (d countingDispatcher) DeployAndConfirm(context.Context, agentmanager.RegisteredProvider, *agentv1.DeployRequest) (string, error) {
	return "", errors.New("not used")
}

func (d countingDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	*d.asked = true
	return errors.New("the Agent did not answer")
}

// notActiveLeases reads the lease as Created, Completed or gone: not Active on chain.
type notActiveLeases struct{ successfulLeases }

func (notActiveLeases) LeaseIsActive(context.Context, uint64) (bool, error) { return false, nil }

// A stop past its retry cap is never FAILED: while the chain reads its lease as
// Active, the stop keeps asking the provider, however many attempts it has had.
func TestAStopPastItsRetryCapIsNeverFailedWhileTheLeaseIsActive(t *testing.T) {
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052"}}
	for _, count := range []int{9, 10, 500} {
		store := &recordingStore{item: workloadapi.Workload{WorkloadID: "workload", State: "STOPPING", ProviderID: "provider", LeaseID: "4294967301", AttemptCount: count}}
		worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, silentAgentDispatcher{}, testRanker())
		if err := worker.processOne(context.Background()); err == nil {
			t.Fatalf("after %d attempts: expected the stop error", count)
		}
		if store.action != "retry" || store.retryCode != "AGENT_STOP_FAILED" {
			t.Fatalf("after %d attempts: action = %q code = %q, want retry AGENT_STOP_FAILED", count, store.action, store.retryCode)
		}
	}
}

// Past the cap, a stop closes without asking the provider once the chain no
// longer reads its lease as Active. A provider that never comes back cannot hold it open.
func TestAStopPastItsRetryCapClosesWhenTheChainNoLongerReadsItsLeaseAsActive(t *testing.T) {
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052"}}
	asked := false
	store := &recordingStore{item: workloadapi.Workload{WorkloadID: "workload", State: "STOPPING", ProviderID: "provider", LeaseID: "4294967301", AttemptCount: 9}}
	worker := NewWorker(store, staticDirectory{provider}, notActiveLeases{}, countingDispatcher{asked: &asked}, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if asked {
		t.Fatal("the provider was asked to stop a lease the chain no longer reads as Active")
	}
	if store.action != "mark-stopped-lease-deferred" {
		t.Fatalf("action = %q, want mark-stopped-lease-deferred", store.action)
	}
}

// Before the cap the stop is attempted as before, even when the chain reads the lease as not Active.
func TestAStopBelowItsRetryCapStillAsksTheProvider(t *testing.T) {
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052"}}
	asked := false
	store := &recordingStore{item: workloadapi.Workload{WorkloadID: "workload", State: "STOPPING", ProviderID: "provider", LeaseID: "4294967301", AttemptCount: 0}}
	worker := NewWorker(store, staticDirectory{provider}, notActiveLeases{}, countingDispatcher{asked: &asked}, testRanker())
	if err := worker.processOne(context.Background()); err == nil {
		t.Fatal("expected the stop error")
	}
	if !asked {
		t.Fatal("the provider was not asked to stop below the cap")
	}
}
