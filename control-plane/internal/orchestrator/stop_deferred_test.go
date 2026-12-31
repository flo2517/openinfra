package orchestrator

import (
	"context"
	"fmt"
	"testing"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
)

// createdLease is a chain that still reads the stopped workload's lease as Created.
type createdLease struct{ successfulLeases }

func (createdLease) EnsureLeaseCompleted(context.Context, uint64, [32]byte) (blockchainbridge.FinalizedLease, error) {
	return blockchainbridge.FinalizedLease{}, fmt.Errorf("%w: lease 1 cannot transition from state 0 to Completed", blockchainbridge.ErrLeaseNotActivated)
}

func (s *recordingStore) MarkStoppedLeaseDeferred(_ context.Context, item workloadapi.Workload, _ uint64) error {
	s.record("mark-stopped-lease-deferred", item)
	return nil
}

// A stop that finds its lease Created ends the workload STOPPED at once, after
// the container is stopped, instead of holding it in STOPPING.
func TestAStopOfAnUnactivatedLeaseEndsStoppedAndDefersTheLease(t *testing.T) {
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
	store := &recordingStore{item: workloadapi.Workload{WorkloadID: "workload", State: "STOPPING", ProviderID: "provider", LeaseID: "4294967301", AttemptCount: 0}}
	worker := NewWorker(store, staticDirectory{provider}, createdLease{}, successfulDispatcher{}, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatalf("a stop of an unactivated lease must end without an error, got %v", err)
	}
	if store.action != "mark-stopped-lease-deferred" {
		t.Fatalf("action = %q, want mark-stopped-lease-deferred", store.action)
	}
}

// Any other chain failure still retries: only a lease that was never activated is deferred.
func TestAStopWhoseChainCallFailsForAnotherReasonStillRetries(t *testing.T) {
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
	store := &recordingStore{item: workloadapi.Workload{WorkloadID: "workload", State: "STOPPING", ProviderID: "provider", LeaseID: "4294967301"}}
	worker := NewWorker(store, staticDirectory{provider}, failingCompletion{}, successfulDispatcher{}, testRanker())
	if err := worker.processOne(context.Background()); err == nil {
		t.Fatal("expected the failure to be returned")
	}
	if store.action != "retry" {
		t.Fatalf("action = %q, want retry", store.action)
	}
}

// LeaseIsActive: a Created lease is not Active on chain.
func (createdLease) LeaseIsActive(context.Context, uint64) (bool, error) { return false, nil }
