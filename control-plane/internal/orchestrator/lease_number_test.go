package orchestrator

import (
	"context"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

// takenIDs refuses the ids another account holds, as the bridge does, and notes
// every id it was asked for.
type takenIDs struct {
	successfulLeases
	taken uint64
	asked []uint64
}

func (l *takenIDs) EnsureLeaseCreated(ctx context.Context, id uint64, provider, hash [32]byte, duration uint32) (blockchainbridge.FinalizedLease, error) {
	l.asked = append(l.asked, id)
	if id == l.taken {
		return blockchainbridge.FinalizedLease{}, blockchainbridge.ErrLeaseNumberTaken
	}
	return l.successfulLeases.EnsureLeaseCreated(ctx, id, provider, hash, duration)
}

// renumberingStore stores another lease id when asked to, as PostgreSQL does.
type renumberingStore struct{ *recordingStore }

func (s renumberingStore) ReplaceLeaseNumber(ctx context.Context, item workloadapi.Workload) error {
	s.item.LeaseID = "77"
	return s.recordingStore.ReplaceLeaseNumber(ctx, item)
}

func TestWorkerTakesAnotherLeaseIDWhenTheChainHoldsItsOwn(t *testing.T) {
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
	store := renumberingStore{&recordingStore{item: workloadapi.Workload{WorkloadID: "workload", State: "LEASE_PENDING", Definition: definition, ProviderID: "provider", LeaseID: "42", Version: 7}}}
	leases := &takenIDs{taken: 42}
	worker := NewWorker(store, staticDirectory{provider}, leases, successfulDispatcher{}, testRanker())

	err = worker.processOne(context.Background())
	if !errors.Is(err, blockchainbridge.ErrLeaseNumberTaken) || store.retryCode != "LEASE_NUMBER_TAKEN" || store.item.LeaseID != "77" {
		t.Fatalf("err = %v, code %q, lease id %s: want the id replaced and a retry", err, store.retryCode, store.item.LeaseID)
	}

	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.action != "mark-leased" || !slices.Equal(leases.asked, []uint64{42, 77}) {
		t.Fatalf("action %q after ids %v: want the lease created under the new id", store.action, leases.asked)
	}
}
