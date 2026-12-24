package orchestrator

import (
	"slices"
	"testing"
	"time"

	"github.com/openinfra/network/internal/workloadapi"
)

// A work claim made while an owner holds a slot on a provider carries that owner-provider pair, so
// the owner waits for its next slot there while another owner is due. A stop never carries it.
func TestWorkClaimsCarryTheHeldOwnerProviderPairAndStopsNever(t *testing.T) {
	provider, definition := slotTestProvider(t)
	store := &slotStore{stopped: make(chan string, 4)}
	dispatcher := hangingDispatcher{started: make(chan string, 8)}
	store.works = []workloadapi.Workload{deployingWorkload("a-1", "tenant-a", definition), deployingWorkload("a-2", "tenant-a", definition)}
	stop := deployingWorkload("stop-1", "tenant-a", definition)
	stop.State = "STOPPING"
	store.stops = []workloadapi.Workload{stop}
	pair := "tenant-a|" + store.works[0].ProviderID

	cancel, done := startSlotWorker(t, store, dispatcher, provider, 1, 2, 2)
	select {
	case <-dispatcher.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first deployment never started")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		store.mu.Lock()
		stopped := slices.Contains(store.claimed, "stop-1")
		store.mu.Unlock()
		if stopped || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	waitRunDone(t, done)

	store.mu.Lock()
	defer store.mu.Unlock()
	sawPair := false
	for _, scope := range store.scopes {
		if scope.StopsOnly {
			if len(scope.ExcludeOwnerProviders) != 0 {
				t.Fatalf("a stop claim carries owner-provider pairs %v; a stop must never wait behind them", scope.ExcludeOwnerProviders)
			}
			continue
		}
		if slices.Contains(scope.ExcludeOwnerProviders, pair) {
			sawPair = true
		}
	}
	if !sawPair {
		t.Fatalf("no work claim carried %s while tenant-a held its slot", pair)
	}
}
