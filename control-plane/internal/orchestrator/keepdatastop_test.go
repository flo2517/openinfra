package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/workloadapi"
)

// keepDataStops keeps the store's order: a stop to be made again goes last.
type keepDataStops struct {
	mu  sync.Mutex
	due []workloadapi.KeepDataStop
}

func (s *keepDataStops) ListKeepDataStops(_ context.Context, providerIDs []string, _ int) ([]workloadapi.KeepDataStop, error) {
	return slices.DeleteFunc(slices.Clone(s.due), func(stop workloadapi.KeepDataStop) bool {
		return !slices.Contains(providerIDs, stop.ProviderID)
	}), nil
}
func (s *keepDataStops) MarkKeepDataStop(_ context.Context, tried workloadapi.KeepDataStop, finished bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.due, func(stop workloadapi.KeepDataStop) bool { return stop.WorkloadID == tried.WorkloadID })
	stop := s.due[i]
	s.due = slices.Delete(s.due, i, i+1)
	if !finished {
		s.due = append(s.due, stop)
	}
	return nil
}

type keepDataClient struct {
	mu   sync.Mutex
	errs map[string]error
	sent []string
	// deleted are the ones sent as a stop that deletes the volumes.
	deleted []string
	wait    func(workloadID string)
}

func (c *keepDataClient) StopKeepingData(_ context.Context, _ agentmanager.RegisteredProvider, workloadID, _ string) error {
	if c.wait != nil {
		c.wait(workloadID)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, workloadID)
	return c.errs[workloadID]
}

func (c *keepDataClient) StopAndDelete(_ context.Context, _ agentmanager.RegisteredProvider, workloadID, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deleted = append(c.deleted, workloadID)
	return c.errs[workloadID]
}

func TestOnlyATenantsStopDeletesTheVolumes(t *testing.T) {
	store := &keepDataStops{due: []workloadapi.KeepDataStop{
		{WorkloadID: "given-up", ProviderID: "a"},
		{WorkloadID: "tenant-stop", ProviderID: "a", TenantAsked: true},
	}}
	client := &keepDataClient{errs: map[string]error{"tenant-stop": errors.New("connection lost")}}
	provider := staticDirectory{{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "a"}}}
	// The provider is away, then its connection is lost, then it answers.
	for _, directory := range []staticDirectory{nil, provider, provider} {
		if len(client.deleted) == 1 {
			client.errs = nil
		}
		if err := NewKeepDataStopper(store, directory, client).Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(client.sent, []string{"given-up"}) || !slices.Equal(client.deleted, []string{"tenant-stop", "tenant-stop"}) {
		t.Fatalf("kept %v, deleted %v", client.sent, client.deleted)
	}
	if len(store.due) != 0 {
		t.Fatalf("still due: %v", store.due)
	}
}

func TestAStopThatKeepsTheDataIsSentUntilTheAgentAnswers(t *testing.T) {
	store := &keepDataStops{due: []workloadapi.KeepDataStop{
		{WorkloadID: "lost", ProviderID: "a"},
		{WorkloadID: "behind", ProviderID: "a"},
		{WorkloadID: "old-agent", ProviderID: "b"},
		{WorkloadID: "offline", ProviderID: "c"},
	}}
	live := func(id string) agentmanager.SchedulableProvider {
		return agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: id}}
	}
	client := &keepDataClient{errs: map[string]error{
		"lost":      errors.New("connection lost"),
		"old-agent": fmt.Errorf("%w: refused", agentmanager.ErrStopKeepingDataUnknown),
	}}
	sweep := func(want []string, directory staticDirectory) {
		t.Helper()
		client.sent = nil
		if err := NewKeepDataStopper(store, directory, client).Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
		// Providers are asked side by side.
		slices.Sort(client.sent)
		if !slices.Equal(client.sent, want) {
			t.Fatalf("sent %v, want %v", client.sent, want)
		}
	}

	// A provider that did not answer is not asked again in the same sweep.
	sweep([]string{"lost", "old-agent"}, staticDirectory{live("a"), live("b")})
	// The one that failed does not hold back the one behind it, and the old
	// Agent is not asked again.
	sweep([]string{"behind", "lost"}, staticDirectory{live("a"), live("b")})
	// Its connection is back, and so are the other provider's heartbeats.
	client.errs = nil
	sweep([]string{"lost", "offline"}, staticDirectory{live("a"), live("b"), live("c")})
	sweep(nil, staticDirectory{live("a"), live("b"), live("c")})
}

// A provider that beats but does not answer delays only its own stops.
func TestAProviderThatDoesNotAnswerDelaysNoOther(t *testing.T) {
	store := &keepDataStops{due: []workloadapi.KeepDataStop{
		{WorkloadID: "silent", ProviderID: "a"},
		{WorkloadID: "other", ProviderID: "b"},
	}}
	otherAsked := make(chan struct{})
	client := &keepDataClient{wait: func(workloadID string) {
		if workloadID == "other" {
			close(otherAsked)
			return
		}
		select {
		case <-otherAsked:
		case <-time.After(5 * time.Second):
			t.Error("the other provider waited for the silent one")
		}
	}}
	directory := staticDirectory{
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "a"}},
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "b"}},
	}
	if err := NewKeepDataStopper(store, directory, client).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// A provider that answers slowly has one deadline for all its stops.
func TestASlowProviderHasOneTurnPerSweep(t *testing.T) {
	store := &keepDataStops{}
	for _, id := range []string{"1", "2", "3", "4", "5"} {
		store.due = append(store.due, workloadapi.KeepDataStop{WorkloadID: id, ProviderID: "a"})
	}
	client := &keepDataClient{wait: func(string) { time.Sleep(30 * time.Millisecond) }}
	directory := staticDirectory{{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "a"}}}
	stopper := NewKeepDataStopper(store, directory, client)
	stopper.turn = 40 * time.Millisecond
	if err := stopper.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sent := len(client.sent); sent == 0 || sent == 5 {
		t.Fatalf("sent %d of 5 stops in one turn", sent)
	}
	if len(store.due) != 5-len(client.sent) {
		t.Fatalf("%d stops left after %d were answered", len(store.due), len(client.sent))
	}
}
