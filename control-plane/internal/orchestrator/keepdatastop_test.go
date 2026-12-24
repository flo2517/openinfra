package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/workloadapi"
)

// keepDataStops keeps the store's order: a stop to be made again goes last.
type keepDataStops struct{ due []workloadapi.KeepDataStop }

func (s *keepDataStops) ListKeepDataStops(_ context.Context, providerIDs []string, _ int) ([]workloadapi.KeepDataStop, error) {
	return slices.DeleteFunc(slices.Clone(s.due), func(stop workloadapi.KeepDataStop) bool {
		return !slices.Contains(providerIDs, stop.ProviderID)
	}), nil
}
func (s *keepDataStops) MarkKeepDataStop(_ context.Context, workloadID string, finished bool) error {
	i := slices.IndexFunc(s.due, func(stop workloadapi.KeepDataStop) bool { return stop.WorkloadID == workloadID })
	stop := s.due[i]
	s.due = slices.Delete(s.due, i, i+1)
	if !finished {
		s.due = append(s.due, stop)
	}
	return nil
}

type keepDataClient struct {
	errs map[string]error
	sent []string
}

func (c *keepDataClient) StopKeepingData(_ context.Context, _ agentmanager.RegisteredProvider, workloadID string) error {
	c.sent = append(c.sent, workloadID)
	return c.errs[workloadID]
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
	sweep([]string{"offline", "lost"}, staticDirectory{live("a"), live("b"), live("c")})
	sweep(nil, staticDirectory{live("a"), live("b"), live("c")})
}
