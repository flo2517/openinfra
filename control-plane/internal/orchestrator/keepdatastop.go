package orchestrator

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/workloadapi"
)

const (
	// keepDataStopInterval is the Agents' heartbeat cadence: a provider that is
	// back gets its stops with its next heartbeat.
	keepDataStopInterval = 15 * time.Second
	// keepDataStopTimeout is one provider's whole turn in a sweep.
	keepDataStopTimeout = 45 * time.Second
	// A provider with many stops, or one that does not answer, takes only its
	// own share of a sweep.
	keepDataStopsPerProvider = 10
	keepDataStopProviders    = 16
)

// KeepDataStopStore is the stopper's view of the workload store.
type KeepDataStopStore interface {
	ListKeepDataStops(ctx context.Context, providerIDs []string, perProvider int) ([]workloadapi.KeepDataStop, error)
	MarkKeepDataStop(ctx context.Context, stop workloadapi.KeepDataStop, finished bool) error
}

// KeepDataStopClient sends the stop to an Agent.
type KeepDataStopClient interface {
	StopKeepingData(ctx context.Context, provider agentmanager.RegisteredProvider, workloadID, leaseID string) error
	StopAndDelete(ctx context.Context, provider agentmanager.RegisteredProvider, workloadID, leaseID string) error
}

// KeepDataStopper stops the containers of workloads the worker gave up on, and
// keeps their volumes, so that nobody goes on paying for them. Once the tenant
// has asked for the stop of such a workload, its volumes go too. A stop stays
// recorded until the Agent has answered. It is safe to send twice.
type KeepDataStopper struct {
	store     KeepDataStopStore
	directory ProviderDirectory
	client    KeepDataStopClient
	turn      time.Duration
}

func NewKeepDataStopper(store KeepDataStopStore, directory ProviderDirectory, client KeepDataStopClient) *KeepDataStopper {
	return &KeepDataStopper{store: store, directory: directory, client: client, turn: keepDataStopTimeout}
}

// Run sweeps until ctx is done.
func (s *KeepDataStopper) Run(ctx context.Context) {
	ticker := time.NewTicker(keepDataStopInterval)
	defer ticker.Stop()
	for {
		if err := s.Sweep(ctx); err != nil && !errors.Is(err, context.Canceled) {
			slog.Error("stops that keep the data: sweep failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Sweep sends each recorded stop whose provider has a fresh heartbeat.
func (s *KeepDataStopper) Sweep(ctx context.Context) error {
	live, err := s.directory.ListSchedulableProviders(ctx)
	if err != nil {
		return err
	}
	providers := make(map[string]agentmanager.RegisteredProvider, len(live))
	ids := make([]string, 0, len(live))
	for _, provider := range live {
		providers[provider.ProviderID] = provider.RegisteredProvider
		ids = append(ids, provider.ProviderID)
	}
	stops, err := s.store.ListKeepDataStops(ctx, ids, keepDataStopsPerProvider)
	if err != nil {
		return err
	}
	byProvider := map[string][]workloadapi.KeepDataStop{}
	for _, stop := range stops {
		byProvider[stop.ProviderID] = append(byProvider[stop.ProviderID], stop)
	}
	var group errgroup.Group
	group.SetLimit(keepDataStopProviders)
	for id, due := range byProvider {
		group.Go(func() error {
			s.sendAll(ctx, providers[id], due)
			return nil
		})
	}
	return group.Wait()
}

// sendAll sends one provider's stops, and leaves the rest for the next sweep
// when one gets no answer or the provider's turn is over.
func (s *KeepDataStopper) sendAll(ctx context.Context, provider agentmanager.RegisteredProvider, stops []workloadapi.KeepDataStop) {
	turn, cancel := context.WithTimeout(ctx, s.turn)
	defer cancel()
	for _, stop := range stops {
		if turn.Err() != nil {
			return
		}
		finished := s.send(turn, provider, stop)
		if err := s.store.MarkKeepDataStop(ctx, stop, finished); err != nil {
			slog.Error("could not record a stop that keeps the data; it will be sent again", "workload_id", stop.WorkloadID, "error", err)
		}
		if !finished {
			return
		}
	}
}

// send returns whether the Agent gave its last word.
func (s *KeepDataStopper) send(ctx context.Context, provider agentmanager.RegisteredProvider, stop workloadapi.KeepDataStop) bool {
	log := slog.With("workload_id", stop.WorkloadID, "provider_id", provider.ProviderID)
	if stop.TenantAsked {
		if err := s.client.StopAndDelete(ctx, provider, stop.WorkloadID, stop.LeaseID); err != nil {
			log.Warn("a tenant's stop of a failed workload did not finish on the Agent; it will be sent again", "error", err)
			return false
		}
		log.Info("stopped a failed workload for its tenant; its volumes are deleted")
		return true
	}
	err := s.client.StopKeepingData(ctx, provider, stop.WorkloadID, stop.LeaseID)
	switch {
	case err == nil:
		log.Info("stopped a workload given up on; its volumes are kept")
		return true
	case errors.Is(err, agentmanager.ErrStopKeepingDataUnknown):
		// Never a full stop instead: it would delete the volumes.
		log.Error("this Agent is too old to stop a workload and keep its data; if its container runs, it does so until the tenant's stop or the lease's end", "error", err)
		return true
	default:
		log.Warn("a stop that keeps the data did not reach the Agent; it will be sent again", "error", err)
		return false
	}
}
