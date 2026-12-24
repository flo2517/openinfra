package orchestrator

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/workloadapi"
)

const (
	// keepDataStopInterval is the Agents' heartbeat cadence: a provider that is
	// back gets its stops with its next heartbeat.
	keepDataStopInterval = 15 * time.Second
	keepDataStopBatch    = 100
	keepDataStopTimeout  = 45 * time.Second
)

// KeepDataStopStore is the stopper's view of the workload store.
type KeepDataStopStore interface {
	ListKeepDataStops(ctx context.Context, providerIDs []string, limit int) ([]workloadapi.KeepDataStop, error)
	MarkKeepDataStop(ctx context.Context, workloadID string, finished bool) error
}

// KeepDataStopClient sends the stop to an Agent.
type KeepDataStopClient interface {
	StopKeepingData(ctx context.Context, provider agentmanager.RegisteredProvider, workloadID string) error
}

// KeepDataStopper stops the containers of workloads the worker gave up on, and
// keeps their volumes, so that nobody goes on paying for them. A stop stays
// recorded until the Agent has answered. It is safe to send twice.
type KeepDataStopper struct {
	store     KeepDataStopStore
	directory ProviderDirectory
	client    KeepDataStopClient
}

func NewKeepDataStopper(store KeepDataStopStore, directory ProviderDirectory, client KeepDataStopClient) *KeepDataStopper {
	return &KeepDataStopper{store: store, directory: directory, client: client}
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
	stops, err := s.store.ListKeepDataStops(ctx, ids, keepDataStopBatch)
	if err != nil {
		return err
	}
	// One lost connection costs a provider one timeout a sweep, not one per
	// workload.
	unreachable := map[string]bool{}
	for _, stop := range stops {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if unreachable[stop.ProviderID] {
			// Not tried, so it comes first at the next sweep.
			continue
		}
		finished := s.send(ctx, providers[stop.ProviderID], stop.WorkloadID)
		unreachable[stop.ProviderID] = !finished
		if err := s.store.MarkKeepDataStop(ctx, stop.WorkloadID, finished); err != nil {
			slog.Error("could not record a stop that keeps the data; it will be sent again", "workload_id", stop.WorkloadID, "error", err)
		}
	}
	return nil
}

// send returns whether the Agent gave its last word.
func (s *KeepDataStopper) send(ctx context.Context, provider agentmanager.RegisteredProvider, workloadID string) bool {
	callCtx, cancel := context.WithTimeout(ctx, keepDataStopTimeout)
	defer cancel()
	err := s.client.StopKeepingData(callCtx, provider, workloadID)
	log := slog.With("workload_id", workloadID, "provider_id", provider.ProviderID)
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
