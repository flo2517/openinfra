package metering

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

const (
	// collectorBatch bounds the RUNNING workloads polled per sweep, so one
	// sweep cannot hold the process for an unbounded time when many Agents
	// are slow to answer.
	collectorBatch = 500
	// collectorConcurrency bounds how many providers are read at once. Each
	// provider's workloads are read one after another, so a slow provider only
	// delays its own workloads.
	collectorConcurrency = 8
	// collectorFetchTimeout bounds one Agent round trip for one workload.
	collectorFetchTimeout = 15 * time.Second
	// FinalStatementGraceSeconds is how long after a workload leaves RUNNING the
	// collector keeps asking its Agent for a final statement. The Agent signs
	// the final statement when the workload is stopped (ADR-029 Amendment 1), so
	// the read only has to succeed once. A workload stays in the set until an
	// accepted final statement is stored, or until this grace window passes.
	FinalStatementGraceSeconds = 3600
	// DefaultCollectorInterval is the sweep cadence. Counters are cumulative,
	// so a longer interval only delays evidence; it never loses usage.
	DefaultCollectorInterval = 5 * time.Minute
)

// RunningWorkload is one RUNNING workload and the provider that runs it.
type RunningWorkload struct {
	WorkloadID string
	ProviderID string
}

// CollectableWorkloadLister lists the workloads the collector should read, in
// workload_id order, starting after afterWorkloadID ("" means the first page):
// every RUNNING workload that holds a provider, plus each workload that left
// RUNNING within the grace window and has no accepted final statement yet.
type CollectableWorkloadLister interface {
	ListCollectableWorkloads(ctx context.Context, afterWorkloadID string, limit int) ([]RunningWorkload, error)
}

// UsageFetcher pulls one signed MeteringSummary from the provider's Agent.
// The caller supplies the Agent transport (mTLS, provider lookup); the
// collector never trusts the fetched bytes: RecordUsage verifies the
// signature against the provider's registered key before anything is stored.
type UsageFetcher func(ctx context.Context, providerID, workloadID string) (*agentv1.GetUsageSummaryResponse, error)

// Collector periodically pulls usage evidence for RUNNING workloads and
// hands it to Service.RecordUsage. It only reads from Agents and records
// verified evidence; whether that evidence is priced is decided by the
// Service's epoch, which is unset (charges nothing) unless the owner sets it.
// It is started only when the Control Plane is explicitly configured to.
type Collector struct {
	lister   CollectableWorkloadLister
	fetch    UsageFetcher
	service  *Service
	interval time.Duration
	// fetchTimeout bounds one Agent read; set from collectorFetchTimeout.
	fetchTimeout time.Duration
	// cursor is the last workload_id handled. The next sweep starts after it,
	// and wraps to the first page once a page comes back short, so every
	// workload is reached across sweeps when there are more than one batch.
	cursor string
}

// NewCollector builds a collector; a non-positive interval uses
// DefaultCollectorInterval.
func NewCollector(lister CollectableWorkloadLister, fetch UsageFetcher, service *Service, interval time.Duration) *Collector {
	if interval <= 0 {
		interval = DefaultCollectorInterval
	}
	return &Collector{lister: lister, fetch: fetch, service: service, interval: interval, fetchTimeout: collectorFetchTimeout}
}

// Run sweeps until ctx is done.
func (c *Collector) Run(ctx context.Context) {
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		if err := c.Sweep(ctx); err != nil && ctx.Err() == nil {
			slog.Error("metering collection sweep failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Sweep collects one summary per workload in the next batch. Batches
// advance by cursor, so with more workloads than one batch every workload is
// reached over successive sweeps. Providers are read concurrently, each
// provider's workloads in turn. A provider whose read times out is skipped for
// the rest of the sweep. A failed or rejected summary is retried by a later
// sweep, and the per-workload sequence cursor makes a repeated summary
// idempotent.
func (c *Collector) Sweep(ctx context.Context) error {
	workloads, err := c.lister.ListCollectableWorkloads(ctx, c.cursor, collectorBatch)
	if err != nil {
		return err
	}
	if len(workloads) < collectorBatch {
		c.cursor = ""
	} else {
		c.cursor = workloads[len(workloads)-1].WorkloadID
	}
	if len(workloads) == 0 {
		return nil
	}

	var order []string
	byProvider := make(map[string][]RunningWorkload)
	for _, workload := range workloads {
		if _, seen := byProvider[workload.ProviderID]; !seen {
			order = append(order, workload.ProviderID)
		}
		byProvider[workload.ProviderID] = append(byProvider[workload.ProviderID], workload)
	}

	slots := make(chan struct{}, collectorConcurrency)
	var wg sync.WaitGroup
	for _, providerID := range order {
		wg.Add(1)
		go func(items []RunningWorkload) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			for _, workload := range items {
				if ctx.Err() != nil {
					return
				}
				if timedOut := c.collectOne(ctx, workload); timedOut {
					slog.Warn("metering provider timed out; skipping its other workloads this sweep", "provider_id", workload.ProviderID)
					return
				}
			}
		}(byProvider[providerID])
	}
	wg.Wait()
	return ctx.Err()
}

// collectOne reads and records one workload. It reports whether the Agent
// read hit this collector's own timeout.
func (c *Collector) collectOne(ctx context.Context, workload RunningWorkload) (timedOut bool) {
	fetchCtx, cancel := context.WithTimeout(ctx, c.fetchTimeout)
	response, err := c.fetch(fetchCtx, workload.ProviderID, workload.WorkloadID)
	timedOut = errors.Is(fetchCtx.Err(), context.DeadlineExceeded)
	cancel()
	if err != nil {
		slog.Warn("metering summary fetch failed; will retry on a later sweep", "workload_id", workload.WorkloadID, "provider_id", workload.ProviderID, "error", err)
		return timedOut
	}
	result, err := c.service.RecordUsage(ctx, workload.ProviderID, response)
	if err != nil {
		slog.Error("metering summary could not be recorded", "workload_id", workload.WorkloadID, "provider_id", workload.ProviderID, "error", err)
		return false
	}
	if result.Outcome != OutcomeAccepted && result.Outcome != OutcomeDuplicate {
		slog.Warn("metering summary refused", "workload_id", workload.WorkloadID, "provider_id", workload.ProviderID, "outcome", result.Outcome.String())
	}
	return false
}
