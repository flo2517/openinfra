package metering

import (
	"context"
	"log/slog"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

const (
	// collectorBatch bounds the RUNNING workloads polled per sweep, so one
	// sweep cannot hold the process for an unbounded time when many Agents
	// are slow to answer.
	collectorBatch = 500
	// collectorFetchTimeout bounds one Agent round trip for one workload.
	collectorFetchTimeout = 15 * time.Second
	// DefaultCollectorInterval is the sweep cadence. Counters are cumulative,
	// so a longer interval only delays evidence; it never loses usage.
	DefaultCollectorInterval = 5 * time.Minute
)

// RunningWorkload is one RUNNING workload and the provider that runs it.
type RunningWorkload struct {
	WorkloadID string
	ProviderID string
}

// RunningWorkloadLister lists RUNNING workloads that hold a provider.
type RunningWorkloadLister interface {
	ListRunningWorkloads(ctx context.Context, limit int) ([]RunningWorkload, error)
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
	lister   RunningWorkloadLister
	fetch    UsageFetcher
	service  *Service
	interval time.Duration
}

// NewCollector builds a collector; a non-positive interval uses
// DefaultCollectorInterval.
func NewCollector(lister RunningWorkloadLister, fetch UsageFetcher, service *Service, interval time.Duration) *Collector {
	if interval <= 0 {
		interval = DefaultCollectorInterval
	}
	return &Collector{lister: lister, fetch: fetch, service: service, interval: interval}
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

// Sweep collects one summary per RUNNING workload. One workload's failure
// never blocks the rest of the sweep; a failed or rejected summary is retried
// by the next sweep, and the per-workload sequence cursor makes a repeated
// summary idempotent.
func (c *Collector) Sweep(ctx context.Context) error {
	workloads, err := c.lister.ListRunningWorkloads(ctx, collectorBatch)
	if err != nil {
		return err
	}
	for _, workload := range workloads {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.collectOne(ctx, workload)
	}
	return nil
}

func (c *Collector) collectOne(ctx context.Context, workload RunningWorkload) {
	fetchCtx, cancel := context.WithTimeout(ctx, collectorFetchTimeout)
	response, err := c.fetch(fetchCtx, workload.ProviderID, workload.WorkloadID)
	cancel()
	if err != nil {
		slog.Warn("metering summary fetch failed; will retry on a later sweep", "workload_id", workload.WorkloadID, "provider_id", workload.ProviderID, "error", err)
		return
	}
	result, err := c.service.RecordUsage(ctx, workload.ProviderID, response)
	if err != nil {
		slog.Error("metering summary could not be recorded", "workload_id", workload.WorkloadID, "provider_id", workload.ProviderID, "error", err)
		return
	}
	if result.Outcome != OutcomeAccepted && result.Outcome != OutcomeDuplicate {
		slog.Warn("metering summary refused", "workload_id", workload.WorkloadID, "provider_id", workload.ProviderID, "outcome", result.Outcome.String())
	}
}
