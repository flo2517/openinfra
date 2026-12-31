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
	// collectorBatch bounds the RUNNING workloads read per sweep, so a sweep's
	// listing stays small. Stopped workloads have their own bounded list.
	collectorBatch = 500
	// collectorConcurrency caps how many providers are read at the same time,
	// which caps the Agent connections a sweep opens. A provider waiting for a
	// slot counts against its own share, so a slow provider cannot hold others
	// past that share.
	collectorConcurrency = 32
	// collectorFetchTimeout bounds one Agent round trip for one workload.
	collectorFetchTimeout = 15 * time.Second
	// collectorProviderShare bounds how long one provider may take in one round
	// (MU2). Its workloads not read by then wait for the next sweep. The other
	// providers are not held by it.
	collectorProviderShare = 2 * time.Minute
	// collectorReadSpacing is how often a RUNNING workload is read (MU4). It
	// is shorter than the longest period a statement may cover, so that a
	// regular read leaves no backlog on the Agent.
	collectorReadSpacing = 50 * time.Minute
	// collectorPendingLimit bounds the in-memory set of workloads that a round
	// could not reach. Past it, the oldest are not retried until the cursor
	// comes back to them.
	collectorPendingLimit = 10000
	// DefaultCollectorInterval is the sweep cadence. Counters are cumulative,
	// so a longer interval only delays evidence; it never loses usage.
	DefaultCollectorInterval = 5 * time.Minute
	// FinalStatementGraceSeconds is how long the collector asks a workload's
	// Agent for a final statement after the workload leaves RUNNING (ADR-029
	// Amendment 1). The Agent signs the final statement when the workload is
	// stopped, so one successful read is enough. Time during which the Control
	// Plane could not accept the statement does not count (Amendment 4).
	FinalStatementGraceSeconds = 3600
	// FinalStatementLimitSeconds ends the asking whatever happened in between.
	// A payer can take its escrow back one day after the lease ended
	// (pallet-escrow's RefundWindow), so this stays an hour below it.
	FinalStatementLimitSeconds = 23 * 3600
)

// RunningWorkload is one workload the collector reads, and the provider that
// runs it.
type RunningWorkload struct {
	WorkloadID string
	ProviderID string
}

// CollectableWorkloadLister lists the workloads the collector reads.
type CollectableWorkloadLister interface {
	// ListRunningWorkloads returns RUNNING workloads in workload_id order, after
	// afterWorkloadID ("" is the first page).
	ListRunningWorkloads(ctx context.Context, afterWorkloadID string, limit int) ([]RunningWorkload, error)
	// CountFinalStatementWindows adds the time since the last count, at most
	// maxStep, to the window of every stopped workload whose final statement is
	// awaited. A workload whose provider is refused now adds nothing.
	CountFinalStatementWindows(ctx context.Context, maxStep time.Duration) error
	// ListFinalStatementWorkloads returns workloads that left RUNNING, whose
	// window is still open and have no accepted final statement yet, in workload_id
	// order after afterWorkloadID ("" is the first page).
	ListFinalStatementWorkloads(ctx context.Context, afterWorkloadID string, limit int) ([]RunningWorkload, error)
	// LookupWorkloads returns the eligible workloads among ids, so a retry the
	// lists no longer hold is still asked (MU10).
	LookupWorkloads(ctx context.Context, ids []string) ([]RunningWorkload, error)
}

// UsageFetcher pulls one signed MeteringSummary from the provider's Agent.
// The caller supplies the Agent transport (mTLS, provider lookup); the
// collector never trusts the fetched bytes: RecordUsage verifies the
// signature against the provider's registered key before anything is stored.
type UsageFetcher func(ctx context.Context, providerID, workloadID string) (*agentv1.GetUsageSummaryResponse, error)

// Collector periodically pulls usage evidence for workloads and hands it to
// Service.RecordUsage. It only reads from Agents and records verified evidence;
// whether that evidence is priced is decided by the Service's epoch, which is
// unset (charges nothing) unless the owner sets it. It is started only when the
// Control Plane is explicitly configured to.
type Collector struct {
	lister       CollectableWorkloadLister
	fetch        UsageFetcher
	service      *Service
	interval     time.Duration
	fetchTimeout time.Duration
	// providerShare and readSpacing are the per-round and per-workload bounds
	// described at their constants. Fields so tests can shorten them.
	providerShare time.Duration
	readSpacing   time.Duration
	now           func() time.Time
	// cursor is the last RUNNING workload_id listed. The next sweep starts
	// after it, and wraps to the first page once a page comes back short.
	cursor string
	// stoppedCursor is the same for the stopped-workload list (MU8).
	stoppedCursor string

	mu sync.Mutex
	// lastRead is when each RUNNING workload was last read successfully.
	lastRead map[string]time.Time
	// catchingUp holds the workloads whose Agent still has a backlog of
	// periods, so that one catch-up is one rejection row.
	catchingUp map[string]catchUp
	// pending holds workloads a round did not reach: the provider's share ran
	// out or it timed out. The next sweep reads them first.
	pending map[string]RunningWorkload
}

// catchUp is where the backlog of one workload stood at its last read.
type catchUp struct {
	at        time.Time
	periodEnd uint64
}

// NewCollector builds a collector; a non-positive interval uses
// DefaultCollectorInterval.
func NewCollector(lister CollectableWorkloadLister, fetch UsageFetcher, service *Service, interval time.Duration) *Collector {
	if interval <= 0 {
		interval = DefaultCollectorInterval
	}
	return &Collector{
		lister: lister, fetch: fetch, service: service, interval: interval,
		fetchTimeout:  collectorFetchTimeout,
		providerShare: collectorProviderShare,
		readSpacing:   collectorReadSpacing,
		now:           time.Now,
		lastRead:      make(map[string]time.Time),
		pending:       make(map[string]RunningWorkload),
		catchingUp:    make(map[string]catchUp),
	}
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

// Sweep runs one round. Retries of workloads the last round did not reach come
// first, then stopped workloads (MU6), then the next RUNNING batch. Providers
// are read independently, each within its share of the round (MU2). A
// workload not reached goes to the pending set. A failed or rejected summary
// is retried by a later sweep, and the per-workload sequence cursor makes a
// repeated summary idempotent.
func (c *Collector) Sweep(ctx context.Context) error {
	// More than two intervals since the last count is time the Control Plane was
	// not asking, so it does not count.
	if err := c.lister.CountFinalStatementWindows(ctx, 2*c.interval); err != nil {
		return err
	}
	stopped, err := c.lister.ListFinalStatementWorkloads(ctx, c.stoppedCursor, collectorBatch)
	if err != nil {
		return err
	}
	if len(stopped) < collectorBatch {
		c.stoppedCursor = ""
	} else {
		c.stoppedCursor = stopped[len(stopped)-1].WorkloadID
	}
	running, err := c.lister.ListRunningWorkloads(ctx, c.cursor, collectorBatch)
	if err != nil {
		return err
	}
	// MU10: a retry that the two lists do not hold is looked up by id.
	c.mu.Lock()
	var missing []string
	inLists := make(map[string]bool, len(stopped)+len(running))
	for _, workload := range stopped {
		inLists[workload.WorkloadID] = true
	}
	for _, workload := range running {
		inLists[workload.WorkloadID] = true
	}
	for id := range c.pending {
		if !inLists[id] {
			missing = append(missing, id)
		}
	}
	c.mu.Unlock()
	var found []RunningWorkload
	if len(missing) > 0 {
		found, err = c.lister.LookupWorkloads(ctx, missing)
		if err != nil {
			return err
		}
	}
	if len(running) < collectorBatch {
		c.cursor = ""
	} else {
		c.cursor = running[len(running)-1].WorkloadID
	}

	work := c.takeWork(stopped, running, found)
	if len(work) == 0 {
		return ctx.Err()
	}

	byProvider := make(map[string][]RunningWorkload)
	var order []string
	for _, workload := range work {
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
			c.readProvider(ctx, items, slots)
		}(byProvider[providerID])
	}
	wg.Wait()
	return ctx.Err()
}

// takeWork builds this round's list, retries first, and forgets read times
// that are older than the spacing.
func (c *Collector) takeWork(stopped, running, found []RunningWorkload) []RunningWorkload {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for id, at := range c.lastRead {
		if now.Sub(at) >= c.readSpacing {
			delete(c.lastRead, id)
		}
	}
	for id, last := range c.catchingUp {
		if now.Sub(last.at) >= c.readSpacing {
			delete(c.catchingUp, id)
		}
	}
	seen := make(map[string]bool)
	var work []RunningWorkload
	add := func(workload RunningWorkload) {
		if !seen[workload.WorkloadID] {
			seen[workload.WorkloadID] = true
			work = append(work, workload)
		}
	}
	// MU9: a retry is asked of the provider the fresh lists name now, never of
	// the one it was first put with. A retry no list names any more is dropped.
	fresh := make(map[string]RunningWorkload, len(stopped)+len(running)+len(found))
	for _, workload := range found {
		fresh[workload.WorkloadID] = workload
	}
	for _, workload := range stopped {
		fresh[workload.WorkloadID] = workload
	}
	for _, workload := range running {
		fresh[workload.WorkloadID] = workload
	}
	for id := range c.pending {
		if workload, ok := fresh[id]; ok {
			add(workload)
		}
		delete(c.pending, id)
	}
	for _, workload := range stopped {
		add(workload)
	}
	for _, workload := range running {
		if at, ok := c.lastRead[workload.WorkloadID]; ok && now.Sub(at) < c.readSpacing {
			continue
		}
		add(workload)
	}
	return work
}

// readProvider reads one provider's workloads in turn, within providerShare.
// It takes a connection slot only while reading, and stops at the first
// timeout, leaving the rest pending.
func (c *Collector) readProvider(ctx context.Context, items []RunningWorkload, slots chan struct{}) {
	shareCtx, cancel := context.WithTimeout(ctx, c.providerShare)
	defer cancel()
	for i, workload := range items {
		select {
		case slots <- struct{}{}:
		case <-shareCtx.Done():
			c.deferWorkloads(items[i:])
			slog.Warn("metering provider over its share before its reads started; the rest wait for the next round", "provider_id", workload.ProviderID)
			return
		}
		read := c.readCatchingUp(ctx, shareCtx, workload)
		<-slots
		if read.behind {
			// Still late after its reads for this round: first in the next.
			c.deferWorkloads(items[i : i+1])
		}
		if !read.timedOut && shareCtx.Err() == nil {
			// An ordinary error on one workload does not hold the rest of the
			// provider back: that workload comes round again on its own.
			continue
		}
		// The provider timed out, or its share ran out. A read that finished
		// is not repeated; anything else, this workload included, waits for the
		// next round.
		start := i
		if read.done {
			start = i + 1
		}
		c.deferWorkloads(items[start:])
		slog.Warn("metering provider over its share or timed out; the rest wait for the next round", "provider_id", workload.ProviderID)
		return
	}
}

// deferWorkloads puts workloads a round could not reach into the pending set,
// up to collectorPendingLimit.
func (c *Collector) deferWorkloads(items []RunningWorkload) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, workload := range items {
		if len(c.pending) >= collectorPendingLimit {
			slog.Warn("metering retry set is full; the oldest unreached workloads wait for the cursor", "limit", collectorPendingLimit)
			return
		}
		c.pending[workload.WorkloadID] = workload
	}
}

// readOutcome says how one read ended. done means the summary was fetched and
// handed to RecordUsage. timedOut means the Agent read hit the per-read limit.
// behind means the statement was too old and the Agent has later periods to
// hand over.
type readOutcome struct {
	done     bool
	timedOut bool
	behind   bool
}

// maxCatchUpReads bounds the reads of one workload in one round while its
// Agent has a backlog. Each read takes the Agent's next period.
const maxCatchUpReads = 24

// readCatchingUp reads one workload, and reads it again at once while its
// Agent has a backlog, up to maxCatchUpReads and within the provider's share.
func (c *Collector) readCatchingUp(ctx, shareCtx context.Context, workload RunningWorkload) readOutcome {
	read := c.collectOne(ctx, shareCtx, workload)
	for reads := 1; read.behind && reads < maxCatchUpReads && shareCtx.Err() == nil; reads++ {
		read = c.collectOne(ctx, shareCtx, workload)
	}
	return read
}

// collectOne reads and records one workload. Recording uses the parent context,
// so a provider's share running out never interrupts a write.
func (c *Collector) collectOne(ctx, shareCtx context.Context, workload RunningWorkload) readOutcome {
	fetchCtx, cancel := context.WithTimeout(shareCtx, c.fetchTimeout)
	response, err := c.fetch(fetchCtx, workload.ProviderID, workload.WorkloadID)
	timedOut := errors.Is(fetchCtx.Err(), context.DeadlineExceeded)
	cancel()
	if err != nil {
		slog.Warn("metering summary fetch failed; will retry on a later sweep", "workload_id", workload.WorkloadID, "provider_id", workload.ProviderID, "error", err)
		return readOutcome{timedOut: timedOut}
	}
	c.mu.Lock()
	previous, continuing := c.catchingUp[workload.WorkloadID]
	c.mu.Unlock()
	result, err := c.service.recordUsage(ctx, workload.ProviderID, response, continuing)
	if err != nil {
		slog.Error("metering summary could not be recorded", "workload_id", workload.WorkloadID, "provider_id", workload.ProviderID, "error", err)
		return readOutcome{done: true}
	}
	// A backlog is worked through only while each statement covers a period
	// after the one before it. Otherwise the usual spacing applies again.
	periodEnd := response.GetSummary().GetPeriodEnd()
	stalled := result.Behind && continuing && response.GetSummary().GetPeriodStart() < previous.periodEnd
	behind := result.Behind && !stalled
	// Only a recorded read starts the spacing clock, so a failed write is
	// retried on the next sweep rather than an hour later. Neither does a
	// late statement with more behind it: the workload stays due.
	c.mu.Lock()
	if behind {
		c.catchingUp[workload.WorkloadID] = catchUp{at: c.now(), periodEnd: periodEnd}
	} else {
		delete(c.catchingUp, workload.WorkloadID)
		c.lastRead[workload.WorkloadID] = c.now()
	}
	c.mu.Unlock()
	switch result.Outcome {
	case OutcomeAccepted, OutcomeDuplicate, OutcomeUnchanged:
	default:
		switch {
		case stalled:
			slog.Warn("metering backlog does not advance; the workload waits for its usual read", "workload_id", workload.WorkloadID, "provider_id", workload.ProviderID)
		case !behind || !continuing:
			slog.Warn("metering summary refused", "workload_id", workload.WorkloadID, "provider_id", workload.ProviderID, "outcome", result.Outcome.String())
		}
	}
	return readOutcome{done: true, behind: behind}
}
