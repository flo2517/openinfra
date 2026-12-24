package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/openinfra/network/internal/workloadapi"
)

// Concurrency of the worker.
//
// The worker used to take one workload at a time, so one slow deployment (an
// Agent that hangs on a bad image or a lease that never activates) delayed
// every other tenant's stop. Now:
//   - stops have their own slots, claimed before any other step, so a stop does
//     not wait behind a deployment. One stop per owner and per provider at a time;
//   - the other steps share the remaining slots. One owner holds at most
//     perOwner of them and one provider at most perProvider, so neither one
//     tenant nor one provider can fill every slot;
//   - each claim is a database claim (see ClaimWork), so across replicas one
//     workload is worked on by one replica at a time. A step longer than one
//     claim renews it (see keepClaim). A claim is released when its step ends,
//     including at shutdown, unless the step's outcome could not be recorded,
//     in which case the claim expires on its own.
//
// A store without ClaimWork (only test doubles implement that) keeps the old
// behaviour: one step per tick, taken synchronously.

const (
	defaultStopSlots        = 2
	defaultWorkSlots        = 8
	defaultPerOwnerSlots    = 4
	defaultPerProviderSlots = 2
)

// workClaimer is the claim with a scope; PostgresRepository implements it.
type workClaimer interface {
	ClaimWork(ctx context.Context, workerID string, lease time.Duration, scope workloadapi.ClaimScope) (workloadapi.Workload, error)
}

// claimReleaser gives a claim back when its step has ended.
type claimReleaser interface {
	ReleaseClaim(ctx context.Context, item workloadapi.Workload) error
}

// claimRenewer extends a claim while its step is still running.
type claimRenewer interface {
	RenewClaim(ctx context.Context, item workloadapi.Workload, lease time.Duration) error
}

// slotPool is one set of slots with its per-owner and per-provider shares.
type slotPool struct {
	slots       chan struct{}
	ownerCap    int
	providerCap int

	mu        sync.Mutex
	owners    map[string]int
	providers map[string]int
	// pairs counts the slots held per "owner|provider", for the rule that an owner holding a
	// provider's slot waits there while another owner is waiting.
	pairs map[string]int
}

func newSlotPool(slots, ownerCap, providerCap int) *slotPool {
	return &slotPool{
		slots:       make(chan struct{}, slots),
		ownerCap:    ownerCap,
		providerCap: providerCap,
		owners:      make(map[string]int),
		providers:   make(map[string]int),
		pairs:       make(map[string]int),
	}
}

func ownerProviderKey(owner, provider string) string {
	return owner + "|" + provider
}

func (p *slotPool) start(owner, provider string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.owners[owner]++
	if provider != "" {
		p.providers[provider]++
		p.pairs[ownerProviderKey(owner, provider)]++
	}
}

func (p *slotPool) finish(owner, provider string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.owners[owner] <= 1 {
		delete(p.owners, owner)
	} else {
		p.owners[owner]--
	}
	if provider == "" {
		return
	}
	key := ownerProviderKey(owner, provider)
	if p.pairs[key] <= 1 {
		delete(p.pairs, key)
	} else {
		p.pairs[key]--
	}
	if p.providers[provider] <= 1 {
		delete(p.providers, provider)
	} else {
		p.providers[provider]--
	}
}

// heldOwnerProviders lists the "owner|provider" pairs that hold a slot now.
func (p *slotPool) heldOwnerProviders() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	pairs := make([]string, 0, len(p.pairs))
	for key := range p.pairs {
		pairs = append(pairs, key)
	}
	return pairs
}

// cappedOwners lists the owners that already hold their full share.
func (p *slotPool) cappedOwners() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var owners []string
	for owner, held := range p.owners {
		if held >= p.ownerCap {
			owners = append(owners, owner)
		}
	}
	return owners
}

// cappedProviders lists the providers that already hold their full share.
func (p *slotPool) cappedProviders() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var providers []string
	for provider, held := range p.providers {
		if held >= p.providerCap {
			providers = append(providers, provider)
		}
	}
	return providers
}

type workerSlots struct {
	stops *slotPool
	work  *slotPool
}

// newWorkerSlots gives the stops one slot per owner and per provider, and the
// other steps the shares given here.
func newWorkerSlots(stops, work, perOwner, perProvider int) *workerSlots {
	return &workerSlots{
		stops: newSlotPool(stops, 1, 1),
		work:  newSlotPool(work, perOwner, perProvider),
	}
}

// SetConcurrency sets the stop slots, the other slots, the most slots one owner
// may hold and the most one provider may hold. It must be called before Run.
func (w *Worker) SetConcurrency(stopSlots, workSlots, perOwner, perProvider int) error {
	if stopSlots < 1 || workSlots < 1 || perOwner < 1 || perOwner > workSlots || perProvider < 1 || perProvider > workSlots {
		return fmt.Errorf("concurrency needs stop slots >= 1, work slots >= 1 and 1 <= per-owner and per-provider <= work slots, got %d, %d, %d, %d", stopSlots, workSlots, perOwner, perProvider)
	}
	w.slots = newWorkerSlots(stopSlots, workSlots, perOwner, perProvider)
	return nil
}

// Run claims and works workloads until ctx ends. It returns only after every
// step it started has ended, and every claim it took has been released.
func (w *Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	var inFlight sync.WaitGroup
	defer inFlight.Wait()
	for {
		w.dispatch(ctx, &inFlight)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *Worker) dispatch(ctx context.Context, inFlight *sync.WaitGroup) {
	claimer, ok := w.store.(workClaimer)
	if !ok {
		if err := w.processOne(ctx); err != nil && !errors.Is(err, workloadapi.ErrNotFound) && !errors.Is(err, context.Canceled) {
			slog.Error("workload orchestration step failed", "error", err)
		}
		return
	}
	// Stops first: each takes a stop slot, so none waits behind a deployment.
	for w.startOne(ctx, inFlight, w.slots.stops, claimer, true) {
	}
	for w.startOne(ctx, inFlight, w.slots.work, claimer, false) {
	}
}

// startOne claims one workload into a free slot of pool and runs its step in
// its own goroutine. It reports false when no slot is free or nothing is due.
func (w *Worker) startOne(ctx context.Context, inFlight *sync.WaitGroup, pool *slotPool, claimer workClaimer, stopsOnly bool) bool {
	select {
	case pool.slots <- struct{}{}:
	default:
		return false
	}
	scope := workloadapi.ClaimScope{StopsOnly: stopsOnly, ExcludeOwners: pool.cappedOwners(), ExcludeProviders: pool.cappedProviders()}
	if !stopsOnly {
		// Stops are never held back by this rule: their scope does not carry it.
		scope.ExcludeOwnerProviders = pool.heldOwnerProviders()
	}
	item, err := claimer.ClaimWork(ctx, w.workerID, w.claimDuration, scope)
	if err != nil {
		<-pool.slots
		if !errors.Is(err, workloadapi.ErrNotFound) && !errors.Is(err, context.Canceled) {
			slog.Error("workload claim failed", "error", err)
		}
		return false
	}
	pool.start(item.OwnerID, item.ProviderID)
	inFlight.Add(1)
	go func() {
		defer inFlight.Done()
		defer func() { <-pool.slots }()
		defer pool.finish(item.OwnerID, item.ProviderID)
		w.runClaimed(ctx, item)
	}()
	return true
}

// runClaimed runs one step while keeping its claim, then releases the claim
// unless the step's outcome could not be recorded. The release uses its own
// context, so it still happens when ctx has ended for shutdown.
func (w *Worker) runClaimed(ctx context.Context, item workloadapi.Workload) {
	stepCtx, cancelStep := context.WithTimeout(ctx, w.stepLimit)
	renewed := make(chan struct{})
	go func() {
		defer close(renewed)
		w.keepClaim(stepCtx, item, cancelStep)
	}()
	err := w.processItem(stepCtx, item)
	cancelStep()
	<-renewed
	if err != nil && !errors.Is(err, workloadapi.ErrNotFound) && !errors.Is(err, context.Canceled) {
		slog.Error("workload orchestration step failed", "workload_id", item.WorkloadID, "error", logText(err.Error()))
	}
	// The claim is released when the step succeeded, when its retry or its
	// terminal failure was recorded, or at shutdown. Any other outcome is left
	// to expire, so the next pass does not run the same failing step again.
	var recorded recordedOutcome
	if err != nil && !errors.As(err, &recorded) && ctx.Err() == nil {
		slog.Error("workload step outcome not recorded; its claim is left to expire", "workload_id", item.WorkloadID)
		return
	}
	releaser, ok := w.store.(claimReleaser)
	if !ok {
		return
	}
	releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := releaser.ReleaseClaim(releaseCtx, item); err != nil {
		slog.Error("workload claim release failed", "workload_id", item.WorkloadID, "error", err)
	}
}

// keepClaim renews the claim a third of its duration while its step runs, so
// a step longer than one claim does not lose its workload to another replica.
// If the claim is lost, the step is cancelled: its own records would not apply.
func (w *Worker) keepClaim(ctx context.Context, item workloadapi.Workload, cancelStep context.CancelFunc) {
	renewer, ok := w.store.(claimRenewer)
	if !ok || w.claimDuration <= 0 {
		return
	}
	ticker := time.NewTicker(w.claimDuration / 3)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		renewCtx, cancelRenew := context.WithTimeout(ctx, 5*time.Second)
		err := renewer.RenewClaim(renewCtx, item, w.claimDuration)
		cancelRenew()
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("workload claim lost; its step is stopped", "workload_id", item.WorkloadID, "error", err)
				cancelStep()
			}
			return
		}
	}
}
