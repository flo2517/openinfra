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
// The worker used to take one workload at a time. One slow deployment (an
// Agent that hangs pulling a bad image, for example) then delayed every other
// tenant's stop. Now:
//   - stops have their own reserved slots, and are claimed before any other
//     step, so a stop does not wait behind a deployment;
//   - the other steps share the remaining slots, and one owner may hold at
//     most perOwner of them, so one tenant cannot fill every slot;
//   - each claim is a database claim (see ClaimWork), so across replicas one
//     workload is worked on by one replica at a time; a claim is released when
//     its step ends, including at shutdown, so nothing stays claimed.
//
// A store without ClaimWork (only test doubles implement that) keeps the old
// behaviour: one step per tick, taken synchronously.

const (
	defaultStopSlots     = 2
	defaultWorkSlots     = 8
	defaultPerOwnerSlots = 4
)

// workClaimer is the claim with a scope; PostgresRepository implements it.
type workClaimer interface {
	ClaimWork(ctx context.Context, workerID string, lease time.Duration, scope workloadapi.ClaimScope) (workloadapi.Workload, error)
}

// claimReleaser gives a claim back when its step has ended.
type claimReleaser interface {
	ReleaseClaim(ctx context.Context, item workloadapi.Workload) error
}

type workerSlots struct {
	stops    chan struct{}
	work     chan struct{}
	perOwner int

	mu     sync.Mutex
	owners map[string]int
}

func newWorkerSlots(stops, work, perOwner int) *workerSlots {
	return &workerSlots{
		stops:    make(chan struct{}, stops),
		work:     make(chan struct{}, work),
		perOwner: perOwner,
		owners:   make(map[string]int),
	}
}

// SetConcurrency sets the number of reserved stop slots, the number of other
// slots, and the most slots one owner may hold. It must be called before Run.
func (w *Worker) SetConcurrency(stopSlots, workSlots, perOwner int) error {
	if stopSlots < 1 || workSlots < 1 || perOwner < 1 || perOwner > workSlots {
		return fmt.Errorf("concurrency needs stop slots >= 1, work slots >= 1 and 1 <= per-owner <= work slots, got %d, %d, %d", stopSlots, workSlots, perOwner)
	}
	w.slots = newWorkerSlots(stopSlots, workSlots, perOwner)
	return nil
}

func (s *workerSlots) start(owner string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.owners[owner]++
}

func (s *workerSlots) finish(owner string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owners[owner] <= 1 {
		delete(s.owners, owner)
		return
	}
	s.owners[owner]--
}

// capped lists the owners that already hold their full share of work slots.
func (s *workerSlots) capped() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var owners []string
	for owner, held := range s.owners {
		if held >= s.perOwner {
			owners = append(owners, owner)
		}
	}
	return owners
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
	// Stops first: each takes a reserved slot, so none waits behind a deployment.
	for w.startOne(ctx, inFlight, w.slots.stops, claimer, workloadapi.ClaimScope{StopsOnly: true}) {
	}
	for w.startOne(ctx, inFlight, w.slots.work, claimer, workloadapi.ClaimScope{ExcludeOwners: w.slots.capped()}) {
	}
}

// startOne claims one workload into a free slot and runs its step in its own
// goroutine. It reports false when no slot is free or nothing is due.
func (w *Worker) startOne(ctx context.Context, inFlight *sync.WaitGroup, slot chan struct{}, claimer workClaimer, scope workloadapi.ClaimScope) bool {
	select {
	case slot <- struct{}{}:
	default:
		return false
	}
	item, err := claimer.ClaimWork(ctx, w.workerID, w.claimDuration, scope)
	if err != nil {
		<-slot
		if !errors.Is(err, workloadapi.ErrNotFound) && !errors.Is(err, context.Canceled) {
			slog.Error("workload claim failed", "error", err)
		}
		return false
	}
	w.slots.start(item.OwnerID)
	inFlight.Add(1)
	go func() {
		defer inFlight.Done()
		defer func() { <-slot }()
		defer w.slots.finish(item.OwnerID)
		w.runClaimed(ctx, item)
	}()
	return true
}

// runClaimed runs one step and then releases the claim. The release uses its
// own context, so it still happens when ctx has ended for shutdown.
func (w *Worker) runClaimed(ctx context.Context, item workloadapi.Workload) {
	if err := w.processItem(ctx, item); err != nil && !errors.Is(err, workloadapi.ErrNotFound) && !errors.Is(err, context.Canceled) {
		slog.Error("workload orchestration step failed", "error", err)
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
