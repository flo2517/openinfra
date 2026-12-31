package orchestrator

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
	"google.golang.org/protobuf/proto"
)

// lateChain makes its lease while something else happens to the workload.
type lateChain struct {
	during      func()
	scheduleErr error
	calls       int
	lookup      blockchainbridge.OrderLookup
	hash        [32]byte
	released    []uint64
}

const lateLeaseID = uint64(1)<<32 + 9

func (c *lateChain) OnChainSchedulingEnabled(context.Context) (bool, error) { return true, nil }

func (c *lateChain) ScheduleWorkload(_ context.Context, req blockchainbridge.ScheduleRequest) (blockchainbridge.ScheduledDecision, error) {
	c.calls++
	c.hash = req.WorkloadIDHash
	if c.during != nil {
		c.during()
	}
	return blockchainbridge.ScheduledDecision{LeaseID: lateLeaseID, Provider: chainAccount(3)}, c.scheduleErr
}

func (c *lateChain) LookupOrder(_ context.Context, hash [32]byte) (blockchainbridge.OrderLookup, error) {
	if hash != c.hash {
		return blockchainbridge.OrderLookup{}, errors.New("another order was looked up")
	}
	return c.lookup, nil
}

func (c *lateChain) ReleaseUnstartedLease(_ context.Context, leaseID uint64) (blockchainbridge.ReleaseResult, error) {
	c.released = append(c.released, leaseID)
	return blockchainbridge.ReleaseResult{Outcome: blockchainbridge.ReleaseReleased}, nil
}

func (c *lateChain) EndStoppedLease(context.Context, uint64, [32]byte, bool) (blockchainbridge.LeaseEnd, error) {
	return blockchainbridge.LeaseEnded, nil
}

func insertScheduling(t *testing.T, ctx context.Context, pool *pgxpool.Pool) (workloadID, ownerID string) {
	t.Helper()
	workloadID, ownerID = uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, $2)`, ownerID, ownerID); err != nil {
		t.Fatal(err)
	}
	definition, err := proto.Marshal(basicDefinition())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state)
		VALUES ($1,$2,$3,$4,$5,'example.invalid/image','SCHEDULING')`,
		workloadID, uuid.NewString(), ownerID, make([]byte, 32), definition); err != nil {
		t.Fatal(err)
	}
	return workloadID, ownerID
}

func openOrders(t *testing.T, ctx context.Context, repository *workloadapi.PostgresRepository) int {
	t.Helper()
	orders, err := repository.ListUnresolvedOrders(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	return len(orders)
}

// A stop that arrives while the order is under way ends the workload at once,
// and the lease that the order gets is given back.
func TestAStopWhileTheOrderIsUnderWayGivesItsLeaseBack(t *testing.T) {
	ctx, pool := newVolumeDispatchTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	workloadID, ownerID := insertScheduling(t, ctx, pool)

	chain := &lateChain{lookup: blockchainbridge.OrderLookup{Found: true, LeaseID: lateLeaseID, Provider: chainAccount(3), FinalizedBlock: 100}}
	chain.during = func() {
		if _, err := repository.RequestStop(ctx, workloadID, uuid.NewString(), ownerID, time.Now()); err != nil {
			t.Error(err)
		}
	}
	worker := NewWorker(repository, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.SetOnChainScheduler(chain)
	if err := worker.processOne(ctx); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("the order's step: err = %v, want ErrConflict", err)
	}
	if err := worker.processOne(ctx); err != nil {
		t.Fatalf("the stop's step: %v", err)
	}
	got, err := repository.Get(ctx, workloadID, ownerID)
	if err != nil || got.State != "STOPPED" {
		t.Fatalf("state = %q err = %v, want STOPPED", got.State, err)
	}

	janitor := NewLeaseJanitor(repository, chain, 0)
	for range 2 {
		if err := janitor.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(chain.released) != 1 || chain.released[0] != lateLeaseID {
		t.Fatalf("leases given back = %v, want exactly %d once", chain.released, lateLeaseID)
	}
	if got, err = repository.Get(ctx, workloadID, ownerID); err != nil || got.State != "STOPPED" {
		t.Fatalf("state after the sweep = %q err = %v, want STOPPED", got.State, err)
	}
	if n := openOrders(t, ctx, repository); n != 0 {
		t.Fatalf("%d orders still unresolved", n)
	}
}

// The last retry can end the workload FAILED with its order still under way.
func TestAnOrderThatOutlivesItsLastRetryGivesItsLeaseBack(t *testing.T) {
	ctx, pool := newVolumeDispatchTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	workloadID, ownerID := insertScheduling(t, ctx, pool)
	if _, err := pool.Exec(ctx, `UPDATE workloads SET attempt_count=9 WHERE workload_id=$1`, workloadID); err != nil {
		t.Fatal(err)
	}
	chain := &lateChain{scheduleErr: blockchainbridge.ErrScheduleNotFinalized, lookup: blockchainbridge.OrderLookup{Found: true, LeaseID: lateLeaseID, Provider: chainAccount(3)}}
	worker := NewWorker(repository, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.SetOnChainScheduler(chain)
	if err := worker.processOne(ctx); err == nil {
		t.Fatal("expected the last retry to report its cause")
	}
	if got, err := repository.Get(ctx, workloadID, ownerID); err != nil || got.State != "FAILED" {
		t.Fatalf("state = %q err = %v, want FAILED", got.State, err)
	}
	if err := NewLeaseJanitor(repository, chain, 0).Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(chain.released) != 1 || chain.released[0] != lateLeaseID {
		t.Fatalf("leases given back = %v, want %d", chain.released, lateLeaseID)
	}
}

// An order the chain has no answer for stays open until its transaction can no
// longer be included, counted in finalized blocks.
func TestAnOrderWithoutALeaseIsClosedOnlyWhenItCanNoLongerGetOne(t *testing.T) {
	ctx, pool := newVolumeDispatchTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	workloadID, ownerID := insertScheduling(t, ctx, pool)
	chain := &lateChain{scheduleErr: blockchainbridge.ErrScheduleNotFinalized, lookup: blockchainbridge.OrderLookup{FinalizedBlock: 100}}
	chain.during = func() {
		if _, err := repository.RequestStop(ctx, workloadID, uuid.NewString(), ownerID, time.Now()); err != nil {
			t.Error(err)
		}
	}
	worker := NewWorker(repository, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.SetOnChainScheduler(chain)
	_ = worker.processOne(ctx)
	if err := worker.processOne(ctx); err != nil {
		t.Fatal(err)
	}
	janitor := NewLeaseJanitor(repository, chain, 0)
	sweepAt := func(block uint64) int {
		t.Helper()
		chain.lookup.FinalizedBlock = block
		if err := janitor.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		return openOrders(t, ctx, repository)
	}
	// The step may still be signing: a block read now proves nothing.
	if sweepAt(5000) != 1 {
		t.Fatal("closed while its step could still sign")
	}
	if _, err := pool.Exec(ctx, `UPDATE workloads SET chain_order_sent_at=now()-interval '2 minutes' WHERE workload_id=$1`, workloadID); err != nil {
		t.Fatal(err)
	}
	for _, block := range []uint64{5001, 5001, 5001 + blockchainbridge.OrderLifeBlocks} {
		if sweepAt(block) != 1 {
			t.Fatalf("closed at block %d, while its transaction could still be included", block)
		}
	}
	if sweepAt(5002+blockchainbridge.OrderLifeBlocks) != 0 {
		t.Fatal("still open after its transaction's life")
	}
	if len(chain.released) != 0 {
		t.Fatalf("a lease was given back: %v", chain.released)
	}
}

// Nothing is sent for a workload whose claim is gone, or whose record failed.
func TestAnOrderThatCannotBeRecordedIsNotSent(t *testing.T) {
	for name, test := range map[string]struct {
		err    error
		action string
	}{
		"the workload was stopped": {workloadapi.ErrConflict, ""},
		"the database failed":      {errors.New("connection lost"), "retry"},
	} {
		t.Run(name, func(t *testing.T) {
			chain := &fakeOnChain{enabled: true}
			store := &recordingStore{item: schedulingItem(t, basicDefinition()), orderSentErr: test.err}
			if err := newOnChainWorker(store, chain).processOne(context.Background()); !errors.Is(err, test.err) {
				t.Fatalf("err = %v, want %v", err, test.err)
			}
			if len(chain.requests) != 0 {
				t.Fatal("an order was sent")
			}
			if store.action != test.action {
				t.Fatalf("action = %q, want %q", store.action, test.action)
			}
		})
	}
}
