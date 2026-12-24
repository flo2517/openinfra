package orchestrator

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/workloadapi"
)

// A stop claimed behind an older row waits for that row's whole step: a
// stopped container keeps running and costing until its stop is processed.
// The claim order puts stops first.
func TestAStopIsClaimedBeforeAnOlderQueuedRow(t *testing.T) {
	ctx, pool := newVolumeDispatchTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	ownerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'claim-order-owner')`, ownerID); err != nil {
		t.Fatal(err)
	}
	insert := func(createdAt time.Time) string {
		t.Helper()
		id := uuid.NewString()
		if _, err := pool.Exec(ctx, `
			INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state, created_at)
			VALUES ($1,$2,$3,$4,$5,'example.invalid/image','REQUESTED',$6)`,
			id, uuid.NewString(), ownerID, make([]byte, 32), []byte{}, createdAt); err != nil {
			t.Fatal(err)
		}
		return id
	}
	older := insert(time.Now().Add(-time.Minute))
	stopped := insert(time.Now())
	if _, err := repository.RequestStop(ctx, stopped, uuid.NewString(), ownerID, time.Now()); err != nil {
		t.Fatal(err)
	}

	claimed, err := repository.ClaimNext(ctx, "claim-order-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if claimed.WorkloadID != stopped || claimed.State != "STOPPING" {
		got, _ := repository.Get(ctx, older, ownerID)
		t.Fatalf("claimed %s in state %s; want the stop %s first (older queued row state %q)", claimed.WorkloadID, claimed.State, stopped, got.State)
	}
}

// gatedBeginScheduling holds one row inside its first step until release is
// closed, the way a slow chain or Agent call does.
type gatedBeginScheduling struct {
	*workloadapi.PostgresRepository
	entered chan struct{}
	release chan struct{}
}

func (g gatedBeginScheduling) BeginScheduling(ctx context.Context, item workloadapi.Workload) error {
	select {
	case g.entered <- struct{}{}:
	default:
	}
	<-g.release
	return g.PostgresRepository.BeginScheduling(ctx, item)
}

// While one row is still inside a slow step, a stop that arrives afterwards is
// processed by another worker goroutine. With one goroutine it waits for the
// slow step to end.
func TestAStopIsProcessedWhileAnotherRowIsInAStepThatIsStillRunning(t *testing.T) {
	ctx, pool := newVolumeDispatchTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	ownerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'parallel-owner')`, ownerID); err != nil {
		t.Fatal(err)
	}
	insert := func(createdAt time.Time) string {
		t.Helper()
		id := uuid.NewString()
		if _, err := pool.Exec(ctx, `
			INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state, created_at)
			VALUES ($1,$2,$3,$4,$5,'example.invalid/image','REQUESTED',$6)`,
			id, uuid.NewString(), ownerID, make([]byte, 32), []byte{}, createdAt); err != nil {
			t.Fatal(err)
		}
		return id
	}
	insert(time.Now().Add(-time.Minute))

	store := gatedBeginScheduling{
		PostgresRepository: repository,
		entered:            make(chan struct{}, 1),
		release:            make(chan struct{}),
	}
	worker := NewWorker(store, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		worker.Run(runCtx)
		close(done)
	}()
	defer func() {
		close(store.release)
		cancel()
		<-done
	}()

	select {
	case <-store.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the slow row was never claimed")
	}

	stopped := insert(time.Now())
	if _, err := repository.RequestStop(ctx, stopped, uuid.NewString(), ownerID, time.Now()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		got, err := repository.Get(ctx, stopped, ownerID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State == "STOPPED" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stop stayed in state %q while another row was still in a step", got.State)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// One pass over a DEPLOYING row can take the deploy wait and then the
// activation wait. A claim must outlast that, or a second worker can take the
// row while the first is still in it.
func TestAClaimOutlastsOneWorstCasePassOverARow(t *testing.T) {
	worker := NewWorker(nil, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worstPass := deployStepTimeout + leaseActiveTimeout
	if worker.claimDuration <= worstPass {
		t.Fatalf("claim duration %s does not outlast one worst-case pass (%s)", worker.claimDuration, worstPass)
	}
	if worker.parallelism < 2 {
		t.Fatalf("parallelism = %d; a stop must be able to run while another row is in a step", worker.parallelism)
	}
}
