package orchestrator

import (
	"context"
	"errors"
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

// With every general worker stuck in a step, a stop is still processed: the
// stop worker is reserved for stops.
func TestAStopIsProcessedWhileEveryGeneralWorkerIsInAStep(t *testing.T) {
	ctx, pool := newVolumeDispatchTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	ownerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'reserved-owner')`, ownerID); err != nil {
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
	for range 6 {
		insert(time.Now().Add(-time.Minute))
	}

	store := gatedBeginScheduling{
		PostgresRepository: repository,
		entered:            make(chan struct{}, 8),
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

	for range worker.parallelism - 1 {
		select {
		case <-store.entered:
		case <-time.After(10 * time.Second):
			t.Fatal("the general workers did not all enter a step")
		}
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
			t.Fatalf("the stop stayed in state %q while every general worker was in a step", got.State)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// A step longer than its claim keeps the row: the working worker renews the
// claim, so another worker cannot take the row mid-step.
func TestAStepLongerThanItsClaimKeepsTheRow(t *testing.T) {
	ctx, pool := newVolumeDispatchTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	ownerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'renew-owner')`, ownerID); err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state)
		VALUES ($1,$2,$3,$4,$5,'example.invalid/image','REQUESTED')`,
		id, uuid.NewString(), ownerID, make([]byte, 32), []byte{}); err != nil {
		t.Fatal(err)
	}

	store := gatedBeginScheduling{
		PostgresRepository: repository,
		entered:            make(chan struct{}, 1),
		release:            make(chan struct{}),
	}
	worker := NewWorker(store, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.claimDuration = 2 * time.Second
	worker.renewInterval = 300 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- worker.processOne(ctx) }()
	select {
	case <-store.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the row was never claimed")
	}

	for _, wait := range []time.Duration{3 * time.Second, 1500 * time.Millisecond} {
		time.Sleep(wait)
		if _, err := repository.ClaimNext(ctx, "rival-worker", time.Minute); !errors.Is(err, workloadapi.ErrNotFound) {
			close(store.release)
			<-done
			t.Fatalf("another worker took a row whose step was still running (claim error: %v)", err)
		}
	}
	close(store.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A crashed worker stops renewing, so its row is taken back once the claim
// expires, and a renewal after that is refused.
func TestAClaimOfACrashedWorkerIsTakenBackOnceItExpires(t *testing.T) {
	ctx, pool := newVolumeDispatchTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	ownerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'crash-owner')`, ownerID); err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state)
		VALUES ($1,$2,$3,$4,$5,'example.invalid/image','REQUESTED')`,
		id, uuid.NewString(), ownerID, make([]byte, 32), []byte{}); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.ClaimNext(ctx, "crashed-worker", time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.ClaimNext(ctx, "rival-worker", time.Minute); !errors.Is(err, workloadapi.ErrNotFound) {
		t.Fatalf("the row was claimable before its claim expired: %v", err)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err := repository.ClaimNext(ctx, "rival-worker", time.Minute); err != nil {
		t.Fatalf("the expired claim was not taken back: %v", err)
	}
	if err := repository.RenewClaim(ctx, id, "crashed-worker", time.Minute); !errors.Is(err, workloadapi.ErrClaimLost) {
		t.Fatalf("a renewal after the claim expired = %v, want ErrClaimLost", err)
	}
}

// The claim is short, so a crash is taken back quickly, and the working worker
// renews it several times within one claim.
func TestAClaimIsShortAndRenewedWellInsideItsDuration(t *testing.T) {
	worker := NewWorker(nil, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	if worker.claimDuration > 2*time.Minute {
		t.Fatalf("claim duration %s: a crashed worker's rows would wait too long to be taken back", worker.claimDuration)
	}
	if worker.renewInterval*3 > worker.claimDuration {
		t.Fatalf("renewal every %s does not leave room inside the %s claim", worker.renewInterval, worker.claimDuration)
	}
	if worker.parallelism < 2 {
		t.Fatalf("parallelism = %d; a stop needs a worker of its own besides the general ones", worker.parallelism)
	}
}
