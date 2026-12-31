package orchestrator

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/workloadapi"
)

// Once a claim has expired, the worker that held it cannot renew it: the
// renewal is refused, so a step that outlived its claim stops rather than
// recording against a row another worker may now take.
func TestARenewalAfterTheClaimExpiredIsRefused(t *testing.T) {
	ctx, pool := newVolumeDispatchTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	ownerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'renew-owner')`, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state)
		VALUES ($1,$2,$3,$4,$5,'example.invalid/image','REQUESTED')`,
		uuid.NewString(), uuid.NewString(), ownerID, make([]byte, 32), []byte{}); err != nil {
		t.Fatal(err)
	}
	item, err := repository.ClaimNext(ctx, "crashed-worker", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if err := repository.RenewClaim(ctx, item, time.Minute); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("a renewal after the claim expired = %v, want ErrConflict", err)
	}
}

// The claim is short, so a crashed worker's row is taken back soon, and a stop
// has a slot of its own beside the general work.
func TestAClaimIsShortAndStopsAndWorkEachHaveSlots(t *testing.T) {
	worker := NewWorker(nil, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	if worker.claimDuration <= 0 || worker.claimDuration > 2*time.Minute {
		t.Fatalf("claim duration %s: a crashed worker's rows would wait too long to be taken back", worker.claimDuration)
	}
	if got := cap(worker.slots.stops.slots); got < 2 {
		t.Fatalf("stop slots = %d; a stop needs a worker of its own besides the general ones", got)
	}
	if got := cap(worker.slots.work.slots); got < 2 {
		t.Fatalf("work slots = %d; general steps need more than one worker", got)
	}
}

// renewalRecorder records the renewals a step's claim receives.
type renewalRecorder struct {
	PersistentStore
	mu     sync.Mutex
	leases []time.Duration
}

func (r *renewalRecorder) RenewClaim(_ context.Context, _ workloadapi.Workload, lease time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.leases = append(r.leases, lease)
	return nil
}

// A step that runs longer than its claim keeps renewing it, a third of the
// claim apart, each time for the full claim duration.
func TestAStepRenewsItsClaimWellInsideEachClaim(t *testing.T) {
	recorder := &renewalRecorder{}
	worker := NewWorker(recorder, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.claimDuration = 600 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	worker.keepClaim(ctx, workloadapi.Workload{WorkloadID: uuid.NewString()}, func() {})

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.leases) < 3 {
		t.Fatalf("renewals in 1.2s with a 600ms claim = %d, want at least 3 (one every 200ms)", len(recorder.leases))
	}
	for _, lease := range recorder.leases {
		if lease != worker.claimDuration {
			t.Fatalf("renewed for %s, want the claim duration %s", lease, worker.claimDuration)
		}
	}
}
