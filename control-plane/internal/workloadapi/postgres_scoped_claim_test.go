package workloadapi_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/workloadapi"
)

func insertClaimableWorkload(t *testing.T, ctx context.Context, pool *pgxpool.Pool, state string) string {
	t.Helper()
	workloadID := uuid.NewString()
	_, err := pool.Exec(ctx, `INSERT INTO workloads (workload_id,request_id,request_hash,definition,image,state) VALUES ($1,$2,$3,$4,$5,$6)`,
		workloadID, uuid.NewString(), make([]byte, 32), []byte{1}, "example.invalid/image@sha256:"+fmt.Sprintf("%064d", 0), state)
	if err != nil {
		t.Fatal(err)
	}
	return workloadID
}

// Two replicas claiming at the same time never get the same workload, and
// together they get every workload exactly once.
func TestTwoReplicasNeverClaimTheSameWorkload(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	const total = 60
	for range total {
		insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	}

	var mu sync.Mutex
	seen := map[string]int{}
	var wg sync.WaitGroup
	for _, replica := range []string{"replica-a", "replica-b"} {
		repository := workloadapi.NewPostgresRepository(pool)
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					item, err := repository.ClaimWork(ctx, replica, time.Minute, workloadapi.ClaimScope{})
					if errors.Is(err, workloadapi.ErrNotFound) {
						return
					}
					if err != nil {
						t.Error(err)
						return
					}
					mu.Lock()
					seen[item.WorkloadID]++
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()

	if len(seen) != total {
		t.Fatalf("claimed %d distinct workloads, want %d", len(seen), total)
	}
	for id, count := range seen {
		if count != 1 {
			t.Fatalf("workload %s was claimed %d times", id, count)
		}
	}
}

// A stop-only claim takes STOPPING workloads and never a deployment.
func TestStopsOnlyClaimTakesNoDeployment(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	stopID := insertClaimableWorkload(t, ctx, pool, "STOPPING")
	repository := workloadapi.NewPostgresRepository(pool)

	item, err := repository.ClaimWork(ctx, "stopper", time.Minute, workloadapi.ClaimScope{StopsOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if item.WorkloadID != stopID {
		t.Fatalf("stop-only claim took %s, want the STOPPING workload %s", item.WorkloadID, stopID)
	}
	if _, err := repository.ClaimWork(ctx, "stopper", time.Minute, workloadapi.ClaimScope{StopsOnly: true}); !errors.Is(err, workloadapi.ErrNotFound) {
		t.Fatalf("second stop-only claim returned %v, want ErrNotFound", err)
	}
}

// Releasing a claim makes the workload claimable again, but only by the worker
// that still holds it.
func TestReleaseClaimMakesWorkloadClaimableAgain(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	workloadID := insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	repository := workloadapi.NewPostgresRepository(pool)

	item, err := repository.ClaimWork(ctx, "worker-1", time.Minute, workloadapi.ClaimScope{})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.ReleaseClaim(ctx, workloadapi.Workload{WorkloadID: workloadID, WorkerID: "someone-else"}); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.ClaimWork(ctx, "worker-2", time.Minute, workloadapi.ClaimScope{}); !errors.Is(err, workloadapi.ErrNotFound) {
		t.Fatalf("a release by another worker freed the claim: %v", err)
	}
	if err := repository.ReleaseClaim(ctx, item); err != nil {
		t.Fatal(err)
	}
	again, err := repository.ClaimWork(ctx, "worker-2", time.Minute, workloadapi.ClaimScope{})
	if err != nil {
		t.Fatalf("workload not claimable after release: %v", err)
	}
	if again.WorkloadID != workloadID {
		t.Fatalf("claimed %s, want %s", again.WorkloadID, workloadID)
	}
}

// A release by a step that lost its claim does not clear the claim that
// replaced it, even when the new claim is held under the same worker id.
func TestAnEarlierStepsReleaseCannotClearALaterClaim(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	workloadID := insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	repository := workloadapi.NewPostgresRepository(pool)

	first, err := repository.ClaimWork(ctx, "worker-1", time.Minute, workloadapi.ClaimScope{})
	if err != nil {
		t.Fatal(err)
	}
	// A stop takes the workload over: its claim is cleared and the version moves on.
	if _, err := pool.Exec(ctx, `UPDATE workloads SET worker_id=NULL, worker_lease_until=NULL, version=version+1 WHERE workload_id=$1`, workloadID); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.ClaimWork(ctx, "worker-1", time.Minute, workloadapi.ClaimScope{}); err != nil {
		t.Fatal(err)
	}
	if err := repository.ReleaseClaim(ctx, first); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.ClaimWork(ctx, "worker-2", time.Minute, workloadapi.ClaimScope{}); !errors.Is(err, workloadapi.ErrNotFound) {
		t.Fatalf("an earlier step's release cleared the later claim: %v", err)
	}
}

// An error text from an Agent is stored even when it holds a NUL byte, invalid
// UTF-8, or more characters than the row keeps.
func TestStoredErrorTextIsAcceptedWhenItHasNULInvalidUTF8OrIsLong(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	workloadID := insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	repository := workloadapi.NewPostgresRepository(pool)
	item, err := repository.ClaimWork(ctx, "worker-1", time.Minute, workloadapi.ClaimScope{})
	if err != nil {
		t.Fatal(err)
	}
	message := "a\x00b\xff" + strings.Repeat("\u00e9", 600)
	if err := repository.RetryLater(ctx, item, "AGENT_DEPLOY_FAILED", message, time.Second); err != nil {
		t.Fatalf("the retry was refused: %v", err)
	}
	var length int
	if err := pool.QueryRow(ctx, `SELECT char_length(last_error) FROM workloads WHERE workload_id=$1`, workloadID).Scan(&length); err != nil {
		t.Fatal(err)
	}
	if length != 512 {
		t.Fatalf("stored %d characters, want 512", length)
	}
}

// Only the holder of a claim can renew it.
func TestOnlyTheHolderCanRenewAClaim(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	repository := workloadapi.NewPostgresRepository(pool)
	item, err := repository.ClaimWork(ctx, "worker-1", time.Minute, workloadapi.ClaimScope{})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.RenewClaim(ctx, item, time.Minute); err != nil {
		t.Fatalf("the holder could not renew: %v", err)
	}
	other := item
	other.WorkerID = "worker-2"
	if err := repository.RenewClaim(ctx, other, time.Minute); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("another worker renewed the claim: %v", err)
	}
}

// A stop starts the attempt count again, so failed attempts from a slow lease
// do not count against the stop that follows.
func TestAStopStartsTheAttemptCountAgain(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	owner := insertOwner(t, ctx, pool)
	workloadID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO workloads (workload_id,request_id,owner_id,request_hash,definition,image,state,attempt_count) VALUES ($1,$2,$3,$4,$5,$6,'REQUESTED',5)`,
		workloadID, uuid.NewString(), owner, make([]byte, 32), []byte{1}, "example.invalid/image@sha256:"+fmt.Sprintf("%064d", 0)); err != nil {
		t.Fatal(err)
	}
	repository := workloadapi.NewPostgresRepository(pool)
	stopped, err := repository.RequestStop(ctx, workloadID, uuid.NewString(), owner, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if stopped.AttemptCount != 0 {
		t.Fatalf("attempt count after a stop = %d, want 0", stopped.AttemptCount)
	}
}
