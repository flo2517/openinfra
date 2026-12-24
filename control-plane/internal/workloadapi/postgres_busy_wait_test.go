package workloadapi_test

import (
	"testing"
	"time"

	"github.com/openinfra/network/internal/workloadapi"
)

// A busy refusal reschedules the workload without moving attempt_count, records when
// the wait began, and a later retry of another kind clears that start.
func TestRetryBusyKeepsTheAttemptCountAndTheWaitStart(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10)

	if err := repository.RetryBusy(ctx, item, "registrar busy", 0); err != nil {
		t.Fatalf("RetryBusy: %v", err)
	}
	state, errorCode, _, nextAttemptAt, workerID, attemptCount := readFailureFields(t, ctx, pool, item.WorkloadID)
	if state != "SCHEDULING" || errorCode != "REGISTRAR_BUSY" {
		t.Fatalf("state %q, error_code %q; want SCHEDULING and REGISTRAR_BUSY", state, errorCode)
	}
	if attemptCount != 0 {
		t.Fatalf("attempt_count = %d after a busy refusal, want 0", attemptCount)
	}
	if !nextAttemptAt.Valid || workerID.Valid {
		t.Fatal("a busy retry must schedule the next attempt and release the claim")
	}
	since, waiting, err := repository.BusyWaitSince(ctx, item.WorkloadID)
	if err != nil || !waiting || time.Since(since) > time.Minute {
		t.Fatalf("BusyWaitSince = %v, %v, %v; want a recent start", since, waiting, err)
	}

	// The second refusal of the same wait keeps the original start.
	reclaimed, err := repository.ClaimNext(ctx, "second-worker", time.Minute)
	if err != nil {
		t.Fatalf("ClaimNext: %v", err)
	}
	if reclaimed.WorkloadID != item.WorkloadID {
		t.Fatalf("claimed %q, want %q", reclaimed.WorkloadID, item.WorkloadID)
	}
	if err := repository.RetryBusy(ctx, reclaimed, "registrar busy again", 0); err != nil {
		t.Fatalf("second RetryBusy: %v", err)
	}
	again, _, err := repository.BusyWaitSince(ctx, item.WorkloadID)
	if err != nil || !again.Equal(since) {
		t.Fatalf("second refusal moved the wait start: %v, want %v (err %v)", again, since, err)
	}

	// Any other retry ends the wait.
	again2, err := repository.ClaimNext(ctx, "third-worker", time.Minute)
	if err != nil {
		t.Fatalf("ClaimNext: %v", err)
	}
	if err := repository.RetryLater(ctx, again2, "NO_CAPACITY", "other", 0); err != nil {
		t.Fatalf("RetryLater: %v", err)
	}
	if _, waiting, err := repository.BusyWaitSince(ctx, item.WorkloadID); err != nil || waiting {
		t.Fatalf("after a non-busy retry the wait is still open (waiting %v, err %v)", waiting, err)
	}
}
