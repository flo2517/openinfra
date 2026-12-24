package workloadapi_test

import (
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/workloadapi"
)

// A busy refusal reschedules the workload without moving attempt_count, records when
// the wait began, and a later retry of another kind clears that start.
func TestRetryBusyKeepsTheAttemptCountAndTheWaitStart(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10)

	if err := repository.RetryBusy(ctx, item, "REGISTRAR_BUSY", "registrar busy", 0); err != nil {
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
	if err := repository.RetryBusy(ctx, reclaimed, "REGISTRAR_BUSY", "registrar busy again", 0); err != nil {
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

// With the event log on, one wait leaves one BUSY_WAIT entry: the first refusal starts it,
// and every further refusal of the same wait adds nothing.
func TestBusyWaitWritesOneEventPerWait(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	signer := newEventlogFakeSigner(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventLogRepository, signer)
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10)

	workerRound := item
	for round := 0; round < 3; round++ {
		if err := repository.RetryBusy(ctx, workerRound, "REGISTRAR_BUSY", "registrar busy", 0); err != nil {
			t.Fatalf("RetryBusy round %d: %v", round, err)
		}
		claimed, err := repository.ClaimNext(ctx, "worker-after-busy", time.Minute)
		if err != nil {
			t.Fatalf("ClaimNext round %d: %v", round, err)
		}
		workerRound = claimed
	}

	busy := 0
	for _, eventType := range readEventTypes(t, ctx, eventLogRepository, item.WorkloadID) {
		if strings.HasPrefix(eventType, "BUSY_WAIT:") {
			busy++
		}
	}
	if busy != 1 {
		t.Fatalf("three refusals of one wait wrote %d BUSY_WAIT entries, want 1", busy)
	}
}

// NL8: a wait counts only while the workload's error code is still REGISTRAR_BUSY. A
// success clears that code, so an old busy_since left behind must not start a new wait
// already past its limit: the next refusal starts a fresh one.
func TestAStaleWaitStartIsReplacedAfterASuccess(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10)

	if err := repository.RetryBusy(ctx, item, "REGISTRAR_BUSY", "registrar busy", 0); err != nil {
		t.Fatalf("RetryBusy: %v", err)
	}
	// Simulate the old wait, two hours back, and then a success: every success transition
	// sets error_code to NULL, which is what is recorded here.
	if _, err := pool.Exec(ctx, `UPDATE workloads SET busy_since = now() - interval '2 hours' WHERE workload_id = $1`, item.WorkloadID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE workloads SET error_code = NULL WHERE workload_id = $1`, item.WorkloadID); err != nil {
		t.Fatal(err)
	}
	if _, waiting, err := repository.BusyWaitSince(ctx, item.WorkloadID); err != nil || waiting {
		t.Fatalf("after a success the old wait still counts (waiting %v, err %v)", waiting, err)
	}

	// The next busy refusal starts a new wait now, not the two-hour-old one.
	claimed, err := repository.ClaimNext(ctx, "worker-after-success", time.Minute)
	if err != nil {
		t.Fatalf("ClaimNext: %v", err)
	}
	if err := repository.RetryBusy(ctx, claimed, "REGISTRAR_BUSY", "registrar busy again", 0); err != nil {
		t.Fatalf("RetryBusy after the success: %v", err)
	}
	since, waiting, err := repository.BusyWaitSince(ctx, item.WorkloadID)
	if err != nil || !waiting {
		t.Fatalf("BusyWaitSince after the new refusal = %v, %v, %v; want a wait", since, waiting, err)
	}
	if time.Since(since) > time.Minute {
		t.Fatalf("the new wait started %s ago, want now: the stale start was resumed", time.Since(since))
	}
}

// PQ6/PQ7: an Agent's busy refusal is recorded under its own code, and its wait is bounded by the
// same start as the registrar's, so the limit applies to it.
func TestAgentBusyRefusalIsRecordedAsAgentBusyAndKeepsItsWaitStart(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10)

	if err := repository.RetryBusy(ctx, item, "AGENT_BUSY", "this Agent has as many image pulls in progress as it allows", 0); err != nil {
		t.Fatalf("RetryBusy: %v", err)
	}
	_, errorCode, _, _, _, attemptCount := readFailureFields(t, ctx, pool, item.WorkloadID)
	if errorCode != "AGENT_BUSY" || attemptCount != 0 {
		t.Fatalf("error_code %q, attempt_count %d; want AGENT_BUSY and 0", errorCode, attemptCount)
	}
	since, waiting, err := repository.BusyWaitSince(ctx, item.WorkloadID)
	if err != nil || !waiting || time.Since(since) > time.Minute {
		t.Fatalf("BusyWaitSince = %v, %v, %v; want a recent Agent wait", since, waiting, err)
	}
	claimed, err := repository.ClaimNext(ctx, "worker-agent-busy", time.Minute)
	if err != nil {
		t.Fatalf("ClaimWork: %v", err)
	}
	if err := repository.RetryBusy(ctx, claimed, "AGENT_BUSY", "still busy", 0); err != nil {
		t.Fatalf("second RetryBusy: %v", err)
	}
	again, _, err := repository.BusyWaitSince(ctx, item.WorkloadID)
	if err != nil || !again.Equal(since) {
		t.Fatalf("the wait start moved from %v to %v; a busy wait keeps its start", since, again)
	}
	if err := repository.RetryBusy(ctx, claimed, "NOT_A_BUSY_CODE", "x", 0); err == nil {
		t.Fatal("a code that is not a busy code was accepted")
	}
}
