package workloadapi_test

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/workloadapi"
)

// CP18: the Control Plane's busy limit counts the waiting time, not the download. A deployment whose Agent is
// downloading its image has no wait clock, so a long download cannot end as a failure.
func TestADownloadingDeploymentHasNoWaitClock(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	provider := uuid.NewString()
	insertProvider(t, ctx, pool, provider)
	owner := insertOwner(t, ctx, pool)
	id := placeWorkload(t, ctx, pool, owner, provider, "LEASED", "")
	repository := workloadapi.NewPostgresRepository(pool)

	item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
	if err != nil || item.WorkloadID != id {
		t.Fatalf("the deployment must be claimable, got %v (%v)", item.WorkloadID, err)
	}
	if err := repository.RetryBusy(ctx, item, "AGENT_PULLING", "the image pull for this deployment is in progress", time.Second); err != nil {
		t.Fatal(err)
	}
	if _, waiting, err := repository.BusyWaitSince(ctx, id); err != nil || waiting {
		t.Fatalf("a download keeps no wait clock, got waiting=%v (%v)", waiting, err)
	}
}

// CP18: a pull sent back after its download starts its wait now, so the limit counts only the wait. It goes
// behind the deployments that already wait for the provider.
func TestAPullSentBackStartsItsWaitNowAndGoesBehindTheWaiters(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	provider := uuid.NewString()
	insertProvider(t, ctx, pool, provider)
	owner := insertOwner(t, ctx, pool)
	other := insertOwner(t, ctx, pool)
	sentBack := placeWorkload(t, ctx, pool, owner, provider, "LEASED", "")
	repository := workloadapi.NewPostgresRepository(pool)

	item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
	if err != nil || item.WorkloadID != sentBack {
		t.Fatalf("the deployment must be claimable, got %v (%v)", item.WorkloadID, err)
	}
	if err := repository.RetryBusy(ctx, item, "AGENT_PULLING", "the image pull for this deployment is in progress", time.Second); err != nil {
		t.Fatal(err)
	}
	// The Agent's wait clock ten minutes back before the answer: the answer starts it again.
	if _, err := pool.Exec(ctx, `UPDATE workloads SET busy_since = now() - interval '10 minutes' WHERE workload_id=$1`, sentBack); err != nil {
		t.Fatal(err)
	}
	// The download took 80 minutes: the second clock started at its first refusal and must keep that time.
	if _, err := pool.Exec(ctx, `UPDATE workloads SET first_refusal_at = now() - interval '80 minutes' WHERE workload_id=$1`, sentBack); err != nil {
		t.Fatal(err)
	}
	// The Agent sends it back after its download, and a waiter that asked earlier is already in line.
	waiter := placeWorkload(t, ctx, pool, other, provider, "LEASED", "")
	setBusy(t, ctx, pool, waiter, time.Now().Add(-5*time.Minute))
	if _, err := pool.Exec(ctx, `UPDATE workloads SET next_attempt_at=NULL, worker_id=NULL, worker_lease_until=NULL WHERE provider_id=$1`, provider); err != nil {
		t.Fatal(err)
	}
	item, err = repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{ExcludeOwners: []string{other}})
	if err != nil || item.WorkloadID != sentBack {
		t.Fatalf("the sent-back deployment is claimed again, got %v (%v)", item.WorkloadID, err)
	}
	before := time.Now()
	if err := repository.RetryBusy(ctx, item, "AGENT_BUSY", "the Agent's image pulls are full; try again", time.Second); err != nil {
		t.Fatal(err)
	}
	since, waiting, err := repository.BusyWaitSince(ctx, sentBack)
	if err != nil || !waiting {
		t.Fatalf("the sent-back deployment waits, got waiting=%v (%v)", waiting, err)
	}
	if since.Before(before.Add(-10 * time.Second)) {
		t.Fatalf("the wait starts when it is sent back, not at its download's start: %v (sent back at %v)", since, before)
	}
	first, refused, err := repository.FirstRefusalSince(ctx, sentBack)
	if err != nil || !refused || first.After(before.Add(-79*time.Minute)) {
		t.Fatalf("the first refusal is kept, download included: %v (%v, refused %v)", first, err, refused)
	}
	if _, err := pool.Exec(ctx, `UPDATE workloads SET next_attempt_at=NULL, worker_id=NULL, worker_lease_until=NULL WHERE provider_id=$1`, provider); err != nil {
		t.Fatal(err)
	}
	claimed := claimAll(t, ctx, repository)
	if !slices.Contains(claimed, waiter) || slices.Contains(claimed, sentBack) {
		t.Fatalf("the sent-back deployment goes behind the waiter, got %v (waiter %s, sent back %s)", claimed, waiter, sentBack)
	}
}

// CP23: the second clock is cleared when the deployment starts running, so the 90 minutes of its waits do not
// reach its normal stop.
func TestTheSecondClockIsClearedWhenTheDeploymentStarts(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	provider := uuid.NewString()
	insertProvider(t, ctx, pool, provider)
	owner := insertOwner(t, ctx, pool)
	id := placeWorkload(t, ctx, pool, owner, provider, "DEPLOYING", "")
	repository := workloadapi.NewPostgresRepository(pool)

	item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
	if err != nil || item.WorkloadID != id {
		t.Fatalf("the deployment must be claimable, got %v (%v)", item.WorkloadID, err)
	}
	if err := repository.RetryBusy(ctx, item, "AGENT_PULLING", "the image pull for this deployment is in progress", time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE workloads SET first_refusal_at = now() - interval '2 hours', next_attempt_at=NULL WHERE workload_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	item, err = repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
	if err != nil || item.WorkloadID != id {
		t.Fatalf("the deployment is asked again, got %v (%v)", item.WorkloadID, err)
	}
	if err := repository.MarkRunning(ctx, item, "container-cp23"); err != nil {
		t.Fatal(err)
	}
	if _, refused, err := repository.FirstRefusalSince(ctx, id); err != nil || refused {
		t.Fatalf("a running deployment has no second clock, got refused %v (%v)", refused, err)
	}
}

// CP24: a heartbeat that sets a refused deployment RUNNING ends its second clock, as MarkRunning does. Otherwise
// a later deployment of the same workload would fail at its first busy answer.
func TestAHeartbeatThatRunsADeploymentEndsItsSecondClock(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	provider := uuid.NewString()
	insertProvider(t, ctx, pool, provider)
	owner := insertOwner(t, ctx, pool)
	id := placeWorkload(t, ctx, pool, owner, provider, "DEPLOYING", "")
	repository := workloadapi.NewPostgresRepository(pool)

	item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
	if err != nil || item.WorkloadID != id {
		t.Fatalf("the deployment must be claimable, got %v (%v)", item.WorkloadID, err)
	}
	if err := repository.RetryBusy(ctx, item, "AGENT_BUSY", "the Agent's image pulls are full; try again", time.Second); err != nil {
		t.Fatal(err)
	}
	if _, refused, err := repository.FirstRefusalSince(ctx, id); err != nil || !refused {
		t.Fatalf("the refusal starts the second clock, got refused %v (%v)", refused, err)
	}
	applied, err := repository.ReconcileFromAgent(ctx, id, provider, []string{"DEPLOYING"}, "RUNNING", "container-cp24", "")
	if err != nil || !applied {
		t.Fatalf("the heartbeat sets the deployment RUNNING: applied %v (%v)", applied, err)
	}
	if _, refused, err := repository.FirstRefusalSince(ctx, id); err != nil || refused {
		t.Fatalf("a deployment the heartbeat runs has no second clock, got refused %v (%v)", refused, err)
	}
}
