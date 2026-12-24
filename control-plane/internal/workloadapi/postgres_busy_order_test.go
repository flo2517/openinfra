package workloadapi_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/workloadapi"
)

// claimAll claims until nothing is claimable and returns the workloads it claimed, in claim order.
func claimAll(t *testing.T, ctx context.Context, repository *workloadapi.PostgresRepository) []string {
	t.Helper()
	var claimed []string
	for {
		item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
		if errors.Is(err, workloadapi.ErrNotFound) {
			return claimed
		}
		if err != nil {
			t.Fatal(err)
		}
		claimed = append(claimed, item.WorkloadID)
	}
}

// setBusy marks a placed workload as waiting for the Agent's pull limits since the given time.
func setBusy(t *testing.T, ctx context.Context, pool *pgxpool.Pool, workloadID string, since time.Time) {
	t.Helper()
	if _, err := pool.Exec(ctx, `UPDATE workloads SET error_code='AGENT_BUSY', busy_since=$2 WHERE workload_id=$1`, workloadID, since); err != nil {
		t.Fatal(err)
	}
}

// CP6: among the deployments waiting with AGENT_BUSY for one provider, only the first in order is asked.
// The next one is asked once the first one's wait has ended.
func TestOnlyTheFirstBusyDeploymentOfAProviderIsAsked(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	provider := uuid.NewString()
	insertProvider(t, ctx, pool, provider)
	first := placeWorkload(t, ctx, pool, insertOwner(t, ctx, pool), provider, "LEASED", "")
	second := placeWorkload(t, ctx, pool, insertOwner(t, ctx, pool), provider, "LEASED", "")
	third := placeWorkload(t, ctx, pool, insertOwner(t, ctx, pool), provider, "LEASED", "")
	now := time.Now()
	setBusy(t, ctx, pool, first, now.Add(-3*time.Minute))
	setBusy(t, ctx, pool, second, now.Add(-2*time.Minute))
	setBusy(t, ctx, pool, third, now.Add(-time.Minute))

	repository := workloadapi.NewPostgresRepository(pool)
	claimed := claimAll(t, ctx, repository)
	if len(claimed) != 1 || claimed[0] != first {
		t.Fatalf("only the first waiter in order may be asked, got %v (first is %s)", claimed, first)
	}

	// The first wait ends: its marker is cleared, and the next waiter in order is the one asked.
	if _, err := pool.Exec(ctx, `UPDATE workloads SET error_code=NULL WHERE workload_id=$1`, first); err != nil {
		t.Fatal(err)
	}
	claimed = claimAll(t, ctx, repository)
	if len(claimed) != 1 || claimed[0] != second {
		t.Fatalf("after the first wait ends the second waiter must be asked, got %v (second is %s)", claimed, second)
	}
}

// CP6: a deployment whose last pull was given up goes behind the other waiters of its provider, even
// when it has waited longer and was created first. The flag comes from the Agent's own text, on the
// retry path; a later retry with another code clears it.
func TestAGivenUpPullGoesBehindTheOtherWaitersOfItsProvider(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	provider := uuid.NewString()
	insertProvider(t, ctx, pool, provider)
	owner := insertOwner(t, ctx, pool)
	other := insertOwner(t, ctx, pool)
	given := placeWorkload(t, ctx, pool, owner, provider, "LEASED", "")
	repository := workloadapi.NewPostgresRepository(pool)

	// The Agent gave the pull up: the retry records it.
	item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
	if err != nil || item.WorkloadID != given {
		t.Fatalf("the deployment must be claimable, got %v (%v)", item.WorkloadID, err)
	}
	if err := repository.RetryLater(ctx, item, "AGENT_DEPLOY_FAILED", "the image pull of workload "+given+" moved 0 bytes a second, under 262144, while others waited; the place is given up", time.Second); err != nil {
		t.Fatal(err)
	}
	var flagged bool
	if err := pool.QueryRow(ctx, `SELECT pull_given_up FROM workloads WHERE workload_id=$1`, given).Scan(&flagged); err != nil || !flagged {
		t.Fatalf("the given-up pull must be recorded on the deployment, got %v (%v)", flagged, err)
	}

	// Its wait as a busy one is older than the other owner's, and it was created first. It still goes last.
	setBusy(t, ctx, pool, given, time.Now().Add(-3*time.Minute))
	if _, err := pool.Exec(ctx, `UPDATE workloads SET next_attempt_at=NULL WHERE workload_id=$1`, given); err != nil {
		t.Fatal(err)
	}
	later := placeWorkload(t, ctx, pool, other, provider, "LEASED", "")
	setBusy(t, ctx, pool, later, time.Now().Add(-time.Minute))

	claimed := claimAll(t, ctx, repository)
	if len(claimed) != 1 || claimed[0] != later {
		t.Fatalf("the deployment whose pull was given up must wait behind the other waiter, got %v (other is %s)", claimed, later)
	}

	// Another retry with another code clears the flag.
	if _, err := pool.Exec(ctx, `UPDATE workloads SET next_attempt_at=NULL, worker_lease_until=NULL, worker_id=NULL, error_code=NULL WHERE workload_id=$1`, given); err != nil {
		t.Fatal(err)
	}
	item, err = repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{ExcludeOwners: []string{other}})
	if err != nil || item.WorkloadID != given {
		t.Fatalf("the given-up deployment must be claimable once its owner's other waiter is out of the way, got %v (%v)", item.WorkloadID, err)
	}
	if err := repository.RetryLater(ctx, item, "PROVIDER_UNAVAILABLE", "the provider did not answer", time.Second); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT pull_given_up FROM workloads WHERE workload_id=$1`, given).Scan(&flagged); err != nil || flagged {
		t.Fatalf("a retry with another code must clear the given-up flag, got %v (%v)", flagged, err)
	}
}

// CP6: the order is per provider. A waiter of another provider is not held behind this one.
func TestABusyWaitOfAnotherProviderIsNotHeldBack(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	firstProvider := uuid.NewString()
	secondProvider := uuid.NewString()
	insertProvider(t, ctx, pool, firstProvider)
	insertProvider(t, ctx, pool, secondProvider)
	now := time.Now()
	onFirst := placeWorkload(t, ctx, pool, insertOwner(t, ctx, pool), firstProvider, "LEASED", "")
	onSecond := placeWorkload(t, ctx, pool, insertOwner(t, ctx, pool), secondProvider, "LEASED", "")
	setBusy(t, ctx, pool, onFirst, now.Add(-2*time.Minute))
	setBusy(t, ctx, pool, onSecond, now.Add(-time.Minute))

	claimed := claimAll(t, ctx, workloadapi.NewPostgresRepository(pool))
	if len(claimed) != 2 {
		t.Fatalf("each provider's first waiter must be asked, got %v", claimed)
	}
}

// CP15: a deployment of an owner whose image is downloading is not claimable now, so it must not hold the
// line of its provider. The owner's next busy waiter is first in order, but the rule for an owner with a
// pull in progress refuses it; another owner's waiter is still asked.
func TestAUnclaimableWaiterDoesNotHoldTheLineOfItsProvider(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	provider := uuid.NewString()
	insertProvider(t, ctx, pool, provider)
	ownerA := insertOwner(t, ctx, pool)
	ownerB := insertOwner(t, ctx, pool)

	downloading := placeWorkload(t, ctx, pool, ownerA, provider, "LEASED", "AGENT_PULLING")
	nextOfA := placeWorkload(t, ctx, pool, ownerA, provider, "LEASED", "AGENT_BUSY")
	setBusy(t, ctx, pool, nextOfA, time.Now().Add(-5*time.Minute))
	waiterB := placeWorkload(t, ctx, pool, ownerB, provider, "LEASED", "AGENT_BUSY")
	setBusy(t, ctx, pool, waiterB, time.Now().Add(-time.Minute))
	if _, err := pool.Exec(ctx, `UPDATE workloads SET next_attempt_at=NULL WHERE provider_id=$1`, provider); err != nil {
		t.Fatal(err)
	}

	repository := workloadapi.NewPostgresRepository(pool)
	claimed := claimAll(t, ctx, repository)
	if !slices.Contains(claimed, waiterB) {
		t.Fatalf("another owner's waiter must be asked while the first of the line cannot be claimed, got %v (downloading %s, waiter %s)", claimed, downloading, waiterB)
	}
	if slices.Contains(claimed, nextOfA) {
		t.Fatalf("the owner with a pull in progress must not be asked for a second place, got %v", claimed)
	}
}

// CP16: a deployment whose pull was given up is in the line too. It is counted (AGENT_DEPLOY_FAILED, not
// AGENT_BUSY), so before this rule it was claimed as soon as it was due, whatever waited for the provider.
func TestAGivenUpPullWaitsInTheLineOfItsProvider(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	provider := uuid.NewString()
	insertProvider(t, ctx, pool, provider)
	owner := insertOwner(t, ctx, pool)
	other := insertOwner(t, ctx, pool)
	given := placeWorkload(t, ctx, pool, owner, provider, "LEASED", "")
	repository := workloadapi.NewPostgresRepository(pool)

	item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
	if err != nil || item.WorkloadID != given {
		t.Fatalf("the deployment must be claimable, got %v (%v)", item.WorkloadID, err)
	}
	// A silent pull: the Agent's counted give-up text, the same one the Agent sends.
	if err := repository.RetryLater(ctx, item, "AGENT_DEPLOY_FAILED", "the image pull of workload "+given+" moved 0 bytes a second, under 262144, while others waited; the place is given up", time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE workloads SET next_attempt_at=NULL WHERE workload_id=$1`, given); err != nil {
		t.Fatal(err)
	}
	waiter := placeWorkload(t, ctx, pool, other, provider, "LEASED", "")
	setBusy(t, ctx, pool, waiter, time.Now().Add(-time.Minute))
	if _, err := pool.Exec(ctx, `UPDATE workloads SET next_attempt_at=NULL WHERE workload_id=$1`, waiter); err != nil {
		t.Fatal(err)
	}

	claimed := claimAll(t, ctx, repository)
	if !slices.Contains(claimed, waiter) || slices.Contains(claimed, given) {
		t.Fatalf("the given-up pull must wait behind the busy waiter of its provider, got %v (waiter %s, given %s)", claimed, waiter, given)
	}
}

// CP17: the given-up mark lasts until the deployment's next try. Claiming it for that try clears the mark,
// so a busy wait after that try ranks by its own wait, not behind the others.
func TestAGivenUpPullIsAtItsOwnPlaceOnTheNextTry(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	provider := uuid.NewString()
	insertProvider(t, ctx, pool, provider)
	owner := insertOwner(t, ctx, pool)
	given := placeWorkload(t, ctx, pool, owner, provider, "LEASED", "")
	repository := workloadapi.NewPostgresRepository(pool)

	item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
	if err != nil || item.WorkloadID != given {
		t.Fatalf("the deployment must be claimable, got %v (%v)", item.WorkloadID, err)
	}
	if err := repository.RetryLater(ctx, item, "AGENT_DEPLOY_FAILED", "the image pull of workload "+given+" moved 0 bytes a second, under 262144, while others waited; the place is given up", time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE workloads SET next_attempt_at=NULL WHERE workload_id=$1`, given); err != nil {
		t.Fatal(err)
	}
	next, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
	if err != nil || next.WorkloadID != given {
		t.Fatalf("the given-up deployment is asked on its next try, got %v (%v)", next.WorkloadID, err)
	}
	var flagged bool
	if err := pool.QueryRow(ctx, `SELECT pull_given_up FROM workloads WHERE workload_id=$1`, given).Scan(&flagged); err != nil || flagged {
		t.Fatalf("its next try clears the given-up mark, got %v (%v)", flagged, err)
	}
}
