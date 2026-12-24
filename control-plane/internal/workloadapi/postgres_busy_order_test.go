package workloadapi_test

import (
	"context"
	"errors"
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
