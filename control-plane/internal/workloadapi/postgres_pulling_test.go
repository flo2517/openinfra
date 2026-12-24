package workloadapi_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/workloadapi"
)

// CP2: while one deployment of an owner is pulling on a provider (its error_code is AGENT_PULLING),
// the owner's other deployments on that provider are not claimed. Stops are never held back, another
// owner is not held back, and the rule ends when the pulling deployment's marker is cleared.
func TestAnOwnersOtherDeploymentsWaitWhileOneIsPullingOnTheProvider(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	owner := insertOwner(t, ctx, pool)
	otherOwner := insertOwner(t, ctx, pool)
	provider := uuid.NewString()
	insertProvider(t, ctx, pool, provider)

	pulling := placeWorkload(t, ctx, pool, owner, provider, "DEPLOYING", "AGENT_PULLING")
	waiting := placeWorkload(t, ctx, pool, owner, provider, "LEASED", "")
	another := placeWorkload(t, ctx, pool, otherOwner, provider, "LEASED", "")
	stopping := placeWorkload(t, ctx, pool, owner, provider, "STOPPING", "")

	repository := workloadapi.NewPostgresRepository(pool)

	// A stop is never held back by the owner's pull: the stop-only claim takes it first.
	stop, err := repository.ClaimWork(ctx, "stopper", time.Minute, workloadapi.ClaimScope{StopsOnly: true})
	if err != nil || stop.WorkloadID != stopping {
		t.Fatalf("the owner's stop must be claimable while the pull runs, got %v (%v)", stop.WorkloadID, err)
	}

	claimed := map[string]bool{}
	for {
		item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
		if errors.Is(err, workloadapi.ErrNotFound) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		claimed[item.WorkloadID] = true
	}
	if claimed[waiting] {
		t.Fatalf("the owner's other deployment was claimed while its first is pulling on the provider")
	}
	if !claimed[pulling] || !claimed[another] {
		t.Fatalf("the pulling deployment and another owner's deployment must be claimed, got %v", claimed)
	}

	// The pull ends: its marker is cleared, and the owner's next deployment is claimable.
	if _, err := pool.Exec(ctx, `UPDATE workloads SET error_code=NULL WHERE workload_id=$1`, pulling); err != nil {
		t.Fatal(err)
	}
	item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
	if err != nil || item.WorkloadID != waiting {
		t.Fatalf("after the pull ends the owner's next deployment must be claimed, got %v (%v)", item.WorkloadID, err)
	}
}

// placeWorkload inserts a workload of owner on provider in state, with an error code when given.
func placeWorkload(t *testing.T, ctx context.Context, pool *pgxpool.Pool, owner, provider, state, errorCode string) string {
	t.Helper()
	// Inserted as REQUESTED, then placed: the schema needs a provider before a later state.
	id := insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	if _, err := pool.Exec(ctx,
		`UPDATE workloads SET state=$5, owner_id=$2, provider_id=$3, error_code=NULLIF($4,''), lease_id=$6 WHERE workload_id=$1`,
		id, owner, provider, errorCode, state, nextPlacedLeaseID.Add(1)); err != nil {
		t.Fatal(err)
	}
	return id
}

// nextPlacedLeaseID gives each placed workload its own lease id (lease_id is unique), counted up from
// a start that other tests' rows do not use.
var nextPlacedLeaseID atomic.Int64

func init() {
	nextPlacedLeaseID.Store(7_000_000_000 + time.Now().UnixNano()%1_000_000_000)
}
