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

// insertFairnessOwner creates the user row an owner_id refers to.
func insertFairnessOwner(t *testing.T, ctx context.Context, pool *pgxpool.Pool, owner string) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'fairness-test-owner')`, owner); err != nil {
		t.Fatal(err)
	}
}

// setOwnerAndProvider places a claimable workload with one owner on one provider.
func setOwnerAndProvider(t *testing.T, ctx context.Context, pool *pgxpool.Pool, workloadID, owner, provider string) {
	t.Helper()
	if _, err := pool.Exec(ctx, `UPDATE workloads SET owner_id=$2, provider_id=$3 WHERE workload_id=$1`, workloadID, owner, provider); err != nil {
		t.Fatal(err)
	}
}

// An owner holding one of a provider's slots gets no second one there, even when nobody else is due,
// until it releases the first. Another owner takes the slot instead.
func TestAnOwnerHasOneSlotPerProviderAtATime(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	ownerA, ownerB, provider := uuid.NewString(), uuid.NewString(), "provider-fairness"
	insertProvider(t, ctx, pool, provider)
	insertFairnessOwner(t, ctx, pool, ownerA)
	insertFairnessOwner(t, ctx, pool, ownerB)
	a1 := insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	setOwnerAndProvider(t, ctx, pool, a1, ownerA, provider)
	a2 := insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	setOwnerAndProvider(t, ctx, pool, a2, ownerA, provider)
	b1 := insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	setOwnerAndProvider(t, ctx, pool, b1, ownerB, provider)
	repository := workloadapi.NewPostgresRepository(pool)
	holding := workloadapi.ClaimScope{ExcludeOwnerProviders: []string{ownerA + "|" + provider}}

	first, err := repository.ClaimWork(ctx, "replica-a", time.Minute, workloadapi.ClaimScope{})
	if err != nil || first.WorkloadID != a1 {
		t.Fatalf("first claim = %s, %v; want the oldest workload %s", first.WorkloadID, err, a1)
	}
	second, err := repository.ClaimWork(ctx, "replica-a", time.Minute, holding)
	if err != nil || second.WorkloadID != b1 {
		t.Fatalf("with owner A holding a slot, claim = %s, %v; want owner B's %s", second.WorkloadID, err, b1)
	}
	if third, err := repository.ClaimWork(ctx, "replica-a", time.Minute, holding); !errors.Is(err, workloadapi.ErrNotFound) {
		t.Fatalf("owner A's second workload was claimed (%s, %v) while it holds the provider's slot", third.WorkloadID, err)
	}
	if err := repository.ReleaseClaim(ctx, first); err != nil {
		t.Fatal(err)
	}
	after, err := repository.ClaimWork(ctx, "replica-a", time.Minute, workloadapi.ClaimScope{})
	if err != nil || after.OwnerID != ownerA {
		t.Fatalf("after owner A released its slot, claim = %s (owner %s), %v; want one of owner A's workloads", after.WorkloadID, after.OwnerID, err)
	}
}

// A stop is never held back by the owner-provider rule, even when the other owner is due.
func TestAStopIsNeverHeldByTheOwnerProviderRule(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	ownerA, ownerB, provider := uuid.NewString(), uuid.NewString(), "provider-stop"
	insertProvider(t, ctx, pool, provider)
	insertFairnessOwner(t, ctx, pool, ownerA)
	insertFairnessOwner(t, ctx, pool, ownerB)
	stop := insertClaimableWorkload(t, ctx, pool, "STOPPING")
	setOwnerAndProvider(t, ctx, pool, stop, ownerA, provider)
	b1 := insertClaimableWorkload(t, ctx, pool, "REQUESTED")
	setOwnerAndProvider(t, ctx, pool, b1, ownerB, provider)
	repository := workloadapi.NewPostgresRepository(pool)

	got, err := repository.ClaimWork(ctx, "replica-a", time.Minute, workloadapi.ClaimScope{StopsOnly: true, ExcludeOwnerProviders: []string{ownerA + "|" + provider}})
	if err != nil || got.WorkloadID != stop {
		t.Fatalf("stop claim = %v, %v; want the stop %s", got.WorkloadID, err, stop)
	}
}

// A stop that is retried is not put behind a newer stop: stops are never deprioritised by retry age.
func TestARetriedStopIsNotPutBehindNewerStops(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	insertProvider(t, ctx, pool, "provider-stop-retry")
	owner := uuid.NewString()
	insertFairnessOwner(t, ctx, pool, owner)
	retried := insertClaimableWorkload(t, ctx, pool, "STOPPING")
	if _, err := pool.Exec(ctx, `UPDATE workloads SET owner_id=$2, provider_id='provider-stop-retry', attempt_count=2, next_attempt_at=now()-interval '1 minute', created_at=now()-interval '1 hour' WHERE workload_id=$1`, retried, owner); err != nil {
		t.Fatal(err)
	}
	newer := insertClaimableWorkload(t, ctx, pool, "STOPPING")
	setOwnerAndProvider(t, ctx, pool, newer, owner, "provider-stop-retry")
	repository := workloadapi.NewPostgresRepository(pool)
	got, err := repository.ClaimWork(ctx, "replica-a", time.Minute, workloadapi.ClaimScope{StopsOnly: true})
	if err != nil || got.WorkloadID != retried {
		t.Fatalf("stop claim = %s, %v; want the older retried stop %s, not %s", got.WorkloadID, err, retried, newer)
	}
}

// Workloads are claimed in the order they became due: a retry that became due earlier goes before a
// fresh workload created later, and a fresh workload created earlier than a retry's due time goes first.
func TestWorkloadsAreClaimedInTheOrderTheyBecameDue(t *testing.T) {
	for _, tc := range []struct {
		name      string
		retryDue  time.Duration
		wantRetry bool
	}{
		{name: "a retry due before a fresh workload was created goes first", retryDue: 40 * time.Minute, wantRetry: true},
		{name: "a fresh workload created before the retry was due goes first", retryDue: 10 * time.Minute, wantRetry: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, pool := newCapacityTestPool(t)
			insertProvider(t, ctx, pool, "provider-retry")
			retry := insertClaimableWorkload(t, ctx, pool, "REQUESTED")
			if _, err := pool.Exec(ctx, `UPDATE workloads SET state='LEASE_PENDING', provider_id='provider-retry', attempt_count=1, next_attempt_at=now()-make_interval(secs => $2), created_at=now()-interval '2 hours' WHERE workload_id=$1`, retry, tc.retryDue.Seconds()); err != nil {
				t.Fatal(err)
			}
			fresh := insertClaimableWorkload(t, ctx, pool, "REQUESTED")
			if _, err := pool.Exec(ctx, `UPDATE workloads SET created_at=now()-interval '30 minutes' WHERE workload_id=$1`, fresh); err != nil {
				t.Fatal(err)
			}
			repository := workloadapi.NewPostgresRepository(pool)
			got, err := repository.ClaimWork(ctx, "replica-a", time.Minute, workloadapi.ClaimScope{})
			if err != nil {
				t.Fatal(err)
			}
			want := fresh
			if tc.wantRetry {
				want = retry
			}
			if got.WorkloadID != want {
				t.Fatalf("claim = %s; want %s (retry %s, fresh %s)", got.WorkloadID, want, retry, fresh)
			}
		})
	}
}
