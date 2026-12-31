package workloadapi_test

import (
	"context"
	"crypto/sha256"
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

// quotaCandidate builds a fresh, valid REQUESTED row for owner, distinct
// from every other candidate by workload_id and request_id.
func quotaCandidate(owner string) workloadapi.Workload {
	requestID := uuid.NewString()
	hash := sha256.Sum256([]byte(requestID))
	now := time.Now().UTC()
	return workloadapi.Workload{
		WorkloadID:            uuid.NewString(),
		RequestID:             requestID,
		OwnerID:               owner,
		RequestHash:           hash,
		Definition:            []byte(`{"quota":true}`),
		Image:                 "example.invalid/image@sha256:" + fmt.Sprintf("%064d", 0),
		State:                 "REQUESTED",
		CreatedAt:             now,
		UpdatedAt:             now,
		ReservedCPUMillicores: 100,
		ReservedRAMMB:         64,
		ReservedStorageGB:     1,
	}
}

func countActiveWorkloads(t *testing.T, ctx context.Context, pool *pgxpool.Pool, owner string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM workloads WHERE owner_id=$1 AND state NOT IN ('STOPPED','COMPLETED','FAILED')`, owner).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestPostgresQuotaRaceNeverOvercommits submits far more parallel
// workloads than the limit for one owner and asserts that exactly the
// limit commits. A check-then-insert without the owner-scoped lock fails
// this test by admitting extra rows.
func TestPostgresQuotaRaceNeverOvercommits(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	owner := insertOwner(t, ctx, pool)
	const limit, attempts = 16, 48

	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		admitted   int
		refused    int
		unexpected []error
	)
	start := make(chan struct{})
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := repository.CreateOrGet(ctx, quotaCandidate(owner), limit)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				admitted++
			case errors.Is(err, workloadapi.ErrQuotaExceeded):
				refused++
			default:
				unexpected = append(unexpected, err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if len(unexpected) > 0 {
		t.Fatalf("unexpected errors: %v", unexpected)
	}
	if admitted != limit || refused != attempts-limit {
		t.Fatalf("admitted=%d refused=%d, want admitted=%d refused=%d", admitted, refused, limit, attempts-limit)
	}
	if got := countActiveWorkloads(t, ctx, pool, owner); got != limit {
		t.Fatalf("stored active workloads=%d, want %d", got, limit)
	}
}

// TestPostgresQuotaCountsOnlyNonTerminalWorkloads checks that a STOPPED,
// COMPLETED or FAILED workload releases its slot, and a STOPPING one still
// holds it.
func TestPostgresQuotaCountsOnlyNonTerminalWorkloads(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	owner := insertOwner(t, ctx, pool)
	const limit = 2

	first := quotaCandidate(owner)
	if _, err := repository.CreateOrGet(ctx, first, limit); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), limit); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), limit); !errors.Is(err, workloadapi.ErrQuotaExceeded) {
		t.Fatalf("third active workload: err=%v, want ErrQuotaExceeded", err)
	}

	// A stop in progress still counts as active.
	if _, err := pool.Exec(ctx, `UPDATE workloads SET state='STOPPING' WHERE workload_id=$1`, first.WorkloadID); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), limit); !errors.Is(err, workloadapi.ErrQuotaExceeded) {
		t.Fatalf("STOPPING workload should still hold its slot: err=%v", err)
	}

	// A completed stop frees the slot.
	if _, err := pool.Exec(ctx, `UPDATE workloads SET state='STOPPED' WHERE workload_id=$1`, first.WorkloadID); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), limit); err != nil {
		t.Fatalf("slot freed by STOPPED should admit a workload: %v", err)
	}
	if got := countActiveWorkloads(t, ctx, pool, owner); got != limit {
		t.Fatalf("active=%d, want %d", got, limit)
	}

}

// TestPostgresQuotaReplayAtLimitDoesNotConsumeOrRefuse checks that an
// idempotent replay at the limit returns the stored row and that a replay
// with a different hash is still a conflict, not a quota refusal.
func TestPostgresQuotaReplayAtLimitDoesNotConsumeOrRefuse(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	owner := insertOwner(t, ctx, pool)
	const limit = 1

	original := quotaCandidate(owner)
	if _, err := repository.CreateOrGet(ctx, original, limit); err != nil {
		t.Fatal(err)
	}
	replayed, err := repository.CreateOrGet(ctx, original, limit)
	if err != nil {
		t.Fatalf("replay at the limit: %v", err)
	}
	if replayed.WorkloadID != original.WorkloadID {
		t.Fatal("replay returned another workload")
	}

	tampered := original
	tampered.RequestHash = sha256.Sum256([]byte("different"))
	if _, err := repository.CreateOrGet(ctx, tampered, limit); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("replay with a different hash: err=%v, want ErrConflict", err)
	}
	if got := countActiveWorkloads(t, ctx, pool, owner); got != 1 {
		t.Fatalf("active=%d, want 1", got)
	}
}

// TestPostgresQuotaIsPerOwner checks one owner at the limit does not block
// another owner.
func TestPostgresQuotaIsPerOwner(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	full := insertOwner(t, ctx, pool)
	other := insertOwner(t, ctx, pool)
	const limit = 1

	if _, err := repository.CreateOrGet(ctx, quotaCandidate(full), limit); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(full), limit); !errors.Is(err, workloadapi.ErrQuotaExceeded) {
		t.Fatalf("full owner: err=%v", err)
	}
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(other), limit); err != nil {
		t.Fatalf("other owner refused by someone else's quota: %v", err)
	}
}

func TestPostgresCreateOrGetRejectsAnInvalidLimitOrMissingOwner(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	owner := insertOwner(t, ctx, pool)
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), 0); err == nil {
		t.Fatal("limit 0 accepted")
	}
	noOwner := quotaCandidate("")
	if _, err := repository.CreateOrGet(ctx, noOwner, 16); err == nil {
		t.Fatal("submission without an owner accepted")
	}
}

// TestPostgresQuotaTreatsCompletedAsTerminal checks that a workload which ran
// to completion does not hold a slot. COMPLETED needs a provider, lease and
// container under the schema's CHECK constraints, so the row is seeded whole.
func TestPostgresQuotaTreatsCompletedAsTerminal(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	owner := insertOwner(t, ctx, pool)
	const limit = 1

	provider := strings.Repeat("ab", 32)
	insertProvider(t, ctx, pool, provider)
	leaseID := time.Now().UnixNano() % 1_000_000_000_000
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state,
		                        provider_id, lease_id, container_id, reserved_cpu_millicores, reserved_ram_mb, reserved_storage_gb)
		VALUES ($1,$2,$3,$4,$5,$6,'COMPLETED',$7,$8,'container-completed',100,64,1)`,
		uuid.NewString(), uuid.NewString(), owner, make([]byte, 32), []byte{1},
		"example.invalid/image@sha256:"+fmt.Sprintf("%064d", 0), provider, leaseID); err != nil {
		t.Fatal(err)
	}
	if got := countActiveWorkloads(t, ctx, pool, owner); got != 0 {
		t.Fatalf("active=%d after a COMPLETED workload, want 0", got)
	}
	if _, err := repository.CreateOrGet(ctx, quotaCandidate(owner), limit); err != nil {
		t.Fatalf("a COMPLETED workload must not hold the only slot: %v", err)
	}
}

// A project's workload limit counts requests still being scheduled, across its owners, and is checked in the same
// transaction as the insert: the second owner's submission in the project is refused while the first is REQUESTED.
func TestPostgresProjectWorkloadLimitCountsRequestedAcrossOwners(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	projectID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO projects (project_id, name, enabled) VALUES ($1, $2, true)`, projectID, "limit-"+projectID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO project_quotas (project_id, max_cpu_millicores, max_ram_mb, max_storage_gb, max_workloads, updated_at) VALUES ($1, 100000, 100000, 1000, 1, now())`, projectID); err != nil {
		t.Fatal(err)
	}
	first := quotaCandidate(insertOwner(t, ctx, pool))
	first.ProjectID = projectID
	if _, err := repository.CreateOrGet(ctx, first, 10); err != nil {
		t.Fatal(err)
	}
	second := quotaCandidate(insertOwner(t, ctx, pool))
	second.ProjectID = projectID
	if _, err := repository.CreateOrGet(ctx, second, 10); !errors.Is(err, workloadapi.ErrQuotaExceeded) {
		t.Fatalf("second owner past the project's workload limit: err=%v", err)
	}
}

// Submissions of several owners in one project at the same time take no more than the project's places.
func TestPostgresProjectWorkloadLimitHoldsUnderConcurrentSubmissions(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	projectID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO projects (project_id, name, enabled) VALUES ($1, $2, true)`, projectID, "limit-"+projectID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO project_quotas (project_id, max_cpu_millicores, max_ram_mb, max_storage_gb, max_workloads, updated_at) VALUES ($1, 100000, 100000, 1000, 2, now())`, projectID); err != nil {
		t.Fatal(err)
	}
	answers := make(chan error, 8)
	for range cap(answers) {
		candidate := quotaCandidate(insertOwner(t, ctx, pool))
		candidate.ProjectID = projectID
		go func() {
			_, err := repository.CreateOrGet(ctx, candidate, 10)
			answers <- err
		}()
	}
	accepted := 0
	for range cap(answers) {
		if err := <-answers; err == nil {
			accepted++
		} else if !errors.Is(err, workloadapi.ErrQuotaExceeded) {
			t.Fatal(err)
		}
	}
	if accepted != 2 {
		t.Fatalf("%d submissions accepted, want 2", accepted)
	}
}
