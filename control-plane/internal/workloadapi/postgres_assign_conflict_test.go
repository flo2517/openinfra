package workloadapi_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/workloadapi"
)

// hookSigner calls onSign before each signature, which AssignLease makes in the
// middle of its transaction: after the event log's read, before its insert.
type hookSigner struct {
	key    ed25519.PrivateKey
	onSign func()
}

func (s *hookSigner) PublicKey() (public [32]byte) {
	copy(public[:], s.key.Public().(ed25519.PublicKey))
	return public
}

func (s *hookSigner) Sign(payload []byte) (signature [64]byte) {
	if s.onSign != nil {
		s.onSign()
	}
	copy(signature[:], ed25519.Sign(s.key, payload))
	return signature
}

func newHookedRepository(pool *pgxpool.Pool) (*workloadapi.PostgresRepository, *hookSigner) {
	signer := &hookSigner{key: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))}
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventlog.NewPostgresRepository(pool), signer)
	return repository, signer
}

func countLeasePendingEvents(t *testing.T, ctx context.Context, pool *pgxpool.Pool, workloadID string) (count int) {
	t.Helper()
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM event_log WHERE subject_id=$1 AND event_type='LEASE_PENDING'`, []byte(workloadID)).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// Another assignment on the same provider commits while this one writes its
// event, so the event's own statement reports the serialization failure (seen
// in suite 10). The assignment runs again and is written once.
func TestAssignLeaseRunsAgainWhenItsEventMeetsAConflict(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	insertProvider(t, ctx, pool, "provider-a")
	capacity := workloadapi.ProviderCapacity{TotalCPUMillicores: 4000, TotalRAMMB: 8192, TotalStorageGB: 100}
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 1024, 10)
	other := insertSchedulingWorkload(t, ctx, pool, 1000, 1024, 10)

	repository, signer := newHookedRepository(pool)
	otherRepository, _ := newHookedRepository(pool)
	signatures := 0
	signer.onSign = func() {
		if signatures++; signatures == 1 {
			if _, err := otherRepository.AssignLease(ctx, other, "provider-a", [32]byte{2}, capacity); err != nil {
				t.Errorf("the other assignment: %v", err)
			}
		}
	}

	leaseID, err := repository.AssignLease(ctx, item, "provider-a", [32]byte{1}, capacity)
	if err != nil {
		t.Fatalf("AssignLease = %v, want the assignment made on the second run", err)
	}
	if signatures != 2 {
		t.Fatalf("the transaction ran %d times, want 2: the conflict did not happen as intended", signatures)
	}
	var state string
	var stored uint64
	if err := pool.QueryRow(ctx, `SELECT state, lease_id FROM workloads WHERE workload_id=$1`, item.WorkloadID).Scan(&state, &stored); err != nil {
		t.Fatal(err)
	}
	if state != "LEASE_PENDING" || stored != leaseID {
		t.Fatalf("row = %s lease %d, want LEASE_PENDING lease %d", state, stored, leaseID)
	}
	if count := countLeasePendingEvents(t, ctx, pool, item.WorkloadID); count != 1 {
		t.Fatalf("%d LEASE_PENDING events, want 1", count)
	}
}

// A run that keeps losing stops, returns ErrConflict and leaves nothing behind.
func TestAssignLeaseReturnsConflictWhenItKeepsLosing(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	insertProvider(t, ctx, pool, "provider-a")
	capacity := workloadapi.ProviderCapacity{TotalCPUMillicores: 40000, TotalRAMMB: 81920, TotalStorageGB: 1000}
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 1024, 10)
	var others []workloadapi.Workload
	for range 5 {
		others = append(others, insertSchedulingWorkload(t, ctx, pool, 1000, 1024, 10))
	}

	repository, signer := newHookedRepository(pool)
	otherRepository, _ := newHookedRepository(pool)
	runs := 0
	signer.onSign = func() {
		if runs < len(others) {
			if _, err := otherRepository.AssignLease(ctx, others[runs], "provider-a", [32]byte{2}, capacity); err != nil {
				t.Errorf("assignment %d of the others: %v", runs, err)
			}
		}
		runs++
	}

	if _, err := repository.AssignLease(ctx, item, "provider-a", [32]byte{1}, capacity); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("AssignLease = %v, want ErrConflict", err)
	}
	if runs != 3 {
		t.Fatalf("the transaction ran %d times, want 3", runs)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM workloads WHERE workload_id=$1`, item.WorkloadID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if count := countLeasePendingEvents(t, ctx, pool, item.WorkloadID); state != "SCHEDULING" || count != 0 {
		t.Fatalf("state %s with %d events, want SCHEDULING with none", state, count)
	}
}
