package workloadapi_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/workloadapi"
)

// claimStopping requests a stop on item and returns it re-claimed, the way
// the orchestrator sees it.
func claimStopping(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repository *workloadapi.PostgresRepository, item workloadapi.Workload) workloadapi.Workload {
	t.Helper()
	if _, err := repository.RequestStop(ctx, item.WorkloadID, uuid.NewString(), item.OwnerID, time.Now()); err != nil {
		t.Fatalf("RequestStop: %v", err)
	}
	claimed, err := repository.ClaimNext(ctx, "stop-worker", time.Minute)
	if err != nil {
		t.Fatalf("ClaimNext: %v", err)
	}
	return claimed
}

func TestMarkStoppedWithoutLeaseRecordsTheStop(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	for name, withEventLog := range map[string]bool{"without event log": false, "with event log": true} {
		t.Run(name, func(t *testing.T) {
			repository := workloadapi.NewPostgresRepository(pool)
			if withEventLog {
				repository.SetEventLog(eventLogRepository, newEventlogFakeSigner(t))
			}
			item := claimStopping(t, ctx, pool, repository, insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10))
			if err := repository.MarkStoppedWithoutLease(ctx, item); err != nil {
				t.Fatalf("MarkStoppedWithoutLease: %v", err)
			}
			got, err := repository.Get(ctx, item.WorkloadID, item.OwnerID)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != "STOPPED" || got.WorkerID != "" {
				t.Fatalf("state = %q worker = %q, want STOPPED and released", got.State, got.WorkerID)
			}
			if withEventLog {
				types := readEventTypes(t, ctx, eventLogRepository, item.WorkloadID)
				if !slices.Equal(types, []string{"STOPPED", "SNAPSHOT"}) {
					t.Fatalf("events = %v, want [STOPPED SNAPSHOT]", types)
				}
			}
		})
	}
}

func TestMarkStoppedWithoutLeaseRefusesStaleClaimsAndLeasedRows(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	item := claimStopping(t, ctx, pool, repository, insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10))
	stale := item
	stale.Version++
	if err := repository.MarkStoppedWithoutLease(ctx, stale); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("stale claim: err = %v, want ErrConflict", err)
	}
	if err := repository.MarkStopped(ctx, item, 7); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("lease id on a row without one: err = %v, want ErrConflict", err)
	}
	if err := repository.MarkStoppedWithoutLease(ctx, item); err != nil {
		t.Fatalf("MarkStoppedWithoutLease: %v", err)
	}

	insertProvider(t, ctx, pool, "provider-a")
	scheduling := insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10)
	leaseID, err := repository.AssignLease(ctx, scheduling, "provider-a", [32]byte{1}, workloadapi.ProviderCapacity{TotalCPUMillicores: 8000, TotalRAMMB: 4096, TotalStorageGB: 100})
	if err != nil {
		t.Fatalf("AssignLease: %v", err)
	}
	leased := claimStopping(t, ctx, pool, repository, scheduling)
	if err := repository.MarkStoppedWithoutLease(ctx, leased); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("leased row: err = %v, want ErrConflict", err)
	}
	if err := repository.MarkStopped(ctx, leased, leaseID+1); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("wrong lease id: err = %v, want ErrConflict", err)
	}
	if err := repository.MarkStopped(ctx, leased, leaseID); err != nil {
		t.Fatalf("MarkStopped: %v", err)
	}
	if open, err := repository.ListOpenLeases(ctx, 10); err != nil || len(open) != 0 {
		t.Fatalf("open leases = %v, %v: the worker ended this one", open, err)
	}
}

// TestAStopRequestIsAcceptedForAFailedWorkloadThatKeepsItsLease is the server
// half of LJ9: a failed workload keeps its lease and its quota place, so the
// tenant's stop must be accepted. The state stays FAILED (the lease release
// path then ends the lease), and the stop request is recorded.
func TestAStopRequestIsAcceptedForAFailedWorkloadThatKeepsItsLease(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	item := insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10)
	if _, err := pool.Exec(ctx, `UPDATE workloads SET state = 'FAILED', lease_id = $2 WHERE workload_id = $1`,
		item.WorkloadID, int64(workloadapi.OnChainLeaseFirstID)+11); err != nil {
		t.Fatal(err)
	}
	requestID := uuid.NewString()
	stopped, err := repository.RequestStop(ctx, item.WorkloadID, requestID, item.OwnerID, time.Now())
	if err != nil {
		t.Fatalf("RequestStop on a FAILED workload with a lease: %v", err)
	}
	if stopped.State != "FAILED" || stopped.StopRequestID != requestID {
		t.Fatalf("RequestStop = state %q stop %q, want FAILED with the request recorded", stopped.State, stopped.StopRequestID)
	}
	got, err := repository.Get(ctx, item.WorkloadID, item.OwnerID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "FAILED" || got.StopRequestID != requestID || got.LeaseID == "" {
		t.Fatalf("stored = state %q stop %q lease %q, want FAILED, the request, and the lease kept", got.State, got.StopRequestID, got.LeaseID)
	}
}
