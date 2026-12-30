package workloadapi_test

import (
	"testing"

	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/workloadapi"
)

// A FAILED workload leaves that state only when its Agent alone reported it, and
// nothing ended it since.
func TestAFailedWorkloadThatRunsAgainIsTakenBack(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	for i, tc := range []struct {
		name, change, provider string
		back                   bool
	}{
		{"reported failed", "", "provider-a", true},
		{"reported lost", "error_code='AGENT_REPORTED_LOST'", "provider-a", true},
		{"another provider", "", "provider-b", false},
		{"the orchestrator gave up", "error_code='AGENT_DEPLOY_FAILED'", "provider-a", false},
		{"no recorded reason", "error_code=NULL", "provider-a", false},
		{"its stop was requested", "stop_request_id=gen_random_uuid()", "provider-a", false},
		{"its lease was given back", "lease_released_at=now()", "provider-a", false},
		{"too soon after the failure", "updated_at=now() - interval '2 minutes'", "provider-a", false},
		{"already stopped", "state='STOPPED'", "provider-a", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaseID := int64(i + 1)
			id := insertWorkloadWithLease(t, ctx, pool, "FAILED", leaseID)
			set := "error_code='AGENT_REPORTED_FAILED', last_error='reported', attempt_count=4, updated_at=now() - interval '4 minutes'"
			for _, change := range []string{set, tc.change} {
				if change == "" {
					continue
				}
				if _, err := pool.Exec(ctx, `UPDATE workloads SET `+change+` WHERE workload_id=$1`, id); err != nil {
					t.Fatal(err)
				}
			}

			found, ok, err := repository.DeployingLease(ctx, id, tc.provider)
			if err != nil || ok != tc.back || (ok && found != uint64(leaseID)) {
				t.Fatalf("lease = (%d, %v, %v), want found=%v", found, ok, err, tc.back)
			}
			applied, err := repository.ReconcileFromAgent(ctx, id, tc.provider, []string{"DEPLOYING", "FAILED"}, "RUNNING", "container-2", "")
			if err != nil || applied != tc.back {
				t.Fatalf("applied = %v, err = %v, want %v", applied, err, tc.back)
			}
			if !tc.back {
				return
			}
			var state, container string
			var attempts int
			var cleared bool
			if err := pool.QueryRow(ctx, `SELECT state, container_id, attempt_count, error_code IS NULL AND last_error IS NULL FROM workloads WHERE workload_id=$1`, id).Scan(&state, &container, &attempts, &cleared); err != nil {
				t.Fatal(err)
			}
			if state != "RUNNING" || container != "container-2" || attempts != 0 || !cleared {
				t.Fatalf("state=%s container=%s attempts=%d errors cleared=%v", state, container, attempts, cleared)
			}
		})
	}
}

// A provider whose reports keep changing causes one round of events per delay.
func TestAWorkloadThatKeepsFailingWritesFewEvents(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	eventLog := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventLog, newEventlogFakeSigner(t))
	id := insertWorkloadWithLease(t, ctx, pool, "RUNNING", 1)
	for range 5 {
		if _, err := repository.ReconcileFromAgent(ctx, id, "provider-a", []string{"DEPLOYING", "RUNNING"}, "FAILED", "", "AGENT_REPORTED_FAILED"); err != nil {
			t.Fatal(err)
		}
		if _, err := repository.ReconcileFromAgent(ctx, id, "provider-a", []string{"DEPLOYING", "FAILED"}, "RUNNING", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	requireEventTypes(t, eventTypesOf(readEntries(t, ctx, eventLog, id)), "FAILED", "SNAPSHOT")
	if _, err := pool.Exec(ctx, `UPDATE workloads SET updated_at=now() - interval '4 minutes' WHERE workload_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if applied, err := repository.ReconcileFromAgent(ctx, id, "provider-a", []string{"DEPLOYING", "FAILED"}, "RUNNING", "", ""); err != nil || !applied {
		t.Fatalf("applied = %v, err = %v", applied, err)
	}
	requireEventTypes(t, eventTypesOf(readEntries(t, ctx, eventLog, id)), "FAILED", "SNAPSHOT", "RUNNING")
}
