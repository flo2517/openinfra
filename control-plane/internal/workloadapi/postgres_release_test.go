package workloadapi_test

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/workloadapi"
)

// insertWorkloadWithLease seeds a workload in the given state holding an
// explicit lease id (the on-chain id space or the off-chain sequence's).
func insertWorkloadWithLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, state string, leaseID int64) string {
	t.Helper()
	insertProvider(t, ctx, pool, "provider-a")
	workloadID, requestID := uuid.NewString(), uuid.NewString()
	image := "example.invalid/image@sha256:" + fmt.Sprintf("%064d", 0)
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, request_hash, definition, image, state, provider_id, lease_id, container_id)
		VALUES ($1,$2,$3,$4,$5,$6,'provider-a',$7,'container')`,
		workloadID, requestID, make([]byte, 32), []byte{1}, image, state, leaseID); err != nil {
		t.Fatal(err)
	}
	return workloadID
}

// Workloads that no longer run and whose lease is not handled yet are
// candidates, whoever numbered the lease.
func TestListOpenLeasesSelectsEndedWorkloadsNotYetHandled(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	onChain := int64(workloadapi.OnChainLeaseFirstID)
	want := map[string]uint64{
		insertWorkloadWithLease(t, ctx, pool, "FAILED", onChain+5):  uint64(onChain) + 5,
		insertWorkloadWithLease(t, ctx, pool, "STOPPED", onChain+6): uint64(onChain) + 6,
		insertWorkloadWithLease(t, ctx, pool, "FAILED", 77):         77,
		insertWorkloadWithLease(t, ctx, pool, "STOPPED", 78):        78,
	}
	insertWorkloadWithLease(t, ctx, pool, "RUNNING", 79)
	insertWorkloadWithLease(t, ctx, pool, "STOPPING", 80)
	releasedID := insertWorkloadWithLease(t, ctx, pool, "STOPPED", 81)
	if err := repository.MarkLeaseReleased(ctx, releasedID); err != nil {
		t.Fatal(err)
	}

	leases, err := repository.ListOpenLeases(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, lease := range leases {
		got[lease.WorkloadID] = lease.LeaseID
	}
	if !maps.Equal(got, want) {
		t.Fatalf("leases = %v, want %v", got, want)
	}
}

func TestMarkLeaseReleasedIsIdempotentAndOnlyForEndedWorkloads(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	failed := insertWorkloadWithLease(t, ctx, pool, "FAILED", int64(workloadapi.OnChainLeaseFirstID)+1)
	running := insertWorkloadWithLease(t, ctx, pool, "RUNNING", int64(workloadapi.OnChainLeaseFirstID)+2)
	for i := 0; i < 2; i++ {
		if err := repository.MarkLeaseReleased(ctx, failed); err != nil {
			t.Fatal(err)
		}
	}
	if err := repository.MarkLeaseReleased(ctx, running); err != nil {
		t.Fatal(err)
	}
	var runningReleased *string
	if err := pool.QueryRow(ctx, `SELECT lease_released_at::text FROM workloads WHERE workload_id=$1`, running).Scan(&runningReleased); err != nil {
		t.Fatal(err)
	}
	if runningReleased != nil {
		t.Fatal("a RUNNING workload must never be marked released")
	}
	leases, err := repository.ListOpenLeases(ctx, 10)
	if err != nil || len(leases) != 0 {
		t.Fatalf("leases = %+v, err = %v, want none after release", leases, err)
	}
}

func TestListOpenLeasesHonoursTheLimit(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	for i := int64(1); i <= 3; i++ {
		insertWorkloadWithLease(t, ctx, pool, "FAILED", int64(workloadapi.OnChainLeaseFirstID)+i)
	}
	leases, err := repository.ListOpenLeases(ctx, 2)
	if err != nil || len(leases) != 2 {
		t.Fatalf("leases = %d, err = %v, want 2", len(leases), err)
	}
	if none, err := repository.ListOpenLeases(ctx, 0); err != nil || none != nil {
		t.Fatalf("limit 0 must return nothing, got %v, %v", none, err)
	}
}

// Leases that always fail must not fill every sweep and hide the others.
func TestACheckedLeaseGoesBehindTheOthers(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	var ids []string
	for i, state := range []string{"STOPPED", "FAILED", "STOPPED"} {
		ids = append(ids, insertWorkloadWithLease(t, ctx, pool, state, int64(70+i)))
	}
	// Two rounds: every lease comes up again once the others had their turn.
	for i := range 6 {
		leases, err := repository.ListOpenLeases(ctx, 1)
		if err != nil || len(leases) != 1 || leases[0].WorkloadID != ids[i%3] {
			t.Fatalf("sweep %d: leases = %+v, err = %v, want %s", i, leases, err, ids[i%3])
		}
		if err := repository.MarkLeaseChecked(ctx, ids[i%3]); err != nil {
			t.Fatal(err)
		}
	}
}

// The lease of a failed workload is kept to its term until the tenant asks for
// the stop: ending it deletes the tenant's volumes.
func TestAFailedWorkloadsLeaseIsKeptUntilTheTenantStopsIt(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	failed := insertWorkloadWithLease(t, ctx, pool, "FAILED", 70)
	stopped := insertWorkloadWithLease(t, ctx, pool, "STOPPED", 71)
	kept := func() map[string]bool {
		t.Helper()
		leases, err := repository.ListOpenLeases(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, lease := range leases {
			got[lease.WorkloadID] = lease.KeepToTerm
		}
		return got
	}
	if got, want := kept(), map[string]bool{failed: true, stopped: false}; !maps.Equal(got, want) {
		t.Fatalf("kept = %v, want %v", got, want)
	}
	owner := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'tenant')`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE workloads SET owner_id=$2 WHERE workload_id=$1`, failed, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.RequestStop(ctx, failed, uuid.NewString(), owner, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, want := kept(), map[string]bool{failed: false, stopped: false}; !maps.Equal(got, want) {
		t.Fatalf("after the stop: kept = %v, want %v", got, want)
	}
}

// Whatever the error, a deployment that was sent may have left a container.
func TestGivingUpAfterADeployRecordsAStopThatKeepsTheData(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	giveUp := func(state, code string, leaseID int64) string {
		t.Helper()
		id := insertWorkloadWithLease(t, ctx, pool, state, leaseID)
		if _, err := pool.Exec(ctx, `UPDATE workloads SET worker_id='w', worker_lease_until=now()+interval '1 minute' WHERE workload_id=$1`, id); err != nil {
			t.Fatal(err)
		}
		var version int64
		if err := pool.QueryRow(ctx, `SELECT version FROM workloads WHERE workload_id=$1`, id).Scan(&version); err != nil {
			t.Fatal(err)
		}
		if err := repository.MarkFailed(ctx, workloadapi.Workload{WorkloadID: id, Version: version, WorkerID: "w"}, code, "gave up"); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := giveUp("DEPLOYING", "OVERLAY_ATTACH_FAILED", 1)
	second := giveUp("DEPLOYING", "AGENT_DEPLOY_FAILED", 2)
	third := giveUp("STOPPING", "AGENT_STOP_FAILED", 3)
	giveUp("LEASE_PENDING", "LEASE_NOT_FINALIZED", 4)

	due := func() []string {
		t.Helper()
		stops, err := repository.ListKeepDataStops(ctx, []string{"provider-a"}, 10)
		if err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, stop := range stops {
			if stop.ProviderID != "provider-a" {
				t.Fatalf("provider = %q", stop.ProviderID)
			}
			ids = append(ids, stop.WorkloadID)
		}
		return ids
	}
	if got := due(); !slices.Equal(got, []string{first, second, third}) {
		t.Fatalf("due = %v, want %v", got, []string{first, second, third})
	}
	// Each stop names the lease it is made under.
	stops, err := repository.ListKeepDataStops(ctx, []string{"provider-a"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	leases := []string{}
	for _, stop := range stops {
		leases = append(leases, stop.LeaseID)
	}
	if want := []string{"1", "2", "3"}; !slices.Equal(leases, want) {
		t.Fatalf("leases = %v, want %v", leases, want)
	}
	if absent, err := repository.ListKeepDataStops(ctx, []string{"provider-b"}, 10); err != nil || len(absent) != 0 {
		t.Fatalf("another provider's stops = %v, err = %v", absent, err)
	}
	if err := repository.MarkKeepDataStop(ctx, workloadapi.KeepDataStop{WorkloadID: third}, true); err != nil {
		t.Fatal(err)
	}
	// The janitor being done with the lease does not end the stop.
	if err := repository.MarkLeaseReleased(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := repository.MarkKeepDataStop(ctx, workloadapi.KeepDataStop{WorkloadID: first}, false); err != nil {
		t.Fatal(err)
	}
	if got := due(); !slices.Equal(got, []string{second, first}) {
		t.Fatalf("due = %v, want the one tried last at the end", got)
	}
	if err := repository.MarkKeepDataStop(ctx, workloadapi.KeepDataStop{WorkloadID: second}, true); err != nil {
		t.Fatal(err)
	}
	if err := repository.MarkKeepDataStop(ctx, workloadapi.KeepDataStop{WorkloadID: second}, false); err != nil {
		t.Fatal(err)
	}
	if got := due(); !slices.Equal(got, []string{first}) {
		t.Fatalf("due = %v, want a finished stop to stay finished", got)
	}
}

// One provider's backlog must not hide another provider's stops.
func TestKeepDataStopsAreListedPerProvider(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	insertProvider(t, ctx, pool, "provider-b")
	for i := int64(1); i <= 5; i++ {
		id := insertWorkloadWithLease(t, ctx, pool, "FAILED", i)
		provider := "provider-a"
		if i == 5 {
			provider = "provider-b"
		}
		if _, err := pool.Exec(ctx, `UPDATE workloads SET provider_id=$2, keep_data_stop_due_at=now() + $3 * interval '1 second' WHERE workload_id=$1`, id, provider, i); err != nil {
			t.Fatal(err)
		}
	}
	stops, err := repository.ListKeepDataStops(ctx, []string{"provider-a", "provider-b"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	var providers []string
	for _, stop := range stops {
		providers = append(providers, stop.ProviderID)
	}
	if want := []string{"provider-a", "provider-a", "provider-b"}; !slices.Equal(providers, want) {
		t.Fatalf("providers = %v, want %v", providers, want)
	}
}

// The tenant's stop of a failed workload has to reach the Agent, also when a
// stop that keeps the data is under way or was answered before.
func TestATenantsStopOfAFailedWorkloadIsRecorded(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	failed := insertWorkloadWithLease(t, ctx, pool, "FAILED", 1)
	stopped := insertWorkloadWithLease(t, ctx, pool, "STOPPED", 2)
	owner, project := uuid.NewString(), uuid.NewString()
	due := func() []workloadapi.KeepDataStop {
		t.Helper()
		stops, err := repository.ListKeepDataStops(ctx, []string{"provider-a"}, 10)
		if err != nil {
			t.Fatal(err)
		}
		return stops
	}
	for _, stop := range []func(id, request string) (workloadapi.Workload, error){
		func(id, request string) (workloadapi.Workload, error) {
			return repository.RequestStop(ctx, id, request, owner, time.Now())
		},
		func(id, request string) (workloadapi.Workload, error) {
			return repository.RequestStopByProject(ctx, id, request, project, time.Now())
		},
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'tenant') ON CONFLICT DO NOTHING`, owner); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO projects (project_id, name) VALUES ($1::uuid, $1::text) ON CONFLICT DO NOTHING`, project); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE workloads SET owner_id=$1, project_id=$2, stop_request_id=NULL, keep_data_stop_due_at=NULL`, owner, project); err != nil {
			t.Fatal(err)
		}
		if got := due(); len(got) != 0 {
			t.Fatalf("due before the tenant's stop: %v", got)
		}
		for _, id := range []string{failed, stopped} {
			if _, err := stop(id, uuid.NewString()); err != nil {
				t.Fatal(err)
			}
		}
		want := []workloadapi.KeepDataStop{{WorkloadID: failed, ProviderID: "provider-a", TenantAsked: true, LeaseID: "1"}}
		if got := due(); !slices.Equal(got, want) {
			t.Fatalf("due = %v, want %v", got, want)
		}
		// A try that kept the data ends after the tenant asked.
		if err := repository.MarkKeepDataStop(ctx, workloadapi.KeepDataStop{WorkloadID: failed}, true); err != nil {
			t.Fatal(err)
		}
		if got := due(); !slices.Equal(got, want) {
			t.Fatalf("due = %v, want the tenant's stop still to be sent", got)
		}
		if err := repository.MarkKeepDataStop(ctx, want[0], true); err != nil {
			t.Fatal(err)
		}
		if got := due(); len(got) != 0 {
			t.Fatalf("due = %v after the Agent answered", got)
		}
	}
}
