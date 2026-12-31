package workloadapi_test

import (
	"testing"

	"github.com/openinfra/network/internal/workloadapi"
)

// A workload whose stop is in progress still runs on its provider until the
// Agent confirms the stop, so its reservation stays counted until then.
func TestAStoppingWorkloadHoldsItsReservedCapacity(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	id := insertWorkloadWithLease(t, ctx, pool, "STOPPING", int64(workloadapi.OnChainLeaseFirstID)+81)
	if _, err := pool.Exec(ctx, `UPDATE workloads SET reserved_cpu_millicores=500 WHERE workload_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	assertReservedCPU(t, ctx, repository, 500, "while the workload is still stopping")
}
