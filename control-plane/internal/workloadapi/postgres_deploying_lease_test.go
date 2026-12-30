package workloadapi_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/openinfra/network/internal/workloadapi"
)

// DeployingLease finds the lease of a DEPLOYING workload the provider owns, and
// nothing else: another state, another provider or an unknown workload is not found.
func TestDeployingLeaseFindsOnlyTheProvidersDeployingWorkload(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)

	deploying := insertWorkloadWithLease(t, ctx, pool, "DEPLOYING", int64(workloadapi.OnChainLeaseFirstID)+21)
	running := insertWorkloadWithLease(t, ctx, pool, "RUNNING", int64(workloadapi.OnChainLeaseFirstID)+22)

	leaseID, found, err := repository.DeployingLease(ctx, deploying, "provider-a")
	if err != nil {
		t.Fatal(err)
	}
	if !found || leaseID != uint64(workloadapi.OnChainLeaseFirstID)+21 {
		t.Fatalf("DeployingLease = (%d, %v), want lease %d found", leaseID, found, uint64(workloadapi.OnChainLeaseFirstID)+21)
	}

	for _, tc := range []struct {
		name, workloadID, providerID string
	}{
		{"another provider", deploying, "provider-b"},
		{"workload not DEPLOYING", running, "provider-a"},
		{"unknown workload", uuid.NewString(), "provider-a"},
	} {
		if _, found, err := repository.DeployingLease(ctx, tc.workloadID, tc.providerID); err != nil || found {
			t.Fatalf("%s: found=%v err=%v, want not found", tc.name, found, err)
		}
	}
}
