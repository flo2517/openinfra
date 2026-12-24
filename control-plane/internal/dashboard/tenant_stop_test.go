package dashboard

import (
	"os"
	"strings"
	"testing"
)

// TestTenantStopIsAvailableForAFailedWorkload is LJ9: a failed workload keeps
// its lease, and so its place in the tenant's quota, until the lease ends or
// the tenant stops it. The stop action must therefore stay enabled for FAILED,
// and the row must say that the workload still counts toward the quota.
func TestTenantStopIsAvailableForAFailedWorkload(t *testing.T) {
	data, err := os.ReadFile("assets/tenant.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)

	var stoppable string
	for _, line := range strings.Split(source, "\n") {
		if strings.HasPrefix(line, "const NON_STOPPABLE_STATES") {
			stoppable = line
		}
	}
	if stoppable == "" {
		t.Fatal("NON_STOPPABLE_STATES is not declared in tenant.js")
	}
	if strings.Contains(stoppable, "'FAILED'") {
		t.Fatalf("the stop button is disabled for FAILED: %s", stoppable)
	}
	for _, state := range []string{"'STOPPING'", "'STOPPED'", "'COMPLETED'"} {
		if !strings.Contains(stoppable, state) {
			t.Fatalf("%s must stay non-stoppable: %s", state, stoppable)
		}
	}
	if !strings.Contains(source, "compte encore dans votre quota") {
		t.Fatal("a FAILED row must say that the workload still counts toward the quota")
	}
	// LJ11: stopping a failed workload deletes its kept data, so the row says so
	// and the stop takes a second, confirming click.
	if !strings.Contains(source, "supprime les données conservées") {
		t.Fatal("a FAILED row must say that stopping it deletes the kept data")
	}
	if !strings.Contains(source, "Confirmer la suppression") || !strings.Contains(source, "dataset.confirmed") {
		t.Fatal("stopping a FAILED workload must ask for confirmation first")
	}
}
