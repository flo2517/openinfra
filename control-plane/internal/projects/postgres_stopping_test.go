package projects_test

import (
	"testing"

	"github.com/openinfra/network/internal/projects"
)

// A workload whose stop is still in progress runs until the Agent confirms it, so it
// keeps counting toward its project's quota, as it does toward its provider's capacity.
func TestAStoppingWorkloadCountsTowardItsProjectsQuota(t *testing.T) {
	ctx, pool := newTestPool(t)
	repository := projects.NewPostgresRepository(pool)
	project, err := repository.CreateProject(ctx, "stopping-quota", "")
	if err != nil {
		t.Fatal(err)
	}
	insertWorkload(t, ctx, pool, project.ProjectID, "STOPPING", 500, 256, 1)

	usage, err := repository.CommittedUsage(ctx, project.ProjectID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.CPUMillicores != 500 || usage.Workloads != 1 {
		t.Fatalf("a stopping workload still holds its quota: got %+v, want 500 millicores and 1 workload", usage)
	}
}
