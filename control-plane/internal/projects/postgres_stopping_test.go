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

// A FAILED workload whose lease is still open holds its project's quota, as it
// holds its provider's capacity and its owner's place.
func TestAFailedWorkloadWithAnOpenLeaseCountsTowardItsProjectsQuota(t *testing.T) {
	ctx, pool := newTestPool(t)
	repository := projects.NewPostgresRepository(pool)
	project, err := repository.CreateProject(ctx, "failed-open-lease", "")
	if err != nil {
		t.Fatal(err)
	}
	insertWorkload(t, ctx, pool, project.ProjectID, "FAILED", 500, 256, 1)

	usage, err := repository.CommittedUsage(ctx, project.ProjectID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.CPUMillicores != 500 || usage.Workloads != 1 {
		t.Fatalf("a failed workload with an open lease holds no quota: got %+v, want 500 millicores and 1 workload", usage)
	}
}

// Once its lease is released, a FAILED workload no longer holds quota.
func TestAFailedWorkloadWhoseLeaseIsReleasedNoLongerCountsTowardItsProjectsQuota(t *testing.T) {
	ctx, pool := newTestPool(t)
	repository := projects.NewPostgresRepository(pool)
	project, err := repository.CreateProject(ctx, "failed-released-lease", "")
	if err != nil {
		t.Fatal(err)
	}
	insertWorkload(t, ctx, pool, project.ProjectID, "FAILED", 500, 256, 1)
	if _, err := pool.Exec(ctx, `UPDATE workloads SET lease_released_at = now() WHERE project_id = $1`, project.ProjectID); err != nil {
		t.Fatal(err)
	}

	usage, err := repository.CommittedUsage(ctx, project.ProjectID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.CPUMillicores != 0 || usage.Workloads != 0 {
		t.Fatalf("a released failed workload still holds quota: got %+v", usage)
	}
}
