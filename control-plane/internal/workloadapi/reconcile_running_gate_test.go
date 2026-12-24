package workloadapi

import (
	"context"
	"testing"

	"github.com/google/uuid"

	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
)

// scriptedLeaseChecker answers the chain check with whatever the test sets.
type scriptedLeaseChecker struct{ active bool }

func (c *scriptedLeaseChecker) LeaseIsActive(context.Context, uint64) (bool, error) {
	return c.active, nil
}

// TestReconcileWorkloadStatusHoldsRunningUntilLeaseIsActive reproduces the
// activation race: the container runs and the Agent reports RUNNING while the
// lease is still Created on chain. The workload must stay DEPLOYING, so a stop
// cannot reach a lease that was never activated. The next heartbeat, once the
// lease is Active, applies RUNNING.
func TestReconcileWorkloadStatusHoldsRunningUntilLeaseIsActive(t *testing.T) {
	repository := newMemoryRepository()
	checker := &scriptedLeaseChecker{active: false}
	service := NewService(repository).WithLeaseActiveChecker(checker)
	workloadID := uuid.NewString()
	seedWorkload(t, repository, workloadID, "provider-1", "DEPLOYING")
	seeded := repository.byID[workloadID]
	seeded.LeaseID = "42"
	repository.byID[workloadID] = seeded
	report := []*controlplanev1.WorkloadStatusSummary{
		{WorkloadId: workloadID, Phase: controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_RUNNING, ContainerId: "container-1"},
	}

	if err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", report); err != nil {
		t.Fatalf("reconcile while the lease is not active: %v", err)
	}
	if got := repository.byID[workloadID].State; got != "DEPLOYING" {
		t.Fatalf("state while the lease is Created = %s, want DEPLOYING", got)
	}

	checker.active = true
	if err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", report); err != nil {
		t.Fatalf("reconcile once the lease is active: %v", err)
	}
	if got := repository.byID[workloadID].State; got != "RUNNING" {
		t.Fatalf("state once the lease is Active = %s, want RUNNING", got)
	}
}

// TestReconcileWorkloadStatusRefusesRunningWithoutChainCheck: a Control Plane
// with no chain check must not report RUNNING unchecked.
func TestReconcileWorkloadStatusRefusesRunningWithoutChainCheck(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository)
	workloadID := uuid.NewString()
	seedWorkload(t, repository, workloadID, "provider-1", "DEPLOYING")
	seeded := repository.byID[workloadID]
	seeded.LeaseID = "42"
	repository.byID[workloadID] = seeded

	err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", []*controlplanev1.WorkloadStatusSummary{
		{WorkloadId: workloadID, Phase: controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_RUNNING, ContainerId: "container-1"},
	})
	if err == nil {
		t.Fatal("RUNNING without a chain check returned no error")
	}
	if got := repository.byID[workloadID].State; got != "DEPLOYING" {
		t.Fatalf("state without a chain check = %s, want DEPLOYING", got)
	}
}
