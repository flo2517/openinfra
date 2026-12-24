package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/workloadapi"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// busyThenFreeDispatcher refuses the first busyCalls deploys as busy, then deploys as usual.
type busyThenFreeDispatcher struct {
	*orderedDispatcher
	busyCalls int
	calls     int
}

func (d *busyThenFreeDispatcher) DeployAndConfirm(ctx context.Context, provider agentmanager.RegisteredProvider, request *agentv1.DeployRequest) (string, error) {
	d.calls++
	if d.calls <= d.busyCalls {
		return "", status.Error(codes.ResourceExhausted, "this Agent has as many image pulls in progress as it allows; retry later")
	}
	return d.orderedDispatcher.DeployAndConfirm(ctx, provider, request)
}

// A workload refused as busy more times than MaxAttempts is never FAILED for it, and deploys once a
// slot is free.
func TestAgentBusyWorkloadDeploysOnceASlotIsFree(t *testing.T) {
	item, provider := deployingFixture(t, 0)
	leases := &activationLeases{}
	dispatcher := &busyThenFreeDispatcher{orderedDispatcher: &orderedDispatcher{leases: leases}, busyCalls: 12}
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{provider}, leases, dispatcher, testRanker())
	worker.SetRetryPolicy(RetryPolicy{MaxAttempts: 10, BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond, BusyLimit: time.Hour})
	for i := 1; i <= 12; i++ {
		_ = worker.processOne(context.Background())
		if store.action != "retry-busy" {
			t.Fatalf("refusal %d recorded %q, want retry-busy", i, store.action)
		}
	}
	leases.activate()
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatalf("the deploy once a slot is free: %v", err)
	}
	if store.action != "mark-running" {
		t.Fatalf("after a free slot the action was %q, want mark-running", store.action)
	}
}

// An Agent refusal sent as ResourceExhausted is waited for without counting an attempt: a
// workload refused more than MaxAttempts times is still not FAILED.
func TestAgentBusyRefusalIsRescheduledWithoutCountingAnAttempt(t *testing.T) {
	item := workloadapi.Workload{WorkloadID: "w-agent-busy", AttemptCount: 9}
	store := &recordingStore{}
	worker := &Worker{store: store, retryPolicy: RetryPolicy{MaxAttempts: 10, BaseBackoff: time.Second, MaxBackoff: time.Minute, BusyLimit: time.Hour}.withDefaults()}
	for i := 0; i < 12; i++ {
		refusal := agentDeployError(status.Error(codes.ResourceExhausted, "this Agent has as many image pulls in progress as it allows; retry later"))
		if err := worker.retry(context.Background(), item, "AGENT_DEPLOY_FAILED", refusal); !errors.Is(err, ErrAgentBusy) {
			t.Fatalf("refusal %d returned %v, want the busy cause", i, err)
		}
		if store.action != "retry-busy" {
			t.Fatalf("refusal %d recorded %q, want retry-busy (no MarkFailed, no RetryLater)", i, store.action)
		}
	}
}

// A busy wait past its limit fails the workload, with the Agent's own code.
func TestAgentBusyWaitPastItsLimitFailsTheWorkload(t *testing.T) {
	item := workloadapi.Workload{WorkloadID: "w-agent-busy-limit", AttemptCount: 0}
	refusal := agentDeployError(status.Error(codes.ResourceExhausted, "busy"))
	store := &recordingStore{busySince: time.Now().Add(-2 * time.Hour), busyWaiting: true}
	worker := &Worker{store: store, retryPolicy: RetryPolicy{MaxAttempts: 10, BaseBackoff: time.Second, MaxBackoff: time.Minute, BusyLimit: time.Hour}.withDefaults()}
	if err := worker.retry(context.Background(), item, "AGENT_DEPLOY_FAILED", refusal); err == nil {
		t.Fatal("a wait past its limit returned nil")
	}
	if store.action != "mark-failed" {
		t.Fatalf("a wait past its limit recorded %q, want mark-failed", store.action)
	}
}

// Any other Agent deploy error keeps counting as an attempt, as before.
func TestOtherAgentDeployErrorsStillCountAsAttempts(t *testing.T) {
	for _, err := range []error{
		status.Error(codes.Internal, "Executor error: boom"),
		errors.New("deploy workload on Agent: connection reset"),
	} {
		if got := agentDeployError(err); errors.Is(got, ErrAgentBusy) {
			t.Fatalf("%v was classified as busy", err)
		}
	}
}

// The Agent client wraps the RPC error with %w (agentmanager.DeployAndConfirm); the busy code must
// survive that wrapping, or the refusal counts as an attempt.
func TestAgentBusyCodeSurvivesTheClientsWrapping(t *testing.T) {
	wrapped := fmt.Errorf("deploy workload on Agent: %w", status.Error(codes.ResourceExhausted, "busy"))
	if !errors.Is(agentDeployError(wrapped), ErrAgentBusy) {
		t.Fatal("a busy code wrapped by the client was not classified as busy")
	}
}
