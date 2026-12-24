package orchestrator

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/openinfra/network/internal/agentmanager"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// givingUpDispatcher answers every deploy with the Agent's give-up (gave_up set on its answer).
type givingUpDispatcher struct {
	*orderedDispatcher
	calls int
}

func (d *givingUpDispatcher) DeployAndConfirm(ctx context.Context, provider agentmanager.RegisteredProvider, request *agentv1.DeployRequest) (string, error) {
	d.calls++
	return "", fmt.Errorf("%w: the image pull of workload w given up; the place is given up", agentmanager.ErrAgentGaveUp)
}

// CP28 (c): an Agent that gave the image pull up for good ends the workload after one try here. It is not
// retried on this provider, as it was before the Agent said so.
func TestAgentGaveUpEndsTheWorkloadWithoutAnotherTry(t *testing.T) {
	item, provider := deployingFixture(t, 0)
	leases := &activationLeases{}
	dispatcher := &givingUpDispatcher{orderedDispatcher: &orderedDispatcher{leases: leases}}
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{provider}, leases, dispatcher, testRanker())
	worker.SetRetryPolicy(RetryPolicy{MaxAttempts: 10, BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond, BusyLimit: time.Hour})
	_ = worker.processOne(context.Background())
	if store.action != "mark-failed" {
		t.Fatalf("a give-up recorded %q, want mark-failed", store.action)
	}
	if dispatcher.calls != 1 {
		t.Fatalf("the Agent was asked %d times, want once", dispatcher.calls)
	}
}
