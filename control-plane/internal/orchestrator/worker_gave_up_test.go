package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/workloadapi"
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

// capturingStore records the code and the text a terminal FAILED is written with.
type capturingStore struct {
	*recordingStore
	code, message string
}

func (s *capturingStore) MarkFailed(ctx context.Context, item workloadapi.Workload, code, message string) error {
	s.code, s.message = code, message
	return s.recordingStore.MarkFailed(ctx, item, code, message)
}

// CP28 (c): an Agent that gave the image pull up for good ends the workload after one try here. It is not
// retried on this provider, as it was before the Agent said so. The FAILED state is the same as today's, so
// the lease janitor releases the lease and its capacity by state (janitor_test.go covers that release).
func TestAgentGaveUpEndsTheWorkloadWithoutAnotherTry(t *testing.T) {
	item, provider := deployingFixture(t, 0)
	leases := &activationLeases{}
	dispatcher := &givingUpDispatcher{orderedDispatcher: &orderedDispatcher{leases: leases}}
	store := &capturingStore{recordingStore: &recordingStore{item: item}}
	worker := NewWorker(store, staticDirectory{provider}, leases, dispatcher, testRanker())
	worker.SetRetryPolicy(RetryPolicy{MaxAttempts: 10, BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond, BusyLimit: time.Hour})
	_ = worker.processOne(context.Background())
	if store.action != "mark-failed" {
		t.Fatalf("a give-up recorded %q, want mark-failed", store.action)
	}
	if dispatcher.calls != 1 {
		t.Fatalf("the Agent was asked %d times, want once", dispatcher.calls)
	}
	if store.code != "AGENT_GAVE_UP" {
		t.Fatalf("code %q, want AGENT_GAVE_UP", store.code)
	}
	// The tenant sees the Agent's reason and what to do next.
	for _, want := range []string{"the image pull of workload w given up", "another provider", "smaller image"} {
		if !strings.Contains(store.message, want) {
			t.Fatalf("terminal message %q does not contain %q", store.message, want)
		}
	}
}
