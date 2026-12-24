package orchestrator

import (
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// CP2: the Agent's "image pull still in progress" answer is its own busy kind. The worker frees
// its place for it and does not count an attempt; a full pull limit stays ErrAgentBusy.
func TestAPullInProgressIsItsOwnBusyKindAndAFullLimitStaysOne(t *testing.T) {
	pulling := agentDeployError(status.Error(codes.ResourceExhausted, agentPullingMessage+" (workload w1)"))
	if !errors.Is(pulling, ErrAgentPulling) || errors.Is(pulling, ErrAgentBusy) {
		t.Fatalf("a pull in progress must be ErrAgentPulling only, got %v", pulling)
	}

	full := agentDeployError(status.Error(codes.ResourceExhausted, "this Agent has as many image pulls in progress as it allows; retry later"))
	if !errors.Is(full, ErrAgentBusy) || errors.Is(full, ErrAgentPulling) {
		t.Fatalf("a full pull limit must be ErrAgentBusy only, got %v", full)
	}

	other := agentDeployError(status.Error(codes.Internal, agentPullingMessage))
	if errors.Is(other, ErrAgentPulling) || errors.Is(other, ErrAgentBusy) {
		t.Fatalf("a non-busy code is never a busy kind, got %v", other)
	}
}
