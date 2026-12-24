package agentmanager

import (
	"errors"
	"testing"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// CP28 (c): only an Agent's give-up is ErrAgentGaveUp. An Agent that does not set gave_up (older Agents) is
// refused as before, and that refusal is still retried by the worker.
func TestDeployRefusalIsAGiveUpOnlyWhenTheAgentSaysSo(t *testing.T) {
	given := deployRefusal(&agentv1.DeployResponse{Success: false, Error: "pull given up", GaveUp: true})
	if !errors.Is(given, ErrAgentGaveUp) {
		t.Fatalf("a give-up is not ErrAgentGaveUp: %v", given)
	}
	older := deployRefusal(&agentv1.DeployResponse{Success: false, Error: "pull busy", GaveUp: false})
	if errors.Is(older, ErrAgentGaveUp) {
		t.Fatalf("a refusal without gave_up is ErrAgentGaveUp: %v", older)
	}
	if older.Error() != "Agent rejected deployment: pull busy" {
		t.Fatalf("refusal text changed: %q", older.Error())
	}
}
