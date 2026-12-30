package main

import (
	"slices"
	"testing"

	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	"google.golang.org/protobuf/proto"
)

func TestActiveWorkloadsAreThoseThatHoldAPlace(t *testing.T) {
	payload := &controlplanev1.HeartbeatSigningPayload{ProviderId: "provider-1"}
	for name, phase := range controlplanev1.AgentWorkloadPhase_value {
		payload.WorkloadStatus = append(payload.WorkloadStatus, &controlplanev1.WorkloadStatusSummary{
			WorkloadId: name, Phase: controlplanev1.AgentWorkloadPhase(phase),
		})
	}
	encoded, err := proto.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	active, err := activeWorkloads(encoded, "provider-1")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(active)
	// An unknown phase counts as holding a place: a check must not pass on it.
	want := []string{
		"AGENT_WORKLOAD_PHASE_PROVISIONING", "AGENT_WORKLOAD_PHASE_RUNNING", "AGENT_WORKLOAD_PHASE_STARTING",
		"AGENT_WORKLOAD_PHASE_STOPPING", "AGENT_WORKLOAD_PHASE_UNSPECIFIED",
	}
	if !slices.Equal(active, want) {
		t.Fatalf("active = %v, want %v", active, want)
	}
}

func TestActiveWorkloadsRefusesWhatIsNotThisProvidersHeartbeat(t *testing.T) {
	other, err := proto.Marshal(&controlplanev1.HeartbeatSigningPayload{ProviderId: "provider-2"})
	if err != nil {
		t.Fatal(err)
	}
	for name, encoded := range map[string][]byte{"empty": nil, "malformed": {0xff}, "another provider's": other} {
		if active, err := activeWorkloads(encoded, "provider-1"); err == nil {
			t.Errorf("%s payload gave %v, want an error", name, active)
		}
	}
}
