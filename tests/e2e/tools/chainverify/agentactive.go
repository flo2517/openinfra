package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	"google.golang.org/protobuf/proto"
)

func runAgentActive(args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("agent-active", flag.ContinueOnError)
	provider := fs.String("provider", "", "the provider the heartbeat must be from")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *provider == "" {
		return errors.New("agent-active requires --provider")
	}
	encoded, err := io.ReadAll(in)
	if err != nil {
		return fmt.Errorf("read the heartbeat payload: %w", err)
	}
	active, err := activeWorkloads(encoded, *provider)
	if err != nil {
		return err
	}
	for _, workloadID := range active {
		if _, err := fmt.Fprintln(out, workloadID); err != nil {
			return err
		}
	}
	return nil
}

// activeWorkloads lists the workloads that hold a place on the Agent that sent
// this heartbeat: the phases agent-core's WorkloadPhase::consumes_capacity
// counts. A payload that is empty, malformed or another provider's is an error,
// never "nothing runs there".
func activeWorkloads(encoded []byte, provider string) ([]string, error) {
	var payload controlplanev1.HeartbeatSigningPayload
	if err := proto.Unmarshal(encoded, &payload); err != nil {
		return nil, fmt.Errorf("decode the heartbeat payload: %w", err)
	}
	if payload.GetProviderId() != provider {
		return nil, fmt.Errorf("the heartbeat is from provider %q, not %q", payload.GetProviderId(), provider)
	}
	var active []string
	for _, workload := range payload.GetWorkloadStatus() {
		switch workload.GetPhase() {
		case controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_STOPPED,
			controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_FAILED,
			controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_LOST:
		default:
			active = append(active, workload.GetWorkloadId())
		}
	}
	return active, nil
}
