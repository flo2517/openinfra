package agentmanager

import (
	"context"
	"testing"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type stopAgent struct {
	agentv1.ProviderAgentServiceClient
	stop      *agentv1.StopResponse
	stopErr   error
	state     agentv1.GetWorkloadStatusResponse_State
	statusErr error
	asked     bool
	lease     string
}

func (a *stopAgent) Stop(_ context.Context, request *agentv1.StopRequest, _ ...grpc.CallOption) (*agentv1.StopResponse, error) {
	a.lease = request.GetLeaseId()
	return a.stop, a.stopErr
}

func (a *stopAgent) GetWorkloadStatus(context.Context, *agentv1.GetWorkloadStatusRequest, ...grpc.CallOption) (*agentv1.GetWorkloadStatusResponse, error) {
	a.asked = true
	if a.statusErr != nil {
		return nil, a.statusErr
	}
	return &agentv1.GetWorkloadStatusResponse{State: a.state}, nil
}

func TestStopAndConfirm(t *testing.T) {
	accepted := &agentv1.StopResponse{Success: true}
	notFound := status.Error(codes.NotFound, "workload was not found")
	for name, tc := range map[string]struct {
		agent   stopAgent
		stopped bool
		asked   bool
	}{
		"completed": {
			agent:   stopAgent{stop: accepted, state: agentv1.GetWorkloadStatusResponse_STATE_COMPLETED},
			stopped: true, asked: true},
		"no record after an accepted stop": {
			agent: stopAgent{stop: accepted, statusErr: notFound}, stopped: true, asked: true},
		"still running": {
			agent: stopAgent{stop: accepted, state: agentv1.GetWorkloadStatusResponse_STATE_RUNNING}, asked: true},
		"status not answered": {
			agent: stopAgent{stop: accepted, statusErr: status.Error(codes.Unavailable, "")}, asked: true},
		"stop refused":                {agent: stopAgent{stop: &agentv1.StopResponse{Error: "docker"}, statusErr: notFound}},
		"stop not answered":           {agent: stopAgent{stopErr: status.Error(codes.DeadlineExceeded, ""), statusErr: notFound}},
		"stop answered with NotFound": {agent: stopAgent{stopErr: notFound, statusErr: notFound}},
	} {
		t.Run(name, func(t *testing.T) {
			agent := tc.agent
			err := stopAndConfirm(context.Background(), &agent, "workload", "7")
			if agent.lease != "7" {
				t.Fatalf("the stop names lease %q", agent.lease)
			}
			if (err == nil) != tc.stopped || agent.asked != tc.asked {
				t.Fatalf("error %v, status asked %v", err, agent.asked)
			}
		})
	}
}
