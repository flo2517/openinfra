package agentmanager

import (
	"errors"
	"testing"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestStopKeepingDataResultSeparatesAnOldAgentFromALostCall(t *testing.T) {
	for name, tc := range map[string]struct {
		response *agentv1.StopKeepingDataResponse
		err      error
		done     bool
		unknown  bool
	}{
		"stopped":             {response: &agentv1.StopKeepingDataResponse{Success: true}, done: true},
		"unknown workload":    {err: status.Error(codes.NotFound, ""), done: true},
		"method not listed":   {err: status.Error(codes.PermissionDenied, ""), unknown: true},
		"method not served":   {err: status.Error(codes.Unimplemented, ""), unknown: true},
		"connection lost":     {err: status.Error(codes.Unavailable, "")},
		"no answer in time":   {err: status.Error(codes.DeadlineExceeded, "")},
		"Docker did not stop": {response: &agentv1.StopKeepingDataResponse{Error: "docker"}},
	} {
		err := stopKeepingDataResult(tc.response, tc.err)
		if (err == nil) != tc.done || errors.Is(err, ErrStopKeepingDataUnknown) != tc.unknown {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
