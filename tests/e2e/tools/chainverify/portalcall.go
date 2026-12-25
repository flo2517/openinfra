package main

// portal-call sends one Portal command straight to an Agent, with the client identity it is given, and prints the
// Agent's answer: the commands a Portal's own Control Plane would never send about another Portal's workload
// (suite 113, ADR-064 Amendment 2).

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func runPortalCall(args []string) error {
	fs := flag.NewFlagSet("portal-call", flag.ContinueOnError)
	call := fs.String("call", "", "status, stop, stop-keeping-data, usage or delete-volume")
	workloadID := fs.String("workload-id", "", "the workload the command names")
	volumeID := fs.String("volume-id", "", "the volume delete-volume names")
	leaseID := fs.String("lease-id", "", "the lease a stop names (may be empty)")
	endpoint := agentFlags(fs)
	timeout := fs.Duration("timeout", defaultPushBudget, "RPC deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch *call {
	case "status", "stop", "stop-keeping-data", "usage":
		if *workloadID == "" {
			return fmt.Errorf("portal-call --call %s requires --workload-id", *call)
		}
	case "delete-volume":
		if *volumeID == "" {
			return fmt.Errorf("portal-call --call delete-volume requires --volume-id")
		}
	default:
		return fmt.Errorf("portal-call requires --call status|stop|stop-keeping-data|usage|delete-volume")
	}
	conn, err := endpoint.dial()
	if err != nil {
		return err
	}
	defer conn.Close() //nolint:errcheck // test tool; the process is ending

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	client := agentv1.NewProviderAgentServiceClient(conn)
	var answer string
	started := time.Now()
	switch *call {
	case "status":
		var response *agentv1.GetWorkloadStatusResponse
		if response, err = client.GetWorkloadStatus(ctx, &agentv1.GetWorkloadStatusRequest{WorkloadId: *workloadID}); err == nil {
			answer = fmt.Sprintf("state=%s", response.GetState())
		}
	case "stop":
		var response *agentv1.StopResponse
		if response, err = client.Stop(ctx, &agentv1.StopRequest{WorkloadId: *workloadID, LeaseId: *leaseID}); err == nil {
			answer = fmt.Sprintf("success=%t error=%s", response.GetSuccess(), response.GetError())
		}
	case "stop-keeping-data":
		var response *agentv1.StopKeepingDataResponse
		request := &agentv1.StopKeepingDataRequest{WorkloadId: *workloadID, LeaseId: *leaseID}
		if response, err = client.StopKeepingData(ctx, request); err == nil {
			answer = fmt.Sprintf("success=%t error=%s", response.GetSuccess(), response.GetError())
		}
	case "usage":
		var response *agentv1.GetUsageSummaryResponse
		if response, err = client.GetUsageSummary(ctx, &agentv1.GetUsageSummaryRequest{WorkloadId: *workloadID}); err == nil {
			answer = fmt.Sprintf("lease=%s", response.GetSummary().GetLeaseId())
		}
	case "delete-volume":
		var response *agentv1.DeleteVolumeResponse
		if response, err = client.DeleteVolume(ctx, &agentv1.DeleteVolumeRequest{VolumeId: *volumeID}); err == nil {
			answer = fmt.Sprintf("success=%t error=%s", response.GetSuccess(), response.GetError())
		}
	}
	if err != nil {
		st, ok := status.FromError(err)
		// A call the Agent never answered is not a refusal: a suite that expects a refusal must not take it for one.
		if !ok || st.Code() == codes.Unavailable || st.Code() == codes.DeadlineExceeded {
			fmt.Printf("CALL_TRANSPORT_ERROR after %s: %v\n", time.Since(started).Round(time.Millisecond), err)
			os.Exit(exitTransport)
		}
		fmt.Printf("CALL_REFUSED %s %s\n", st.Code(), st.Message())
		return nil
	}
	fmt.Printf("CALL_OK %s\n", answer)
	return nil
}
