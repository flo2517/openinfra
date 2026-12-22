// Command workloadctl is minimal, scriptable tooling for
// ControlPlaneService's user-facing workload RPCs (issue #116): submit,
// get, and stop a workload over the same mTLS transport the Control
// Plane already requires, given an image pinned by digest and a few
// resource numbers.
//
// It exists because nothing previously let a developer or a test script
// (tests/e2e/run.sh, issue #117) drive SubmitWorkload/GetWorkload/
// StopWorkload without hand-rolling an mTLS gRPC call: the server does
// not register reflection (cmd/controlplane/main.go), so a generic tool
// like grpcurl cannot discover the schema without also shipping a
// descriptor set, and this repo's convention (see cmd/controlplane-admin,
// cmd/networkvalidator) is a small purpose-built Go binary against the
// already-generated protocol/generated/go types instead.
//
// Since these three RPCs went through ADR-016's authenticated slice 1
// (issue #92, superseding issue #12's "not yet authenticated" note),
// every call here also requires OPENINFRA_API_KEY -- a bearer key minted
// by `controlplane-admin create-user`/`issue-key`. TLS_CERT_FILE/
// TLS_KEY_FILE/TLS_CA_FILE/TLS_SERVER_NAME are the same mTLS client
// identity env vars tests/e2e/run.sh already exports for agent-cli; the
// Control Plane's mTLS transport auth does not distinguish callers by
// identity beyond the shared CA, so that identity is reused as-is.
//
// CONTROL_PLANE_GRPC_ADDR may be a comma-separated, ordered list of
// Control Plane replicas or independent Portals (ADR-064 §4). The first
// address that accepts a connection is used; see dialAny for why a call is
// never replayed on another address.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/pki"
	"github.com/openinfra/network/internal/workloadapi"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "workloadctl:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usageError()
	}
	// Validated before connect() dials anything: a typo'd subcommand or a
	// wrong arg count is a usage mistake, not a connectivity problem, and
	// should be reported as one even when TLS_CERT_FILE/TLS_KEY_FILE/
	// TLS_CA_FILE/TLS_SERVER_NAME aren't set -- an anticipated case for
	// ad-hoc interactive use (see this file's header comment), where an
	// unrelated TLS/dial error would otherwise mask the actual mistake.
	switch args[0] {
	case "submit":
		// Five positional arguments, then optional `--zone <zone>` and
		// `--profile <name>` in any order: options are validated here, before
		// connect(), so a typo is reported as a usage error.
		if len(args) < 6 {
			return errors.New(submitUsage)
		}
		if _, _, err := submitOptions(args[6:]); err != nil {
			return err
		}
	case "get":
		if len(args) != 2 {
			return errors.New("usage: workloadctl get <workload-id>")
		}
	case "stop":
		if len(args) != 2 {
			return errors.New("usage: workloadctl stop <workload-id>")
		}
	default:
		return usageError()
	}

	apiKey := os.Getenv("OPENINFRA_API_KEY")
	if apiKey == "" {
		return errors.New("OPENINFRA_API_KEY is required (mint one with `controlplane-admin create-user`)")
	}

	ctx := context.Background()
	client, closeConnection, err := connect(ctx)
	if err != nil {
		return err
	}
	defer closeConnection()

	switch args[0] {
	case "submit":
		zone, profile, err := submitOptions(args[6:])
		if err != nil {
			return err
		}
		return submit(ctx, client, apiKey, args[1], args[2], args[3], args[4], args[5], zone, profile)
	case "get":
		return get(ctx, client, apiKey, args[1])
	case "stop":
		return stop(ctx, client, apiKey, args[1])
	default:
		return usageError()
	}
}

// submitUsage is the one usage line for submit; it names both options.
const submitUsage = "usage: workloadctl submit <image@sha256:digest> <cpu-cores> <ram-mb> <storage-gb> <duration-seconds> [--zone <zone>] [--profile compute-intensive|memory-intensive|storage-intensive|latency-sensitive]"

// submitOptions parses the optional trailing `--zone <zone>` and
// `--profile <name>` pairs of a submit command, in any order. Unknown flags,
// a flag without a value, and an unknown profile are refused. The zone is
// WorkloadConstraints.required_zone, a hard placement filter, so a suite can
// steer a workload to the disposable Agent that declared that zone. The
// profile defaults to the value submit always used before the flag existed.
func submitOptions(extra []string) (string, sharedv1.WorkloadProfile, error) {
	var zone, profileName string
	for i := 0; i < len(extra); i += 2 {
		if i+1 >= len(extra) || extra[i+1] == "" {
			return "", 0, errors.New(submitUsage)
		}
		switch extra[i] {
		case "--zone":
			zone = extra[i+1]
		case "--profile":
			profileName = extra[i+1]
		default:
			return "", 0, errors.New(submitUsage)
		}
	}
	profile, err := workloadapi.ParseProfile(profileName)
	if err != nil {
		return "", 0, err
	}
	return zone, profile, nil
}

func usageError() error {
	return errors.New("usage: workloadctl {submit <image@sha256:digest> <cpu-cores> <ram-mb> <storage-gb> <duration-seconds> [--zone <zone>] [--profile <name>] | get <workload-id> | stop <workload-id>}")
}

// connect dials the Control Plane over mTLS using the same
// TLS_CERT_FILE/TLS_KEY_FILE/TLS_CA_FILE/TLS_SERVER_NAME env vars
// tests/e2e/run.sh already exports for agent-cli's Provider Agent side.
func connect(ctx context.Context) (controlplanev1.ControlPlaneServiceClient, func() error, error) {
	certFile := os.Getenv("TLS_CERT_FILE")
	keyFile := os.Getenv("TLS_KEY_FILE")
	caFile := os.Getenv("TLS_CA_FILE")
	serverName := os.Getenv("TLS_SERVER_NAME")
	if certFile == "" || keyFile == "" || caFile == "" || serverName == "" {
		return nil, nil, errors.New("TLS_CERT_FILE, TLS_KEY_FILE, TLS_CA_FILE, and TLS_SERVER_NAME are required")
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load client identity: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, nil, errors.New("CA file contains no certificate")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, RootCAs: pool, ServerName: serverName, CurvePreferences: pki.CurvePreferences(), VerifyConnection: pki.RequireEd25519Leaf}

	addresses := splitAddresses(os.Getenv("CONTROL_PLANE_GRPC_ADDR"))
	if len(addresses) == 0 {
		addresses = []string{"127.0.0.1:50051"}
	}
	connection, address, err := dialAny(ctx, addresses, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	if err != nil {
		return nil, nil, fmt.Errorf("connect Control Plane: %w", err)
	}
	if len(addresses) > 1 {
		fmt.Fprintln(os.Stderr, "workloadctl: connected to", address)
	}
	return controlplanev1.NewControlPlaneServiceClient(connection), connection.Close, nil
}

// maxAddresses bounds CONTROL_PLANE_GRPC_ADDR so a bad value cannot fan out.
const maxAddresses = 8

// dialTimeout bounds the connection attempt to each address. A variable so
// tests need not wait the full bound for a refused address.
var dialTimeout = 5 * time.Second

// splitAddresses parses CONTROL_PLANE_GRPC_ADDR: one address, or a
// comma-separated ordered list of independent Portals or replicas
// (ADR-064 §4).
func splitAddresses(raw string) []string {
	var addresses []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			addresses = append(addresses, trimmed)
		}
	}
	return addresses
}

// dialAny connects to the first address that accepts a connection, trying
// each at most once, in order. It fails over only while connecting: a call
// already sent is never replayed on another address, because independent
// Portals keep separate databases and do not share a request_id's
// idempotency (ADR-064 §3). Whatever answers is still authenticated by the
// same mTLS and API key; no address is trusted more than another.
func dialAny(ctx context.Context, addresses []string, options ...grpc.DialOption) (*grpc.ClientConn, string, error) {
	if len(addresses) > maxAddresses {
		return nil, "", fmt.Errorf("at most %d addresses are allowed in CONTROL_PLANE_GRPC_ADDR, got %d", maxAddresses, len(addresses))
	}
	var failures []string
	for _, address := range addresses {
		dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		connection, err := grpc.DialContext(dialCtx, address, append([]grpc.DialOption{grpc.WithBlock()}, options...)...)
		cancel()
		if err == nil {
			return connection, address, nil
		}
		failures = append(failures, fmt.Sprintf("%s: %v", address, err))
	}
	return nil, "", fmt.Errorf("no address accepted a connection (%s)", strings.Join(failures, "; "))
}

func withAuth(ctx context.Context, apiKey string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+apiKey)
}

func submit(ctx context.Context, client controlplanev1.ControlPlaneServiceClient, apiKey, image, cpuArg, ramArg, storageArg, durationArg, zone string, profile sharedv1.WorkloadProfile) error {
	cpu, err := parseFloat32(cpuArg, "cpu-cores")
	if err != nil {
		return err
	}
	ramMB, err := parseInt64(ramArg, "ram-mb")
	if err != nil {
		return err
	}
	storageGB, err := parseInt64(storageArg, "storage-gb")
	if err != nil {
		return err
	}
	duration, err := parseInt32(durationArg, "duration-seconds")
	if err != nil {
		return err
	}

	workloadID := uuid.NewString()
	requestID := uuid.NewString()
	request := &controlplanev1.SubmitWorkloadRequest{
		RequestId: requestID,
		Image:     image,
		Definition: &sharedv1.WorkloadDefinition{
			WorkloadId: workloadID,
			// --profile picks the workload profile; without it the value is
			// COMPUTE_INTENSIVE, as before the flag existed. UNSPECIFIED is
			// rejected by validateSubmission, so submitOptions never returns it.
			Profile: profile,
			Requirements: &sharedv1.ResourceRequirements{
				Cpu:       cpu,
				RamMb:     ramMB,
				StorageGb: storageGB,
			},
			DurationSeconds: duration,
		},
	}
	if zone != "" {
		request.Definition.Constraints = &sharedv1.WorkloadConstraints{RequiredZone: zone}
	}

	callCtx, cancel := context.WithTimeout(withAuth(ctx, apiKey), 15*time.Second)
	defer cancel()
	response, err := client.SubmitWorkload(callCtx, request)
	if err != nil {
		return fmt.Errorf("SubmitWorkload: %w", err)
	}
	fmt.Println("workload_id:", response.WorkloadId)
	fmt.Println("request_id:", requestID)
	fmt.Println("state:", response.State.String())
	return nil
}

func get(ctx context.Context, client controlplanev1.ControlPlaneServiceClient, apiKey, workloadID string) error {
	callCtx, cancel := context.WithTimeout(withAuth(ctx, apiKey), 15*time.Second)
	defer cancel()
	response, err := client.GetWorkload(callCtx, &controlplanev1.GetWorkloadRequest{WorkloadId: workloadID})
	if err != nil {
		return fmt.Errorf("GetWorkload: %w", err)
	}
	fmt.Println("workload_id:", response.WorkloadId)
	fmt.Println("state:", response.State.String())
	fmt.Println("provider_id:", response.ProviderId)
	fmt.Println("lease_id:", response.LeaseId)
	fmt.Println("container_id:", response.ContainerId)
	fmt.Println("error_code:", response.ErrorCode)
	return nil
}

func stop(ctx context.Context, client controlplanev1.ControlPlaneServiceClient, apiKey, workloadID string) error {
	requestID := uuid.NewString()
	callCtx, cancel := context.WithTimeout(withAuth(ctx, apiKey), 15*time.Second)
	defer cancel()
	response, err := client.StopWorkload(callCtx, &controlplanev1.StopWorkloadRequest{RequestId: requestID, WorkloadId: workloadID})
	if err != nil {
		return fmt.Errorf("StopWorkload: %w", err)
	}
	fmt.Println("workload_id:", response.WorkloadId)
	fmt.Println("state:", response.State.String())
	return nil
}

func parseFloat32(value, name string) (float32, error) {
	parsed, err := strconv.ParseFloat(value, 32)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", name, err)
	}
	return float32(parsed), nil
}

func parseInt64(value, name string) (int64, error) {
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", name, err)
	}
	return parsed, nil
}

func parseInt32(value, name string) (int32, error) {
	parsed, err := strconv.ParseInt(value, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", name, err)
	}
	return int32(parsed), nil
}
