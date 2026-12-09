// chainverify -- test-only E2E helper for tests/e2e/suites/60-agent-chain-verify.sh
// (issue #228 Phase A, ADR-044 §3, design §7.4). It is NOT part of any
// component and is never deployed: it exists because two of #228's E2E
// acceptance criteria need inputs the Control Plane itself would never send.
//
// Subcommands:
//
//	deploy-push    Send a DeployRequest directly to a Provider Agent's mTLS
//	               gRPC endpoint -- the forged push of ADR-044's threat table
//	               (a compromised pusher), which no Control Plane path
//	               produces: the orchestrator only ever pushes requests whose
//	               lease it just activated on chain. The Agent's answer is
//	               the check 0-4 verdict: a named FAILED_PRECONDITION
//	               refusal (lease_absent / lease_provider_mismatch / ...) or
//	               a deploy. The Agent's mTLS server accepts a client
//	               certificate chaining to the dev CA exactly like the
//	               Control Plane's (ADR-027's CA path in agent-cli's
//	               mtls.rs), so the dev client identity is the right
//	               credential here.
//
//	confirmation   Read pallet_scheduling::DeployConfirmations[lease_id] at
//	               the chain's finalized head over JSON-RPC and print the
//	               confirmation block (0 / absent = unconfirmed). The suite
//	               uses it as the authoritative chain-side evidence for the
//	               restart-resume row: the marker, read from the chain -- not
//	               the Agent's log -- is what "the confirmation landed" means
//	               (AGENTS.md's finality rule; design §4.4's re-read rule).
//	               This is a test assertion read, exactly like the slice 1
//	               integration test reads the reference head over RPC; it is
//	               never a path the Agent itself trusts (the Agent's own
//	               evidence is its light client's verified re-read).
//
// Exit codes (the suite branches on them): 0 = the operation completed (the
// printed line says what it concluded), 1 = usage error, 2 = transport/
// connectivity error (the suite retries or waits), 3 = a malformed value
// (refused loudly, never guessed -- AGENTS.md).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

const (
	exitUsage         = 1
	exitTransport     = 2
	exitMalformed     = 3
	defaultPushBudget = 45 * time.Second
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "deploy-push":
		err = runDeployPush(os.Args[2:])
	case "confirmation":
		err = runConfirmation(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "chainverify: unknown subcommand %q\n", os.Args[1])
		usage()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "chainverify: %v\n", err)
		os.Exit(exitUsage)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  chainverify deploy-push --agent HOST:PORT --workload-id ID --lease-id ID
                          [--image DIGEST] [--tls-cert F] [--tls-key F]
                          [--tls-ca F] [--tls-server-name N] [--timeout D]
  chainverify confirmation --lease-id ID [--rpc URL] [--timeout D]
`)
	os.Exit(exitUsage)
}

// ---------------------------------------------------------------------------
// deploy-push
// ---------------------------------------------------------------------------

func runDeployPush(args []string) error {
	fs := flag.NewFlagSet("deploy-push", flag.ContinueOnError)
	agent := fs.String("agent", "", "the Agent's gRPC endpoint (host:port)")
	workloadID := fs.String("workload-id", "", "workload_id to push (free-form for a forged push)")
	leaseID := fs.String("lease-id", "", "lease_id to push (the forged part: any value)")
	image := fs.String("image", "", "image reference (optional; the refusal checks fire before the image is ever executed)")
	certFile := fs.String("tls-cert", "", "client certificate PEM (the dev CA-chained client identity)")
	keyFile := fs.String("tls-key", "", "client key PEM")
	caFile := fs.String("tls-ca", "", "CA PEM the Agent's server trusts")
	serverName := fs.String("tls-server-name", "localhost", "TLS server name (must match the Agent certificate's SAN)")
	timeout := fs.Duration("timeout", defaultPushBudget, "RPC deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *agent == "" || *workloadID == "" || *leaseID == "" || *certFile == "" || *keyFile == "" || *caFile == "" {
		return fmt.Errorf("deploy-push requires --agent, --workload-id, --lease-id, --tls-cert, --tls-key, --tls-ca")
	}

	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return fmt.Errorf("load client identity: %w", err)
	}
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		return fmt.Errorf("read CA file: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("CA file contains no certificate")
	}
	// ADR-048: no NIST-curve transport defaults -- the same key-exchange
	// preference the Control Plane's internal/pki helper sets. The Agent's
	// rustls server only offers X25519-family groups anyway; this keeps the
	// test client compliant by construction, not by the server's mercy.
	tlsConfig := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		RootCAs:          caPool,
		ServerName:       *serverName,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}

	conn, err := grpc.NewClient(*agent, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	if err != nil {
		fmt.Printf("DEPLOY_TRANSPORT_ERROR dial: %v\n", err)
		os.Exit(exitTransport)
	}
	defer conn.Close() //nolint:errcheck // test tool; the process is ending

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	request := &agentv1.DeployRequest{
		WorkloadId: *workloadID,
		LeaseId:    *leaseID,
		Image:      *image,
		// Runtime unspecified; limits/workload_definition/vm deliberately
		// absent: the refusal rows this tool drives (lease_absent,
		// lease_provider_mismatch) fire in check 1, strictly before check 2
		// ever looks at the definition -- the forged push is minimal by
		// design. A push carrying all of it would test a different row.
	}
	response, err := agentv1.NewProviderAgentServiceClient(conn).Deploy(ctx, request)
	if err != nil {
		st, ok := status.FromError(err)
		if !ok {
			fmt.Printf("DEPLOY_TRANSPORT_ERROR %v\n", err)
			os.Exit(exitTransport)
		}
		// The refusal contract (design §3.4): FAILED_PRECONDITION carrying
		// the check name and the ids only. Printed verbatim for the suite
		// to grep -- nothing secret is in it by contract.
		fmt.Printf("DEPLOY_REFUSED %s %s\n", st.Code(), st.Message())
		return nil
	}
	fmt.Printf("DEPLOY_OK success=%t container_id=%s error=%s\n",
		response.GetSuccess(), response.GetContainerId(), response.GetError())
	return nil
}

// ---------------------------------------------------------------------------
// confirmation
// ---------------------------------------------------------------------------

func runConfirmation(args []string) error {
	fs := flag.NewFlagSet("confirmation", flag.ContinueOnError)
	leaseID := fs.String("lease-id", "", "the lease whose DeployConfirmations entry to read")
	rpc := fs.String("rpc", "http://127.0.0.1:9944", "the chain node's JSON-RPC endpoint (loopback; test-side reference read)")
	timeout := fs.Duration("timeout", 30*time.Second, "per-RPC deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *leaseID == "" {
		return fmt.Errorf("confirmation requires --lease-id")
	}
	id, err := strconv.ParseUint(*leaseID, 10, 64)
	if err != nil {
		return fmt.Errorf("--lease-id must be the decimal u64 of an on-chain lease: %w", err)
	}

	head, err := rpcCall(*rpc, *timeout, "chain_getFinalizedHead", nil)
	if err != nil {
		fmt.Printf("CONFIRMATION_TRANSPORT_ERROR chain_getFinalizedHead: %v\n", err)
		os.Exit(exitTransport)
	}
	headHash, err := jsonString(head)
	if err != nil || !strings.HasPrefix(headHash, "0x") || len(headHash) != 66 {
		fmt.Printf("CONFIRMATION_TRANSPORT_ERROR unexpected finalized head: %v\n", err)
		os.Exit(exitTransport)
	}

	key := "0x" + hex.EncodeToString(deployConfirmationsStorageKey(id))
	value, err := rpcCall(*rpc, *timeout, "state_getStorage", []json.RawMessage{mustJSON(key), mustJSON(headHash)})
	if err != nil {
		fmt.Printf("CONFIRMATION_TRANSPORT_ERROR state_getStorage: %v\n", err)
		os.Exit(exitTransport)
	}
	// Absent storage == ValueQuery default 0 == unconfirmed (the pallet's
	// own semantics; codec.rs decodes the same way).
	if string(value) == "null" {
		fmt.Println("CONFIRMATION_UNCONFIRMED")
		return nil
	}
	valueHex, err := jsonString(value)
	if err != nil {
		fmt.Printf("CONFIRMATION_TRANSPORT_ERROR state_getStorage result: %v\n", err)
		os.Exit(exitTransport)
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(valueHex, "0x"))
	if err != nil {
		fmt.Printf("CONFIRMATION_MALFORMED storage value is not hex: %v\n", err)
		os.Exit(exitMalformed)
	}
	// DeployConfirmations is a ValueQuery of a 4-byte block number; any
	// other length means the layout drifted -- refuse loudly (the codec
	// refuses it too; a test tool must not guess).
	if len(decoded) != 4 {
		fmt.Printf("CONFIRMATION_MALFORMED DeployConfirmations value is %d bytes, expected exactly 4\n", len(decoded))
		os.Exit(exitMalformed)
	}
	block := binary.LittleEndian.Uint32(decoded)
	if block == 0 {
		fmt.Println("CONFIRMATION_UNCONFIRMED")
		return nil
	}
	fmt.Printf("CONFIRMATION_BLOCK %d\n", block)
	return nil
}

// rpcCall is a minimal JSON-RPC 2.0 over HTTP POST client -- the same shape
// the slice 1 integration test's reference reads use, hand-rolled to keep the
// tool dependency-free beyond the protocol/grpc stack.
func rpcCall(endpoint string, timeout time.Duration, method string, params []json.RawMessage) (json.RawMessage, error) {
	var paramsBuf strings.Builder
	paramsBuf.WriteString("[")
	for i, p := range params {
		if i > 0 {
			paramsBuf.WriteString(",")
		}
		paramsBuf.Write(p)
	}
	paramsBuf.WriteString("]")

	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%s,"params":%s}`,
		mustJSONString(method), paramsBuf.String())
	request, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: timeout}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close() //nolint:errcheck // test tool
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned HTTP %d", method, response.StatusCode)
	}
	var decoded struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(response.Body).Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode %s response: %w", method, err)
	}
	if decoded.Error != nil {
		return nil, fmt.Errorf("%s failed: %s", method, decoded.Error.Message)
	}
	return decoded.Result, nil
}

func mustJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "chainverify: marshal %v: %v\n", v, err)
		os.Exit(exitUsage)
	}
	return raw
}

func mustJSONString(s string) json.RawMessage {
	raw, err := json.Marshal(s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "chainverify: marshal %q: %v\n", s, err)
		os.Exit(exitUsage)
	}
	return raw
}

func jsonString(raw json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}
