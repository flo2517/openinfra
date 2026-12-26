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
//	               a deploy. The Agent only takes commands from a pinned
//	               Portal key (ADR-027 Amendment 1), and the dev stack pins
//	               the dev client identity's, so it is the right credential
//	               here.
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
//	offer          Read pallet_resource_market::Offers[account] at the
//	               chain's finalized head and report whether the provider
//	               holds an on-chain offer (exit 0 = present, 4 = absent --
//	               a retryable state, never an error). Suite 70's
//	               candidate-set prerequisite: the on-chain scheduling path
//	               scores providers through a bridge that reads Offers, so a
//	               provider without an on-chain offer is not a candidate at
//	               all; the suite waits for the Control Plane's reconciler
//	               to announce the disposable Agent's offer before it stops
//	               the Control Plane. Issue #281's re-run added it.
//
//	agent-active   Read one Agent's heartbeat payload on stdin (the signed
//	               bytes the Control Plane keeps in Redis) and print, one per
//	               line, the workloads that hold a place on that Agent by its
//	               own record. Suite 10 uses it to check that a stop gives the
//	               place back (issue #152): neither the database nor Docker
//	               shows it.
//
// Exit codes (the suite branches on them): 0 = the operation completed (the
// printed line says what it concluded), 1 = usage error, 2 = transport/
// connectivity error (the suite retries or waits), 3 = a malformed value
// (refused loudly, never guessed -- AGENTS.md), 4 = offer absent at the
// finalized head (retryable; only the offer subcommand produces it).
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
	exitUsage     = 1
	exitTransport = 2
	exitMalformed = 3
	// exitAbsent is the offer subcommand's "not present at the finalized
	// head yet" state -- a retryable state a waiting suite polls on, never
	// an error (the reconciler has simply not announced yet).
	exitAbsent        = 4
	defaultPushBudget = 45 * time.Second
)

// defaultRPCURL is the node's loopback JSON-RPC address: 9944 plus
// OPENINFRA_PORT_OFFSET (default 0), so one offset moves the tool with the stack.
func defaultRPCURL() string {
	offset, _ := strconv.Atoi(os.Getenv("OPENINFRA_PORT_OFFSET"))
	return fmt.Sprintf("http://127.0.0.1:%d", 9944+offset)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "deploy-push":
		err = runDeployPush(os.Args[2:])
	case "tcp-proxy":
		err = runTCPProxy(os.Args[2:])
	case "portal-call":
		err = runPortalCall(os.Args[2:])
	case "confirmation":
		err = runConfirmation(os.Args[2:])
	case "offer":
		err = runOffer(os.Args[2:])
	case "storage-commitments":
		err = runStorageCommitments(os.Args[2:])
	case "agent-active":
		err = runAgentActive(os.Args[2:], os.Stdin, os.Stdout)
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
  chainverify portal-call --call status|stop|stop-keeping-data|usage|delete-volume --agent HOST:PORT
                          [--workload-id ID] [--lease-id ID] [--volume-id ID]
                          [--tls-cert F] [--tls-key F] [--tls-ca F] [--tls-server-name N] [--timeout D]
  chainverify tcp-proxy --listen HOST:PORT --to HOST:PORT
  chainverify confirmation --lease-id ID [--rpc URL] [--timeout D]
  chainverify offer --account HEX64 [--rpc URL] [--timeout D]
  chainverify agent-active --provider HEX64 < heartbeat-payload
  chainverify storage-commitments --node HEX64 --tenant HEX64 [--rpc URL] [--timeout D]
`)
	os.Exit(exitUsage)
}

// agentEndpoint is how a subcommand reaches a Provider Agent: its address, and the client identity it calls as.
type agentEndpoint struct {
	agent, certFile, keyFile, caFile, serverName *string
}

func agentFlags(fs *flag.FlagSet) agentEndpoint {
	return agentEndpoint{
		agent:      fs.String("agent", "", "the Agent's gRPC endpoint (host:port)"),
		certFile:   fs.String("tls-cert", "", "client certificate PEM (the dev CA-chained client identity)"),
		keyFile:    fs.String("tls-key", "", "client key PEM"),
		caFile:     fs.String("tls-ca", "", "CA PEM the Agent's server trusts"),
		serverName: fs.String("tls-server-name", "localhost", "TLS server name (must match the Agent certificate's SAN)"),
	}
}

// dial returns a connection to the Agent, which is made at the first call. A dial that cannot be set up ends the
// process with the transport exit code.
func (e agentEndpoint) dial() (*grpc.ClientConn, error) {
	if *e.agent == "" || *e.certFile == "" || *e.keyFile == "" || *e.caFile == "" {
		return nil, fmt.Errorf("--agent, --tls-cert, --tls-key and --tls-ca are required")
	}
	cert, err := tls.LoadX509KeyPair(*e.certFile, *e.keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client identity: %w", err)
	}
	caPEM, err := os.ReadFile(*e.caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("CA file contains no certificate")
	}
	// ADR-048: no NIST-curve transport defaults -- the same key-exchange
	// preference the Control Plane's internal/pki helper sets. The Agent's
	// rustls server only offers X25519-family groups anyway; this keeps the
	// test client compliant by construction, not by the server's mercy.
	tlsConfig := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		RootCAs:          caPool,
		ServerName:       *e.serverName,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}

	conn, err := grpc.NewClient(*e.agent, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	if err != nil {
		fmt.Printf("AGENT_TRANSPORT_ERROR dial: %v\n", err)
		os.Exit(exitTransport)
	}
	return conn, nil
}

// ---------------------------------------------------------------------------
// deploy-push
// ---------------------------------------------------------------------------

func runDeployPush(args []string) error {
	fs := flag.NewFlagSet("deploy-push", flag.ContinueOnError)
	endpoint := agentFlags(fs)
	workloadID := fs.String("workload-id", "", "workload_id to push (free-form for a forged push)")
	leaseID := fs.String("lease-id", "", "lease_id to push (the forged part: any value)")
	image := fs.String("image", "", "image reference (optional; the refusal checks fire before the image is ever executed)")
	timeout := fs.Duration("timeout", defaultPushBudget, "RPC deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *workloadID == "" || *leaseID == "" {
		return fmt.Errorf("deploy-push requires --workload-id and --lease-id")
	}

	conn, err := endpoint.dial()
	if err != nil {
		return err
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
	rpc := fs.String("rpc", defaultRPCURL(), "the chain node's JSON-RPC endpoint (loopback; test-side reference read)")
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

// ---------------------------------------------------------------------------
// offer
// ---------------------------------------------------------------------------

// runOffer reads pallet_resource_market::Offers[account] at the chain's
// FINALIZED head and reports whether the provider holds an on-chain offer.
//
// Issue #281's suite-70 re-run needs it: the on-chain scheduling path's
// candidate set (pallet-scheduling's SchedulableProviders mirror, scored
// through the runtime's SchedulingCandidateBridge) reads Offers -- a provider
// without an on-chain offer is not a candidate at all, and a v2 workload
// additionally skips providers without a published encryption key. The
// Control Plane's resourcemarket reconciler announces each schedulable
// provider's offer on its 30s tick, so suite 70 waits for the disposable
// Agent's offer to LAND before stopping the Control Plane -- this subcommand
// is that wait's chain-side read (the offer, like the registration and the
// bond, is one of "the chain's eligibility facts" the suite names; the read
// is the chain's, never the Control Plane's).
//
// Exit codes: 0 = present (the printed line carries the offer's cpu/ram/
// storage), 4 = absent at the finalized head (a retryable state, never an
// error), 2 = transport, 3 = a value that does not decode as the runtime's
// ResourceOffer shape (refused loudly, never guessed -- AGENTS.md).
func runOffer(args []string) error {
	fs := flag.NewFlagSet("offer", flag.ContinueOnError)
	accountFlag := fs.String("account", "", "the provider's 64-hex chain account whose Offers entry to read")
	rpc := fs.String("rpc", defaultRPCURL(), "the chain node's JSON-RPC endpoint (loopback; test-side reference read)")
	timeout := fs.Duration("timeout", 30*time.Second, "per-RPC deadline")
	requireVM := fs.Bool("require-vm", false, "exit absent (4) until the offer declares virtualization_capable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *accountFlag == "" {
		return fmt.Errorf("offer requires --account")
	}
	decodedAccount, err := hex.DecodeString(*accountFlag)
	if err != nil || len(decodedAccount) != 32 {
		return fmt.Errorf("--account must be 64 hex characters (a 32-byte chain account): %w", err)
	}
	var account [32]byte
	copy(account[:], decodedAccount)

	head, err := rpcCall(*rpc, *timeout, "chain_getFinalizedHead", nil)
	if err != nil {
		fmt.Printf("OFFER_TRANSPORT_ERROR chain_getFinalizedHead: %v\n", err)
		os.Exit(exitTransport)
	}
	headHash, err := jsonString(head)
	if err != nil || !strings.HasPrefix(headHash, "0x") || len(headHash) != 66 {
		fmt.Printf("OFFER_TRANSPORT_ERROR unexpected finalized head: %v\n", err)
		os.Exit(exitTransport)
	}

	key := "0x" + hex.EncodeToString(offersStorageKey(account))
	value, err := rpcCall(*rpc, *timeout, "state_getStorage", []json.RawMessage{mustJSON(key), mustJSON(headHash)})
	if err != nil {
		fmt.Printf("OFFER_TRANSPORT_ERROR state_getStorage: %v\n", err)
		os.Exit(exitTransport)
	}
	if string(value) == "null" {
		fmt.Println("OFFER_ABSENT")
		os.Exit(exitAbsent)
	}
	valueHex, err := jsonString(value)
	if err != nil {
		fmt.Printf("OFFER_TRANSPORT_ERROR state_getStorage result: %v\n", err)
		os.Exit(exitTransport)
	}
	decodedValue, err := hex.DecodeString(strings.TrimPrefix(valueHex, "0x"))
	if err != nil {
		fmt.Printf("OFFER_MALFORMED storage value is not hex: %v\n", err)
		os.Exit(exitMalformed)
	}
	cpu, ram, storageGB, virtualization, err := decodeResourceOffer(decodedValue)
	if err != nil {
		fmt.Printf("OFFER_MALFORMED %v\n", err)
		os.Exit(exitMalformed)
	}
	if *requireVM && !virtualization {
		// The Announce step creates the offer before DeclareAttributes sets virtualization_capable,
		// and the chain refuses a VM order until it is set. Absent (retry) until it is.
		fmt.Printf("OFFER_NO_VM cpu=%d ram=%d storage=%d virtualization=false\n", cpu, ram, storageGB)
		os.Exit(exitAbsent)
	}
	fmt.Printf("OFFER_PRESENT cpu=%d ram=%d storage=%d virtualization=%t\n", cpu, ram, storageGB, virtualization)
	return nil
}

// decodeResourceOfferShape decodes the runtime's ResourceOffer storage shape
// -- cpu(u32 LE) + ram(u64 LE) + storage(u64 LE) + capabilities(compact
// length + bytes) + zone(compact length + bytes) + virtualization_capable
// (one byte) + gpu_count(one byte) + gpu_class(compact length + bytes) -- with
// a bounds check on every field and an exact-length tail check. The stored shape
// carries zone, virtualization_capable and the GPU fields even when
// announce_offer's call arguments do not. Any deviation from this shape is a
// malformed value (the runtime's layout drifted), never a guessed decode; the
// test reads the bytes the runtime itself wrote.
func decodeResourceOffer(data []byte) (cpu uint32, ram uint64, storageGB uint64, virtualization bool, err error) {
	if len(data) < 20 {
		return 0, 0, 0, false, fmt.Errorf("ResourceOffer is %d bytes, shorter than its 20-byte fixed prefix", len(data))
	}
	cpu = binary.LittleEndian.Uint32(data[0:4])
	ram = binary.LittleEndian.Uint64(data[4:12])
	storageGB = binary.LittleEndian.Uint64(data[12:20])
	pos := 20
	skipBytes := func(field string) error {
		size, length, ok := decodeCompactBounded(data[pos:])
		if !ok {
			return fmt.Errorf("ResourceOffer %s length is not a valid compact encoding", field)
		}
		if length > len(data)-pos-size {
			return fmt.Errorf("ResourceOffer %s length %d exceeds the encoded value", field, length)
		}
		pos += size + length
		return nil
	}
	for _, field := range [2]string{"capabilities", "zone"} {
		if err := skipBytes(field); err != nil {
			return 0, 0, 0, false, err
		}
	}
	if len(data)-pos < 2 {
		return 0, 0, 0, false, fmt.Errorf("ResourceOffer has %d bytes past zone, too few for virtualization_capable and gpu_count", len(data)-pos)
	}
	if data[pos] > 1 {
		return 0, 0, 0, false, fmt.Errorf("ResourceOffer virtualization_capable is 0x%02x, not a SCALE bool", data[pos])
	}
	virtualization = data[pos] == 1
	pos += 2
	if err := skipBytes("gpu_class"); err != nil {
		return 0, 0, 0, false, err
	}
	if pos != len(data) {
		return 0, 0, 0, false, fmt.Errorf("ResourceOffer has %d bytes past gpu_class", len(data)-pos)
	}
	return cpu, ram, storageGB, virtualization, nil
}

// decodeResourceOfferShape is decodeResourceOffer without the virtualization flag.
func decodeResourceOfferShape(data []byte) (cpu uint32, ram uint64, storageGB uint64, err error) {
	cpu, ram, storageGB, _, err = decodeResourceOffer(data)
	return cpu, ram, storageGB, err
}

// decodeCompactBounded decodes a SCALE compact-unsigned length for a bounded
// field (modes 0-2; mode 3's big-integer form cannot encode a length these
// bounded fields -- MaxCapabilitiesLen 256, MaxZoneLen 64 -- can hold).
// Returns the encoding's width, the decoded value, and whether the bytes were
// a valid compact encoding.
func decodeCompactBounded(data []byte) (size int, value int, ok bool) {
	if len(data) == 0 {
		return 0, 0, false
	}
	switch data[0] & 0x03 {
	case 0:
		return 1, int(data[0] >> 2), true
	case 1:
		if len(data) < 2 {
			return 0, 0, false
		}
		return 2, int(binary.LittleEndian.Uint16(data[0:2]) >> 2), true
	case 2:
		if len(data) < 4 {
			return 0, 0, false
		}
		return 4, int(binary.LittleEndian.Uint32(data[0:4]) >> 2), true
	default:
		return 0, 0, false
	}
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
