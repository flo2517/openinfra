// Command killchain is the test-only chain driver for the kill-Control-Plane
// suite (tests/e2e/suites/91-kill-k6-k7.sh, ADR-043 §2 rows K6 and K7,
// issue #338). It is never deployed. It talks to the Substrate node over
// JSON-RPC and never to the Control Plane.
//
// Subcommands:
//
//	round          K6: print a finalized round result; exit 3 while not closed
//	reputation     K6: print a provider's finalized reputation vector
//	reward         K6: print a provider's finalized reward points
//	settle-reward  K6: submit settle_provider_reward(lease) as the registrar's account
//	escrow-state   K7: print a lease's finalized escrow state
//	escrow-charged print a lease's finalized escrow state and charged total
//	settle-escrow  K7: submit complete_and_payout(lease, summary) from a JSON summary
//	release-payout K7: submit release_payout(lease) once the dispute window is over
//	payout         K7: print a lease's finalized payout: block, amount, protocol fee in
//	               it, and what the provider's balance gained in that block
//	provider-state print a provider's finalized status and bond, and its account's next nonce
//	provider-unbond submit request_unbond as the provider whose raw 32-byte identity key is -identity
//	fetch-usage    K7: fetch the provider-signed summary from its Agent over mTLS
//	               (no Control Plane in the path) and write it as settle-escrow JSON
//
// Exit codes: 0 success, 3 "not yet" (polling reads only), 1 failure.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/blockchainbridge"
)

const exitNotYet = 3

// submitWaitTimeout bounds the wait for a submitted call's outcome.
const submitWaitTimeout = 120 * time.Second

func main() {
	code, err := run(context.Background(), os.Args[1:], os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "killchain:", err)
	}
	os.Exit(code)
}

func run(ctx context.Context, args []string, out *os.File) (int, error) {
	if len(args) == 0 {
		return 1, errors.New("usage: killchain {round|reputation|reward|processed-lease|settle-reward|escrow-state|escrow-charged|settle-escrow|release-payout|payout|provider-state|provider-unbond|fetch-usage} [flags]")
	}
	cmd, rest := args[0], args[1:]
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	rpcURL := flags.String("rpc", "http://127.0.0.1:9944", "Substrate JSON-RPC endpoint")
	provider := flags.String("provider", "", "provider account, 64 hex chars")
	round := flags.Uint64("round", 0, "round number")
	dimension := flags.String("dimension", "compute", "score dimension name")
	lease := flags.Uint64("lease", 0, "lease id")
	fromBlock := flags.Uint64("from-block", 0, "payout: first block to look in")
	keyFile := flags.String("key", "", "PKCS#8 PEM of the account that signs the submitted extrinsic")
	identityFile := flags.String("identity", "", "provider-unbond: the provider's identity.key file")
	summaryFile := flags.String("summary", "", "JSON file with the provider-signed metering summary")
	agentEndpoint := flags.String("agent", "", "fetch-usage: Agent gRPC endpoint, host:port")
	workload := flags.String("workload", "", "fetch-usage: workload id")
	certFile := flags.String("cert", "", "fetch-usage: client certificate (PEM)")
	keyFile2 := flags.String("client-key", "", "fetch-usage: client private key (PEM)")
	caFile := flags.String("ca", "", "fetch-usage: CA certificate (PEM)")
	if err := flags.Parse(rest); err != nil {
		return 1, err
	}

	if cmd == "fetch-usage" {
		return fetchUsage(ctx, out, *rpcURL, *agentEndpoint, *provider, *workload, *certFile, *keyFile2, *caFile, *summaryFile)
	}

	rpc, err := blockchainbridge.NewRPCClient(*rpcURL, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return 1, err
	}

	switch cmd {
	case "provider-state":
		// Suite 118 compares two of these lines: the same line means that the provider sent nothing in between.
		id, err := parseAccount(*provider)
		if err != nil {
			return 1, err
		}
		state, found, err := blockchainbridge.ReadProviderState(ctx, rpc, id)
		if err != nil {
			return 1, err
		}
		if !found {
			fmt.Fprintln(out, "not registered")
			return exitNotYet, nil
		}
		fmt.Fprintln(out, state)
		return 0, nil

	case "provider-unbond":
		seed, err := os.ReadFile(*identityFile)
		if err != nil {
			return 1, err
		}
		registrar, err := blockchainbridge.NewRegistrarFromSeed(rpc, seed)
		if err != nil {
			return 1, err
		}
		ctx, cancel := context.WithTimeout(ctx, submitWaitTimeout)
		defer cancel()
		// A key put in force by a rotation signs for the provider's account.
		if err := registrar.ResolveIdentity(ctx); err != nil {
			return 1, err
		}
		included, err := registrar.SubmitCallAndWait(ctx, blockchainbridge.EncodeRequestUnbondCall())
		if err != nil {
			return 1, err
		}
		fmt.Fprintf(out, "request_unbond included in block %d\n", included.Block)
		return 0, nil

	case "round":
		id, err := parseAccount(*provider)
		if err != nil {
			return 1, err
		}
		dim, err := blockchainbridge.ParseScoreDimension(*dimension)
		if err != nil {
			return 1, err
		}
		result, found, err := rpc.FinalizedRoundResult(ctx, id, *round, dim)
		if err != nil {
			return 1, err
		}
		if !found {
			fmt.Fprintln(out, "not closed")
			return exitNotYet, nil
		}
		fmt.Fprintf(out, "%s score_bps=%d submissions=%d committee_target=%d\n",
			result.Status, result.ScoreBps, result.Submissions, result.CommitteeTarget)
		return 0, nil

	case "reputation":
		id, err := parseAccount(*provider)
		if err != nil {
			return 1, err
		}
		vector, found, err := rpc.LatestReputationVector(ctx, id)
		if err != nil {
			return 1, err
		}
		if !found {
			return exitNotYet, nil
		}
		fmt.Fprintf(out, "compute=%d storage=%d network=%d availability=%d reliability=%d global=%d\n",
			vector.Compute, vector.Storage, vector.Network, vector.Availability, vector.Reliability, vector.Global)
		return 0, nil

	case "processed-lease":
		// Prints the points ProcessedLeases holds for the lease at the finalized head, or
		// "missing" when the pallet has no record (a settle that did not credit it).
		points, found, err := rpc.LatestProcessedLeasePoints(ctx, *lease)
		if err != nil {
			return 1, err
		}
		if !found {
			fmt.Fprintln(out, "missing")
			return 0, nil
		}
		fmt.Fprintln(out, points)
		return 0, nil

	case "reward":
		id, err := parseAccount(*provider)
		if err != nil {
			return 1, err
		}
		points, err := rpc.LatestProviderRewardPoints(ctx, id)
		if err != nil {
			return 1, err
		}
		fmt.Fprintln(out, points)
		return 0, nil

	case "escrow-state":
		registrar, err := openRegistrar(rpc, *keyFile)
		if err != nil {
			return 1, err
		}
		state, found, err := registrar.FinalizedEscrowState(ctx, *lease)
		if err != nil {
			return 1, err
		}
		if !found {
			return exitNotYet, nil
		}
		fmt.Fprintln(out, state)
		return 0, nil

	case "escrow-charged":
		view, found, err := blockchainbridge.FinalizedEscrowView(ctx, rpc, *lease)
		if err != nil {
			return 1, err
		}
		if !found {
			return exitNotYet, nil
		}
		fmt.Fprintln(out, view.State, view.Charged)
		return 0, nil

	case "payout":
		id, err := parseAccount(*provider)
		if err != nil {
			return 1, err
		}
		payout, found, err := blockchainbridge.FinalizedPayout(ctx, rpc, *lease, id, *fromBlock)
		if err != nil {
			return 1, err
		}
		if !found {
			return exitNotYet, nil
		}
		fmt.Fprintln(out, payout.Block, payout.Amount, payout.Fee, payout.Credited)
		return 0, nil

	case "release-payout":
		registrar, err := openRegistrar(rpc, *keyFile)
		if err != nil {
			return 1, err
		}
		waitCtx, cancel := context.WithTimeout(ctx, submitWaitTimeout)
		defer cancel()
		included, err := registrar.SubmitCallAndWait(waitCtx, blockchainbridge.EncodeReleasePayoutCall(*lease))
		if err != nil {
			return 1, err
		}
		fmt.Fprintf(out, "included in block %d (final=%t)\n", included.Block, included.Final)
		return 0, nil

	case "settle-reward":
		registrar, err := openRegistrar(rpc, *keyFile)
		if err != nil {
			return 1, err
		}
		// The call is awaited for inclusion, so a dispatch error (for example
		// DisputeWindowOpen) is returned by name instead of reported as submitted.
		waitCtx, cancel := context.WithTimeout(ctx, submitWaitTimeout)
		defer cancel()
		included, err := registrar.SubmitCallAndWait(waitCtx, blockchainbridge.EncodeSettleProviderRewardCall(*lease))
		if err != nil {
			return 1, err
		}
		fmt.Fprintf(out, "included in block %d (final=%t)\n", included.Block, included.Final)
		return 0, nil

	case "settle-escrow":
		registrar, err := openRegistrar(rpc, *keyFile)
		if err != nil {
			return 1, err
		}
		summary, err := loadSummary(*summaryFile)
		if err != nil {
			return 1, err
		}
		call, err := blockchainbridge.EncodeCompleteAndPayoutCall(*lease, summary)
		if err != nil {
			return 1, err
		}
		sinceBlock, err := blockchainbridge.FinalizedNumber(ctx, rpc)
		if err != nil {
			return 1, err
		}
		hash, err := registrar.SubmitCall(ctx, call)
		if err != nil {
			return 1, err
		}
		fmt.Fprintf(out, "submitted 0x%x\n", hash)
		// The node's pool accepts a call that then fails in its block, so the
		// finalized outcome is read here and a failure is reported with its name.
		waitCtx, cancel := context.WithTimeout(ctx, submitWaitTimeout)
		defer cancel()
		outcome, err := blockchainbridge.ExtrinsicOutcome(waitCtx, rpc, hash, sinceBlock)
		if err != nil {
			return 1, err
		}
		fmt.Fprintf(out, "%s\n", outcome)
		if strings.Contains(outcome, "failed") {
			return 1, errors.New("the settlement call failed: " + outcome)
		}
		return 0, nil
	}
	return 1, fmt.Errorf("unknown subcommand %q", cmd)
}

func parseAccount(value string) ([32]byte, error) {
	var id [32]byte
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 32 {
		return id, fmt.Errorf("account %q must be 64 hex characters", value)
	}
	copy(id[:], raw)
	return id, nil
}

func openRegistrar(rpc *blockchainbridge.RPCClient, keyFile string) (*blockchainbridge.Registrar, error) {
	if keyFile == "" {
		return nil, errors.New("-key is required for submitting commands")
	}
	return blockchainbridge.NewRegistrarFromPKCS8File(rpc, keyFile)
}

// summaryJSON is the provider-signed MeteringSummary as the suite writes it
// (field names follow the proto shared.v1.MeteringSummary; the signature is
// the 64-byte Ed25519 signature the Agent returned, hex-encoded).
type summaryJSON struct {
	WorkloadID            string `json:"workload_id"`
	LeaseID               uint64 `json:"lease_id"`
	Sequence              uint64 `json:"sequence"`
	PeriodStart           uint64 `json:"period_start"`
	PeriodEnd             uint64 `json:"period_end"`
	CPUCoreSeconds        uint64 `json:"cpu_core_seconds"`
	RAMMBSeconds          uint64 `json:"ram_mb_seconds"`
	StorageGBSeconds      uint64 `json:"storage_gb_seconds"`
	NetworkEgressMB       uint64 `json:"network_egress_mb"`
	NetworkIngressMB      uint64 `json:"network_ingress_mb"`
	GPUSeconds            uint64 `json:"gpu_seconds"`
	FinalStatement        bool   `json:"final_statement"`
	MeteringSchemaVersion uint16 `json:"metering_schema_version"`
	Signature             string `json:"signature"`
}

func loadSummary(path string) (blockchainbridge.OnchainMeteringSummary, error) {
	var empty blockchainbridge.OnchainMeteringSummary
	if path == "" {
		return empty, errors.New("-summary is required for settle-escrow")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return empty, err
	}
	var in summaryJSON
	if err := json.Unmarshal(raw, &in); err != nil {
		return empty, fmt.Errorf("summary %s: %w", path, err)
	}
	sig, err := hex.DecodeString(in.Signature)
	if err != nil || len(sig) != 64 {
		return empty, errors.New("summary signature must be 64 bytes of hex")
	}
	summary := blockchainbridge.OnchainMeteringSummary{
		WorkloadID:            in.WorkloadID,
		LeaseID:               in.LeaseID,
		Sequence:              in.Sequence,
		PeriodStart:           in.PeriodStart,
		PeriodEnd:             in.PeriodEnd,
		CPUCoreSeconds:        in.CPUCoreSeconds,
		RAMMBSeconds:          in.RAMMBSeconds,
		StorageGBSeconds:      in.StorageGBSeconds,
		NetworkEgressMB:       in.NetworkEgressMB,
		NetworkIngressMB:      in.NetworkIngressMB,
		GPUSeconds:            in.GPUSeconds,
		FinalStatement:        in.FinalStatement,
		MeteringSchemaVersion: in.MeteringSchemaVersion,
	}
	copy(summary.Signature[:], sig)
	return summary, nil
}

// fetchUsage asks the provider's Agent directly for its signed usage summary
// (GetUsageSummary) with the test client identity, then writes the summary in
// the settle-escrow JSON shape. The Agent answers the Control Plane's client
// identity; nothing here goes through a Control Plane.
// usageKeyFor returns the key the usage reader connects with: the key in force that the chain holds, or the account's key when
// the chain holds none (a provider that never rotated, as the Control Plane's registry gives it). A read that is not exactly one
// account, or a stored key of the wrong size, is an error.
func usageKeyFor(account [32]byte, keys []blockchainbridge.KeyInForceRead) ([]byte, error) {
	if len(keys) != 1 {
		return nil, fmt.Errorf("the chain read %d keys in force for one provider, want 1", len(keys))
	}
	current := keys[0].Current
	if len(current) == 0 {
		return account[:], nil
	}
	if len(current) != 32 {
		return nil, fmt.Errorf("the key in force is %d bytes, want 32", len(current))
	}
	return current, nil
}

func fetchUsage(ctx context.Context, out *os.File, rpcURL, endpoint, provider, workload, certFile, keyFile, caFile, outFile string) (int, error) {
	if endpoint == "" || workload == "" || certFile == "" || keyFile == "" || caFile == "" || outFile == "" || rpcURL == "" {
		return 1, errors.New("fetch-usage needs -rpc, -agent, -provider, -workload, -cert, -client-key, -ca and -summary (output)")
	}
	account, err := parseAccount(provider)
	if err != nil {
		return 1, err
	}
	// The Agent presents the key in force, which after a rotation is not the account: the Control Plane's registry gives the same
	// key, and so must this reader. The key is read from the finalized chain.
	rpc, err := blockchainbridge.NewRPCClient(rpcURL, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return 1, err
	}
	keys, err := rpc.FinalizedKeysInForce(ctx, [][32]byte{account})
	if err != nil {
		return 1, fmt.Errorf("read the key in force: %w", err)
	}
	publicKey, err := usageKeyFor(account, keys)
	if err != nil {
		return 1, err
	}
	client, err := agentmanager.NewMTLSClient(certFile, keyFile, caFile)
	if err != nil {
		return 1, err
	}
	// A test tool on the dev stack: the Agent endpoint is a loopback or Docker address there.
	client.SetAllowInternal(true)
	// The chain account is the provider's Ed25519 public key; the provider id
	// is hex(sha256(public key)), the Agent's own node id (join sets it). The
	// Agent's identity check compares both with the registration, so both come
	// from the account here, not from the raw flag.
	providerID := sha256.Sum256(account[:])
	response, err := client.FetchUsageSummary(ctx, agentmanager.RegisteredProvider{
		ProviderID:    hex.EncodeToString(providerID[:]),
		Account:       account[:],
		PublicKey:     publicKey,
		AgentEndpoint: endpoint,
	}, workload)
	if err != nil {
		return 1, err
	}
	summary := response.GetSummary()
	if summary == nil {
		return 1, errors.New("Agent returned no summary")
	}
	leaseID, err := parseLeaseID(summary.GetLeaseId())
	if err != nil {
		return 1, err
	}
	encoded, err := json.MarshalIndent(summaryJSON{
		WorkloadID:            summary.GetWorkloadId(),
		LeaseID:               leaseID,
		Sequence:              summary.GetSequence(),
		PeriodStart:           summary.GetPeriodStart(),
		PeriodEnd:             summary.GetPeriodEnd(),
		CPUCoreSeconds:        summary.GetCpuCoreSeconds(),
		RAMMBSeconds:          summary.GetRamMbSeconds(),
		StorageGBSeconds:      summary.GetStorageGbSeconds(),
		NetworkEgressMB:       summary.GetNetworkEgressMb(),
		NetworkIngressMB:      summary.GetNetworkIngressMb(),
		GPUSeconds:            summary.GetGpuSeconds(),
		FinalStatement:        summary.GetFinalStatement(),
		MeteringSchemaVersion: uint16(summary.GetMeteringSchemaVersion()),
		Signature:             hex.EncodeToString(response.GetSignature()),
	}, "", "  ")
	if err != nil {
		return 1, err
	}
	if err := os.WriteFile(outFile, encoded, 0o600); err != nil {
		return 1, err
	}
	fmt.Fprintln(out, "usage summary written")
	return 0, nil
}

// parseLeaseID refuses anything but a plain decimal lease id, so an invalid id
// cannot silently become lease 0.
func parseLeaseID(value string) (uint64, error) {
	id, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("Agent returned lease id %q: not a decimal u64", value)
	}
	return id, nil
}
