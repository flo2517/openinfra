package main

// tenantctl escrow: the tenant pays for a lease by funding its escrow
// (pallet-escrow fund_escrow, ADR-029 §3). The call is signed by the tenant's
// key only, and the Control Plane never signs it: the payer of an escrow is
// the signer, and the Control Plane is not the tenant.
//
//	tenantctl escrow fund   --wallet <seed> --chain <rpc> --lease <id> --provider <hex>
//	                        --max-charge <units> --price-cpu <n> --price-ram <n>
//	                        --price-storage <n> --price-network <n> --schema <n>
//	                        --cpu-millicores <n> --ram-mb <n> --storage-gb <n>
//	                        --network-mb-per-second <n> [--yes] [--wait-secs <n>]
//	tenantctl escrow status --chain <rpc> --lease <id>
//
// fund prints the escrow it is about to create and asks for confirmation on
// stdin before signing (--yes skips the prompt, for scripts). It refuses a lease
// whose consumer is not the signer, a lease that is not on chain, and a lease
// that already has an escrow.
//
// The four usage limits bound what each second of chain time can be billed
// (ADR-029 Amendment 1). For a scheduled lease the CPU, RAM and storage limits
// must equal what the lease reserved, or the chain refuses the call.
//
// The encoding lives in one place: blockchainbridge.EncodeFundEscrowCall.

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/pkg/tenantclient"
)

// escrowFundRequest is the parsed `escrow fund` input.
type escrowFundRequest struct {
	wallet      string
	chain       string
	trustRPC    bool
	lease       uint64
	provider    [32]byte
	maxCharge   uint64
	price       blockchainbridge.OnchainPriceSchedule
	schema      uint16
	limits      blockchainbridge.OnchainUsageLimits
	yes         bool
	waitSeconds int
	genesis     genesisOptions
}

func runEscrow(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: tenantctl escrow <fund|status|refund> ...")
	}
	switch args[0] {
	case "fund":
		req, err := parseEscrowFund(args[1:], stderr)
		if err != nil {
			return err
		}
		return runEscrowFund(context.Background(), req, stdin, stdout)
	case "refund":
		req, err := parseEscrowRefund(args[1:], stderr)
		if err != nil {
			return err
		}
		return runEscrowRefund(context.Background(), req, stdin, stdout)
	case "status":
		chain, lease, trust, err := parseEscrowStatus(args[1:], stderr)
		if err != nil {
			return err
		}
		return runEscrowStatus(context.Background(), chain, lease, trust, stdout)
	default:
		return fmt.Errorf("unknown escrow command %q (want fund or status)", args[0])
	}
}

func parseEscrowFund(args []string, stderr io.Writer) (escrowFundRequest, error) {
	var req escrowFundRequest
	fs := flag.NewFlagSet("escrow fund", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var lease, provider, maxCharge, cpu, ram, storage, network, schema string
	var limitCPU, limitRAM, limitStorage, limitNetwork string
	fs.StringVar(&req.wallet, "wallet", "", "tenant wallet seed (the payer)")
	fs.StringVar(&req.chain, "chain", "", "chain RPC endpoint")
	fs.BoolVar(&req.trustRPC, "trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	fs.StringVar(&lease, "lease", "", "lease id (u64)")
	fs.StringVar(&provider, "provider", "", "provider account, 64 hex characters (the lease's provider)")
	fs.StringVar(&maxCharge, "max-charge", "", "most the escrow may pay out, in chain units (u64)")
	fs.StringVar(&cpu, "price-cpu", "", "price per CPU core-second (u64)")
	fs.StringVar(&ram, "price-ram", "", "price per RAM MB-second (u64)")
	fs.StringVar(&storage, "price-storage", "", "price per storage GB-second (u64)")
	fs.StringVar(&network, "price-network", "", "price per network MB (u64)")
	fs.StringVar(&schema, "schema", "", "metering schema version (u16)")
	fs.StringVar(&limitCPU, "cpu-millicores", "", "most CPU billed, in millicores (u32); the lease's reserved figure if it was scheduled")
	fs.StringVar(&limitRAM, "ram-mb", "", "most RAM billed, in MB (u64); the lease's reserved figure if it was scheduled")
	fs.StringVar(&limitStorage, "storage-gb", "", "most storage billed, in GB (u64); the lease's reserved figure if it was scheduled")
	fs.StringVar(&limitNetwork, "network-mb-per-second", "", "most network billed, egress and ingress together, in MB per second (u64)")
	fs.BoolVar(&req.yes, "yes", false, "sign without asking for confirmation (scripts)")
	fs.IntVar(&req.waitSeconds, "wait-secs", 120, "seconds to wait for the escrow to appear in finalized state")
	genesisOpts := genesisFlags(fs)
	if err := fs.Parse(args); err != nil {
		return req, err
	}
	req.genesis = *genesisOpts
	var missing []string
	for name, value := range map[string]string{
		"--wallet": req.wallet, "--chain": req.chain, "--lease": lease, "--provider": provider,
		"--max-charge": maxCharge, "--price-cpu": cpu, "--price-ram": ram,
		"--price-storage": storage, "--price-network": network, "--schema": schema,
		"--cpu-millicores": limitCPU, "--ram-mb": limitRAM,
		"--storage-gb": limitStorage, "--network-mb-per-second": limitNetwork,
	} {
		if value == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return req, fmt.Errorf("escrow fund: missing %s", strings.Join(missing, ", "))
	}
	var err error
	if req.lease, err = strconv.ParseUint(lease, 10, 64); err != nil {
		return req, fmt.Errorf("--lease %q is not a u64", lease)
	}
	if req.provider, err = decode32Hex(provider); err != nil {
		return req, fmt.Errorf("--provider: %w", err)
	}
	if req.maxCharge, err = strconv.ParseUint(maxCharge, 10, 64); err != nil || req.maxCharge == 0 {
		return req, fmt.Errorf("--max-charge %q must be a positive u64", maxCharge)
	}
	for name, dst := range map[string]*uint64{
		"--price-cpu": &req.price.CPUCoreSecond, "--price-ram": &req.price.RAMMBSecond,
		"--price-storage": &req.price.StorageGBSecond, "--price-network": &req.price.NetworkMB,
	} {
		value := map[string]string{"--price-cpu": cpu, "--price-ram": ram, "--price-storage": storage, "--price-network": network}[name]
		if *dst, err = strconv.ParseUint(value, 10, 64); err != nil {
			return req, fmt.Errorf("%s %q is not a u64", name, value)
		}
	}
	parsed, err := strconv.ParseUint(schema, 10, 16)
	if err != nil {
		return req, fmt.Errorf("--schema %q is not a u16", schema)
	}
	req.schema = uint16(parsed)
	millicores, err := strconv.ParseUint(limitCPU, 10, 32)
	if err != nil {
		return req, fmt.Errorf("--cpu-millicores %q is not a u32", limitCPU)
	}
	req.limits.CPUMillicores = uint32(millicores)
	for _, limit := range []struct {
		name, value string
		dst         *uint64
	}{
		{"--ram-mb", limitRAM, &req.limits.RAMMB},
		{"--storage-gb", limitStorage, &req.limits.StorageGB},
		{"--network-mb-per-second", limitNetwork, &req.limits.NetworkMBPerSecond},
	} {
		if *limit.dst, err = strconv.ParseUint(limit.value, 10, 64); err != nil {
			return req, fmt.Errorf("%s %q is not a u64", limit.name, limit.value)
		}
	}
	if req.waitSeconds <= 0 {
		return req, errors.New("--wait-secs must be positive")
	}
	return req, nil
}

func parseEscrowStatus(args []string, stderr io.Writer) (string, uint64, bool, error) {
	fs := flag.NewFlagSet("escrow status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var chain, lease string
	var trustRPC bool
	fs.StringVar(&chain, "chain", "", "chain RPC endpoint")
	fs.StringVar(&lease, "lease", "", "lease id (u64)")
	fs.BoolVar(&trustRPC, "trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	if err := fs.Parse(args); err != nil {
		return "", 0, false, err
	}
	if chain == "" || lease == "" {
		return "", 0, false, errors.New("escrow status: --chain and --lease are required")
	}
	id, err := strconv.ParseUint(lease, 10, 64)
	if err != nil {
		return "", 0, false, fmt.Errorf("--lease %q is not a u64", lease)
	}
	return chain, id, trustRPC, nil
}

// leaseStateName names pallet-lease's LeaseState variants, in declaration order.
var leaseStateNames = []string{"Created", "Active", "Completed", "Expired", "Disputed"}

// checkFundable returns the reason a lease cannot be funded by signer for
// provider, or nil. It is a pure check on what the chain reported at the
// finalized head. Only a Created or Active lease can take an escrow: a lease
// that is Completed, Expired or Disputed is refused here before anything is
// signed.
func checkFundable(leaseFound bool, lease tenantclient.FinalizedLease, signer, provider [32]byte, escrow blockchainbridge.EscrowView, escrowFound bool) error {
	if !leaseFound {
		return errors.New("the lease is not on chain at the finalized head")
	}
	if lease.Consumer != signer {
		return errors.New("the lease's consumer is not this wallet: only the tenant that leased it can fund its escrow")
	}
	if lease.Provider != provider {
		return fmt.Errorf("the lease's provider is %x, not the --provider given", lease.Provider)
	}
	if lease.State != 0 && lease.State != 1 {
		return fmt.Errorf("the lease is %s; only a Created or Active lease can be funded", leaseStateLabel(lease.State))
	}
	if escrowFound {
		return fmt.Errorf("the lease already has an escrow, payer %x, state %s; it cannot be funded twice", escrow.Payer, escrow.State)
	}
	return nil
}

func leaseStateLabel(state byte) string {
	if int(state) < len(leaseStateNames) {
		return leaseStateNames[state]
	}
	return fmt.Sprintf("unknown state %d", state)
}

// verifyEscrowMatches reads the escrow back and compares it with what was
// signed (EF1). A node or a third party can fund the lease first, so a
// successful submission alone proves nothing about whose escrow now exists.
func verifyEscrowMatches(got blockchainbridge.EscrowView, signer [32]byte, req escrowFundRequest) error {
	if got.Payer != signer {
		return fmt.Errorf("the escrow on chain belongs to payer %x, not this wallet (%x); it is not the escrow this command funded", got.Payer, signer)
	}
	if got.Provider != req.provider || got.MaxCharge != req.maxCharge || got.Price != req.price || got.Schema != req.schema {
		return fmt.Errorf("the escrow on chain differs from what was signed (provider %x, max charge %d, prices %+v, schema %d)", got.Provider, got.MaxCharge, got.Price, got.Schema)
	}
	return nil
}

// confirmEscrowFund reads the answer to the confirmation prompt: y or yes.
func confirmEscrowFund(stdin io.Reader, stdout io.Writer) (bool, error) {
	fmt.Fprint(stdout, "sign and submit this fund_escrow call? [y/N] ")
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

func runEscrowFund(ctx context.Context, req escrowFundRequest, stdin io.Reader, stdout io.Writer) error {
	if err := checkChainFlag(req.chain, req.trustRPC); err != nil {
		return err
	}
	seed, err := loadWalletSeed(req.wallet)
	if err != nil {
		return fmt.Errorf("load wallet: %w", err)
	}
	defer zeroBytes(seed)
	client, err := tenantclient.NewClient(req.chain, seed, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	genesis, err := resolveSigningGenesis(ctx, client, req.wallet, req.genesis, os.Stderr)
	if err != nil {
		return err
	}
	if err := client.ActForItsAccount(ctx); err != nil {
		return err
	}
	signer := client.Account()
	lease, leaseFound, err := client.Lease(ctx, req.lease)
	if err != nil {
		return fmt.Errorf("read lease %d: %w", req.lease, err)
	}
	existing, escrowFound, err := blockchainbridge.FinalizedEscrowView(ctx, client.RPC(), req.lease)
	if err != nil {
		return fmt.Errorf("read escrow for lease %d: %w", req.lease, err)
	}
	if err := checkFundable(leaseFound, lease, signer, req.provider, existing, escrowFound); err != nil {
		return fmt.Errorf("refusing to fund lease %d: %w", req.lease, err)
	}
	// A scheduled lease's usage limits must equal the figures it reserved, or the escrow call fails inside its block
	// (UsageLimitsMismatch) and nothing says why. Refused here, with the figures to pass.
	if scheduled, found, err := blockchainbridge.FinalizedScheduledLimits(ctx, client.RPC(), req.lease); err != nil {
		return fmt.Errorf("read the scheduled figures of lease %d: %w", req.lease, err)
	} else if found {
		if err := checkEscrowLimitsAgainstSchedule(req.limits, scheduled); err != nil {
			return err
		}
	}
	free, err := client.FreeBalance(ctx)
	if err != nil {
		return fmt.Errorf("read the tenant's free balance: %w", err)
	}
	if err := checkEscrowBalance(free, req.maxCharge); err != nil {
		return fmt.Errorf("refusing to fund lease %d: %w", req.lease, err)
	}

	fmt.Fprintf(stdout, "escrow to create for lease %d (lease state %s, end block %d)\n", req.lease, leaseStateLabel(lease.State), lease.End)
	fmt.Fprintf(stdout, "  payer (this wallet):  %x\n", signer)
	fmt.Fprintf(stdout, "  provider:             %x\n", req.provider)
	fmt.Fprintf(stdout, "  max charge:           %d\n", req.maxCharge)
	fmt.Fprintf(stdout, "  price per cpu-s:      %d\n", req.price.CPUCoreSecond)
	fmt.Fprintf(stdout, "  price per ram-MB-s:   %d\n", req.price.RAMMBSecond)
	fmt.Fprintf(stdout, "  price per storage-GB-s: %d\n", req.price.StorageGBSecond)
	fmt.Fprintf(stdout, "  price per network-MB: %d\n", req.price.NetworkMB)
	fmt.Fprintf(stdout, "  metering schema:      %d\n", req.schema)
	printUsageLimits(stdout, req.limits)
	if !req.yes {
		ok, err := confirmEscrowFund(stdin, stdout)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("not confirmed: nothing was signed")
		}
	}

	version, err := client.RuntimeVersion(ctx)
	if err != nil {
		return err
	}
	if err := client.EnsureVersion(ctx); err != nil {
		return err
	}
	nonce, err := client.AccountNonce(ctx)
	if err != nil {
		return err
	}
	call := blockchainbridge.EncodeFundEscrowCall(req.lease, req.provider, req.maxCharge, req.price, req.schema, req.limits)
	hash, err := client.SignAndSubmit(ctx, call, nonce, version, genesis)
	if err != nil {
		return fmt.Errorf("submit fund_escrow: %w", err)
	}
	fmt.Fprintf(stdout, "fund_escrow submitted (%s); waiting for the escrow in finalized state\n", hash)

	deadline := time.Now().Add(time.Duration(req.waitSeconds) * time.Second)
	for {
		_, found, err := blockchainbridge.FinalizedEscrowView(ctx, client.RPC(), req.lease)
		if err != nil {
			return fmt.Errorf("read escrow: %w", err)
		}
		if found {
			got, _, err := blockchainbridge.FinalizedEscrowView(ctx, client.RPC(), req.lease)
			if err != nil {
				return fmt.Errorf("read escrow back: %w", err)
			}
			if err := verifyEscrowMatches(got, signer, req); err != nil {
				return fmt.Errorf("lease %d: %w", req.lease, err)
			}
			limits, ok, err := blockchainbridge.FinalizedEscrowLimits(ctx, client.RPC(), req.lease)
			if err != nil {
				return fmt.Errorf("read escrow terms back: %w", err)
			}
			if !ok || limits != req.limits {
				return fmt.Errorf("lease %d: the usage limits on chain differ from what was signed (%+v)", req.lease, limits)
			}
			fmt.Fprintf(stdout, "escrow for lease %d is %s in finalized state, and matches what was signed\n", req.lease, got.State)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the escrow for lease %d is not in finalized state after %ds (submitted %s); check the chain before retrying, and for a scheduled lease check that the CPU, RAM and storage limits equal what it reserved", req.lease, req.waitSeconds, hash)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

func runEscrowStatus(ctx context.Context, chain string, lease uint64, trustRPC bool, stdout io.Writer) error {
	if err := checkChainFlag(chain, trustRPC); err != nil {
		return err
	}
	rpc, err := blockchainbridge.NewRPCClient(chain, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	escrow, found, err := blockchainbridge.FinalizedEscrowView(ctx, rpc, lease)
	if err != nil {
		return err
	}
	if !found {
		fmt.Fprintf(stdout, "lease %d: no escrow (finalized head)\n", lease)
		return nil
	}
	fmt.Fprintf(stdout, "lease %d: escrow %s (finalized head)\n", lease, escrow.State)
	fmt.Fprintf(stdout, "  payer:      %x\n", escrow.Payer)
	fmt.Fprintf(stdout, "  provider:   %x\n", escrow.Provider)
	fmt.Fprintf(stdout, "  max charge: %d\n", escrow.MaxCharge)
	limits, ok, err := blockchainbridge.FinalizedEscrowLimits(ctx, rpc, lease)
	if err != nil {
		return err
	}
	if ok {
		printUsageLimits(stdout, limits)
	}
	return nil
}

func printUsageLimits(stdout io.Writer, limits blockchainbridge.OnchainUsageLimits) {
	fmt.Fprintf(stdout, "  limit, cpu millicores: %d\n", limits.CPUMillicores)
	fmt.Fprintf(stdout, "  limit, ram MB:         %d\n", limits.RAMMB)
	fmt.Fprintf(stdout, "  limit, storage GB:     %d\n", limits.StorageGB)
	fmt.Fprintf(stdout, "  limit, network MB/s:   %d\n", limits.NetworkMBPerSecond)
}

func decode32Hex(value string) ([32]byte, error) {
	var out [32]byte
	clean := strings.TrimPrefix(value, "0x")
	if len(clean) != 64 {
		return out, fmt.Errorf("%q is not 64 hex characters", value)
	}
	for i := 0; i < 32; i++ {
		b, err := strconv.ParseUint(clean[2*i:2*i+2], 16, 8)
		if err != nil {
			return out, fmt.Errorf("%q is not hex", value)
		}
		out[i] = byte(b)
	}
	return out, nil
}

// fundEscrowFee is above what a fund_escrow call costs (6 units, ADR-046 Amendment 3).
const fundEscrowFee = 10

// checkEscrowBalance refuses a cap the tenant cannot reserve. fund_escrow
// reserves max_charge from the payer's free balance; when it cannot, the call
// is still included in a block and fails there, which no finalized-state read
// reports. Refusing here names the cause instead of a timeout.
func checkEscrowBalance(free, maxCharge uint64) error {
	if free < maxCharge || free-maxCharge < fundEscrowFee {
		return fmt.Errorf("the tenant's free balance is %d, below the max charge %d and the fee of the call (at most %d): fund_escrow reserves the max charge, and the chain fails the call inside its block (no error is reported to this command); fund the tenant or lower --max-charge", free, maxCharge, fundEscrowFee)
	}
	return nil
}

// describeUnfinalizedEscrow says where the submitted extrinsic is, as far as
// the node can tell from its transaction pool: still pending, or not in the
// pool (included and failed, or dropped).
func describeUnfinalizedEscrow(ctx context.Context, client *tenantclient.Client, hash string) string {
	pending, err := client.PendingExtrinsicIn(ctx, hash)
	if err != nil {
		return fmt.Sprintf("submitted %s; the transaction pool could not be read (%v)", hash, err)
	}
	if pending {
		return fmt.Sprintf("submitted %s and still in the transaction pool (not yet included)", hash)
	}
	free, _ := client.FreeBalance(ctx)
	return fmt.Sprintf("submitted %s and not in the transaction pool any more: it was included and failed, or dropped. The tenant's free balance is %d; check the chain's events for that extrinsic before retrying", hash, free)
}

// checkEscrowLimitsAgainstSchedule refuses escrow limits that differ from the figures the lease reserved, and names
// the figures to pass. The escrow call is only accepted with exactly these CPU, RAM and storage values.
func checkEscrowLimitsAgainstSchedule(given, scheduled blockchainbridge.OnchainUsageLimits) error {
	if given.CPUMillicores == scheduled.CPUMillicores && given.RAMMB == scheduled.RAMMB && given.StorageGB == scheduled.StorageGB {
		return nil
	}
	return fmt.Errorf("the escrow's limits (cpu %d millicores, ram %d MB, storage %d GB) differ from the figures the lease reserved (cpu %d, ram %d, storage %d): pass --cpu-millicores %d --ram-mb %d --storage-gb %d",
		given.CPUMillicores, given.RAMMB, given.StorageGB, scheduled.CPUMillicores, scheduled.RAMMB, scheduled.StorageGB,
		scheduled.CPUMillicores, scheduled.RAMMB, scheduled.StorageGB)
}
