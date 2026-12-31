package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/pkg/tenantclient"
)

// `tenantctl escrow refund` claims back an escrow that is still Funded after its lease was
// abandoned by someone else (the Control Plane, or anyone) or ended without a stop. It is the only
// way to get that escrow back: the deposit comes back by itself at the abandon, but the escrow
// stays held until the payer calls refund_escrow after the refund window. A lease the customer
// still holds should be stopped instead (`tenantctl stop`), which returns both in one call.
const escrowRefundUsage = `usage: tenantctl escrow refund --wallet <seed-file> --chain <json-rpc> --lease-id <n> [--yes] [--send-anyway] [genesis flags]
  for an escrow still Funded after its lease was abandoned by someone else (or ended); the window counts from the last streamed block, or from funding.`

type escrowRefundRequest struct {
	wallet      string
	chain       string
	trustRPC    bool
	lease       uint64
	yes         bool
	sendAnyway  bool
	waitSeconds int
	genesis     genesisOptions
}

func parseEscrowRefund(args []string, stderr io.Writer) (escrowRefundRequest, error) {
	var req escrowRefundRequest
	fs := flag.NewFlagSet("tenantctl escrow refund", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&req.wallet, "wallet", "", "the tenant's wallet seed file (the payer's key)")
	fs.StringVar(&req.chain, "chain", "", "the chain's JSON-RPC endpoint")
	fs.BoolVar(&req.trustRPC, "trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	leaseID := fs.String("lease-id", "", "the lease whose escrow to claim back")
	fs.BoolVar(&req.yes, "yes", false, "sign without the confirmation prompt")
	fs.BoolVar(&req.sendAnyway, "send-anyway", false, "send even before the estimated unlock block; the chain refuses an early call and the fee is lost")
	fs.IntVar(&req.waitSeconds, "wait-secs", 180, "how long to wait for the refund to finalize")
	req.genesis = *genesisFlags(fs)
	fs.Usage = func() { fmt.Fprintln(stderr, escrowRefundUsage); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		return req, err
	}
	if req.wallet == "" || req.chain == "" || *leaseID == "" {
		return req, errors.New("missing required flags: --wallet, --chain and --lease-id")
	}
	lease, err := strconv.ParseUint(*leaseID, 10, 64)
	if err != nil || lease == 0 {
		return req, fmt.Errorf("--lease-id %q is not a lease id", *leaseID)
	}
	req.lease = lease
	return req, nil
}

// refundLeaseView is the lease as it is read at the finalized head, with the unstarted record of
// the scheduling pallet when the lease never started.
type refundLeaseView struct {
	Found   bool
	State   byte
	Start   uint32
	End     uint32
	Unstart blockchainbridge.UnstartedLeaseState
}

// refundOverBlock is the block the chain counts a started, ended lease as over from (the runtime's
// over_since): the earlier of the real stop (TerminalLeaseBlocks) and the planned end, or the start
// when no stop was recorded. The chain counts the window from the later of that block and funding.
func refundOverBlock(state blockchainbridge.EscrowRefundState, lease refundLeaseView) uint64 {
	if !state.HasTerminal {
		return uint64(lease.Start)
	}
	if uint64(lease.End) < state.TerminalBlock {
		return uint64(lease.End)
	}
	return state.TerminalBlock
}

// escrowRefundDecision says whether a refund is sent. done means there is nothing to do (already
// refunded), which is not a failure; err refuses the call and says why. The lease state decides
// first: a lease that is running, or never started and not abandoned, is refused whatever
// sendAnyway says, because the chain refuses those calls. Only the date check is skipped by
// sendAnyway.
func escrowRefundDecision(state blockchainbridge.EscrowRefundState, lease refundLeaseView, leaseID uint64, payer [32]byte, sendAnyway bool) (done bool, err error) {
	if !state.Found {
		return false, fmt.Errorf("lease %d has no escrow: nothing to refund", leaseID)
	}
	if state.State == "Refunded" {
		return true, nil
	}
	if state.Payer != payer {
		return false, fmt.Errorf("this wallet is not the payer of lease %d's escrow (payer %x)", leaseID, state.Payer)
	}
	stop := fmt.Sprintf("tenantctl stop --wallet <seed> --chain <rpc> --lease-id %d", leaseID)
	ended := lease.Found && (lease.State == 2 || lease.State == 3)
	if lease.Found && lease.State == 4 {
		return false, fmt.Errorf("lease %d is disputed, so refund_escrow is refused; stop the lease instead (%s)", leaseID, stop)
	}
	switch state.State {
	case "Funded":
	case "Disputed":
		// A dispute before the lease's end is refused like a running lease. After the end, the
		// dispute lapses when no ruling comes within 7 days, and refund_escrow applies that itself
		// before its date check; this command only checks the date.
		if !ended {
			return false, fmt.Errorf("lease %d is in dispute before its end: refund_escrow is refused; stop the lease instead (%s)", leaseID, stop)
		}
	default:
		return false, fmt.Errorf("the escrow for lease %d is %s; a refund applies to a Funded escrow only", leaseID, state.State)
	}
	if lease.Found && lease.State == 1 {
		return false, fmt.Errorf("lease %d is running, so refund_escrow is refused: stop the lease instead (%s)", leaseID, stop)
	}
	if lease.Found && lease.State == 0 && lease.Unstart.Found && !lease.Unstart.Confirmed {
		free := blockchainbridge.UnstartedStopFreeBlock(lease.Unstart)
		return false, fmt.Errorf("lease %d never started and is not abandoned: refund_escrow is refused. Run `%s` from block %d (finalized head %d); before block %d the stop burns the scheduling deposit", leaseID, stop, free, state.Head, free)
	}
	if lease.Found && lease.State == 0 && lease.Unstart.Found && lease.Unstart.Confirmed {
		return false, fmt.Errorf("lease %d has a deployment confirmed by its provider, so it is running: stop the lease instead (%s)", leaseID, stop)
	}
	if ended {
		state.LeaseEnded = true
		state.LeaseEnd = refundOverBlock(state, lease)
	}
	unlock := blockchainbridge.EscrowRefundUnlockBlock(state)
	if state.Head < unlock && !sendAnyway {
		left := unlock - state.Head
		return false, fmt.Errorf("the refund window is not over: the estimate is block %d (finalized head %d, about %d minutes left). Run again after that; --send-anyway skips this date check only, and a call the chain refuses loses its fee", unlock, state.Head, left*uint64(blockchainbridge.BlockSeconds)/60)
	}
	return false, nil
}

func runEscrowRefund(ctx context.Context, req escrowRefundRequest, stdin io.Reader, stdout io.Writer) error {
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
	state, err := blockchainbridge.ReadEscrowRefund(ctx, client.RPC(), req.lease)
	if err != nil {
		return fmt.Errorf("read escrow for lease %d: %w", req.lease, err)
	}
	lease, leaseFound, err := client.Lease(ctx, req.lease)
	if err != nil {
		return fmt.Errorf("read lease %d: %w", req.lease, err)
	}
	view := refundLeaseView{Found: leaseFound, State: lease.State, End: lease.End}
	if leaseFound && lease.State == 0 {
		view.Unstart, err = blockchainbridge.ReadUnstartedLease(ctx, client.RPC(), req.lease)
		if err != nil {
			return fmt.Errorf("read the scheduling record for lease %d: %w", req.lease, err)
		}
	}
	done, err := escrowRefundDecision(state, view, req.lease, client.Account(), req.sendAnyway)
	if err != nil {
		return err
	}
	if done {
		fmt.Fprintf(stdout, "lease %d: the escrow is already Refunded; nothing to do\n", req.lease)
		return nil
	}
	fmt.Fprintf(stdout, "refund_escrow for lease %d (escrow Funded, finalized head %d)\n", req.lease, state.Head)
	fmt.Fprintf(stdout, "  payer (this wallet): %x\n", client.Account())
	fmt.Fprintf(stdout, "  estimated unlock:    block %d (counted from the last streamed block, or funding; pauses not added back)\n", blockchainbridge.EscrowRefundUnlockBlock(state))
	fmt.Fprintln(stdout, "  this claims an escrow whose lease is no longer running; the held escrow comes back to this wallet")
	if !req.yes {
		fmt.Fprint(stdout, "sign it? [y/N] ")
		line, _ := bufio.NewReader(stdin).ReadString('\n')
		if answer := strings.ToLower(strings.TrimSpace(line)); answer != "y" && answer != "yes" {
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
	hash, err := client.SignAndSubmit(ctx, blockchainbridge.EncodeRefundEscrowCall(req.lease), nonce, version, genesis)
	if err != nil {
		return fmt.Errorf("submit refund_escrow: %w", err)
	}
	fmt.Fprintf(stdout, "refund_escrow submitted (%s); waiting for the escrow to finalize as Refunded\n", hash)
	deadline := time.Now().Add(time.Duration(req.waitSeconds) * time.Second)
	for {
		after, err := blockchainbridge.ReadEscrowRefund(ctx, client.RPC(), req.lease)
		if err != nil {
			return fmt.Errorf("read escrow after the refund: %w", err)
		}
		if after.Found && after.State == "Refunded" {
			fmt.Fprintf(stdout, "lease %d: the escrow is Refunded on the finalized head %d\n", req.lease, after.Head)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the refund is not finalized after %d seconds (escrow %q); check `tenantctl escrow status --chain <rpc> --lease %d`", req.waitSeconds, after.State, req.lease)
		}
		time.Sleep(3 * time.Second)
	}
}
