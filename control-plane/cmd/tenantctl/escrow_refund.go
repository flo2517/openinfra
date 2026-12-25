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
	wallet     string
	chain      string
	lease      uint64
	yes        bool
	sendAnyway bool
	genesis    genesisOptions
}

func parseEscrowRefund(args []string, stderr io.Writer) (escrowRefundRequest, error) {
	var req escrowRefundRequest
	fs := flag.NewFlagSet("tenantctl escrow refund", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&req.wallet, "wallet", "", "the tenant's wallet seed file (the payer's key)")
	fs.StringVar(&req.chain, "chain", "", "the chain's JSON-RPC endpoint")
	leaseID := fs.String("lease-id", "", "the lease whose escrow to claim back")
	fs.BoolVar(&req.yes, "yes", false, "sign without the confirmation prompt")
	fs.BoolVar(&req.sendAnyway, "send-anyway", false, "send even before the estimated unlock block; the chain refuses an early call and the fee is lost")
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

// escrowRefundDecision says whether a refund is sent. done means there is nothing to do (already
// refunded), which is not a failure; err refuses the call and says why.
func escrowRefundDecision(state blockchainbridge.EscrowRefundState, lease uint64, sendAnyway bool) (done bool, err error) {
	if !state.Found {
		return false, fmt.Errorf("lease %d has no escrow: nothing to refund", lease)
	}
	if state.State == "Refunded" {
		return true, nil
	}
	if state.State != "Funded" {
		return false, fmt.Errorf("the escrow for lease %d is %s; a refund applies to a Funded escrow only", lease, state.State)
	}
	unlock := blockchainbridge.EscrowRefundUnlockBlock(state)
	if state.Head < unlock && !sendAnyway {
		left := unlock - state.Head
		return false, fmt.Errorf("the refund window is not over: the estimate is block %d (finalized head %d, about %d minutes left). Run again after that; --send-anyway sends now, and the chain's refusal costs the transaction fee", unlock, state.Head, left*uint64(blockchainbridge.BlockSeconds)/60)
	}
	return false, nil
}

func runEscrowRefund(ctx context.Context, req escrowRefundRequest, stdin io.Reader, stdout io.Writer) error {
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
	state, err := blockchainbridge.ReadEscrowRefund(ctx, client.RPC(), req.lease)
	if err != nil {
		return fmt.Errorf("read escrow for lease %d: %w", req.lease, err)
	}
	done, err := escrowRefundDecision(state, req.lease, req.sendAnyway)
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
	fmt.Fprintf(stdout, "refund_escrow submitted (%s); run `tenantctl escrow status --chain <rpc> --lease %d` to see it finalized as Refunded\n", hash, req.lease)
	return nil
}
