package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/pkg/tenantclient"
)

// `tenantctl call` (ADR-063): the console prepares a call and hands it over as
// hex; this command reads it back against the tenant's manifest, shows every
// argument in plain terms, and signs and submits it only after the tenant types
// "yes". Nothing is signed for an unknown call, a call with leftover bytes or a
// declined confirmation, and the wallet is not opened and no chain is reached
// until the tenant has confirmed.

// callConfirmWord is the exact answer that lets the call go out.
const callConfirmWord = "yes"

func runCall(args []string, in io.Reader, out, errOut io.Writer) error {
	flags := flag.NewFlagSet("tenantctl call", flag.ContinueOnError)
	flags.SetOutput(errOut)
	callHex := flags.String("call-hex", "", "the encoded call, in hex (a 0x prefix is allowed)")
	walletPath := flags.String("wallet", "", "the tenant's wallet seed file or keystore (the signer)")
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	genesisOpts := genesisFlags(flags)
	flags.Usage = func() {
		fmt.Fprintln(errOut, "usage: tenantctl call --call-hex <hex> --wallet <seed-file> --chain <json-rpc> [--trust-rpc]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *callHex == "" || *walletPath == "" || *chainRPC == "" {
		return errors.New("missing required flags: --call-hex, --wallet and --chain")
	}

	raw, err := hex.DecodeString(strings.TrimPrefix(*callHex, "0x"))
	if err != nil {
		return fmt.Errorf("--call-hex is not hex: %w", err)
	}
	call, err := tenantclient.DecodeCall(raw)
	if err != nil {
		return err
	}

	fmt.Fprintf(errOut, "The call to sign: %s (pallet %d, call %d)\n", call.Name, call.Pallet, call.Index)
	for _, arg := range call.Args {
		fmt.Fprintf(errOut, "  %s = %s\n", arg.Name, arg.Value)
	}
	fmt.Fprintf(errOut, "It is signed with the tenant's account and submitted to %s.\n", *chainRPC)
	fmt.Fprintf(errOut, "Type %s to sign and submit it, anything else cancels: ", callConfirmWord)
	answer, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read the confirmation: %w", err)
	}
	if strings.TrimSpace(answer) != callConfirmWord {
		return errors.New("not confirmed: nothing was signed or submitted")
	}

	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	endpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *trustRPC, errOut); err != nil {
		return err
	}
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The signed call binds the chain's genesis (EF4): pin it before the key signs.
	if _, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, errOut); err != nil {
		return err
	}
	hash, err := client.SubmitCall(ctx, raw)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "submitted %s: extrinsic %s (the chain decides when it is final; check it with the status command)\n", call.Name, hash)
	return nil
}
