package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/openinfra/network/pkg/tenantclient"
)

// runQueueGenesis implements `tenantctl queue genesis --chain <json-rpc>`. It
// prints the chain's genesis hash, which `queue send`, `receive` and `ack` take
// as --genesis-hex. The read needs no wallet and no secret, so it uses an
// all-zero seed for the client.
func runQueueGenesis(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("tenantctl queue genesis", flag.ContinueOnError)
	chainRPC := fs.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	trustRPC := fs.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning on every run)")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *chainRPC == "" {
		return errors.New("missing required flag: --chain")
	}
	endpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return err
	}
	if err := checkChainTrust(endpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	client, err := tenantclient.NewFailoverClient(endpoints, make([]byte, 32), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	genesis, err := client.GenesisHash(context.Background())
	if err != nil {
		return fmt.Errorf("read the genesis hash: %w", err)
	}
	fmt.Fprintln(stdout, hex.EncodeToString(genesis[:]))
	return nil
}
