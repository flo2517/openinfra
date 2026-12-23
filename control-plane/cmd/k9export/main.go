// Command k9export writes one lease's TENANT_REQUESTED reading, read at the
// anchor the caller names (the STOPPED entry's own anchor), as JSON for observe.
//
// Usage:
//
//	k9export -rpc http://node:9944 -lease <id> -anchor <hash> -bridge <hex|none> > tenant-export.json
//
// Run it against a node the observer trusts, never against a Control Plane.
// The export says which node and which finalized block it read from, and
// observe reports those as the source of the tenant's calls.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/tenantcall"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "k9export:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("k9export", flag.ContinueOnError)
	rpc := flags.String("rpc", "", "chain node JSON-RPC URL to read from (required)")
	lease := flags.String("lease", "", "lease id (required)")
	anchor := flags.String("anchor", "", "the STOPPED entry's anchor block hash, 32 bytes of hex (required)")
	bridge := flags.String("bridge", "", "the configured custodial bridge account, 32 bytes of hex, or \"none\" (required)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *rpc == "" {
		return errors.New("-rpc is required: the export names the node it read from")
	}
	leaseID, err := strconv.ParseUint(*lease, 10, 64)
	if err != nil {
		return fmt.Errorf("-lease: %w", err)
	}
	if *anchor == "" {
		return errors.New("-anchor is required: the export is read at the STOPPED entry's own anchor")
	}
	if *bridge == "" {
		return errors.New("-bridge is required: a hex account, or \"none\" when no custodial bridge is configured")
	}
	var bridgeAccount tenantcall.Account
	bridgeNone := *bridge == "none"
	if !bridgeNone {
		b, err := hex.DecodeString(strings.TrimPrefix(*bridge, "0x"))
		if err != nil || len(b) != 32 {
			return errors.New("-bridge must be 32 bytes of hex, or \"none\"")
		}
		copy(bridgeAccount[:], b)
	}
	client, err := blockchainbridge.NewRPCClient(*rpc, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	export, err := client.ExportTenantRequested(ctx, leaseID, *anchor, bridgeAccount, bridgeNone)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(export)
}
