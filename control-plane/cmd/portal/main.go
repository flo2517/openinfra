// Command portal rebuilds and prints a Portal's index: the current state of
// each lease, read from finalized chain state and signed event logs, with no
// Control Plane (ADR-043 row K9, issue #339).
//
// Usage:
//
//	portal rebuild -rpc http://node:9944 -genesis <hash> -bridge <hex|none> -logs <dir> [-trust <hex>[,<hex>...]]
//	portal show
//
// PORTAL_DATABASE_URL names the Portal's own PostgreSQL database.
//
// -logs is a directory with one file per lease, named <lease id>.json, as
// written by controlplane-admin export-attested-log or export-workload-log. The
// name is the lease number the reader noted when it scheduled the lease; the log
// must match it. The files must be exports or copies kept elsewhere: this
// command cannot fetch entries that only a stopped Control Plane holds.
//
// rebuild replaces the whole index, or changes nothing if it refuses any log: it
// then names every refused lease. show prints the block the index was read at,
// its limits, then one line per lease.
// It holds no key, signs nothing and opens no port. -rpc must be a node the
// operator trusts. For a provider-signed log it needs the state of the lease's
// scheduling block, which a node that prunes old state no longer has.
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
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/portal"
	"github.com/openinfra/network/internal/portalindex"
	"github.com/openinfra/network/internal/tenantcall"
)

const usage = "usage: portal rebuild -rpc <url> -genesis <hash> -bridge <hex|none> -logs <dir> [-trust <keys>] | portal show"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "portal:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	switch args[0] {
	case "rebuild":
		return rebuild(ctx, args[1:], stdout)
	case "show":
		if len(args) != 1 {
			return errors.New(usage)
		}
		return withIndex(ctx, func(index *portal.Index) error {
			asOf, err := index.AsOf(ctx)
			if err != nil {
				return err
			}
			rows, err := index.Rows(ctx)
			if err != nil {
				return err
			}
			return printIndex(stdout, asOf, rows)
		})
	default:
		return errors.New(usage)
	}
}

func rebuild(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("portal rebuild", flag.ContinueOnError)
	rpc := flags.String("rpc", "", "chain node JSON-RPC URL (required)")
	genesis := flags.String("genesis", "", "the expected genesis hash, 32 bytes of hex (required)")
	bridge := flags.String("bridge", "", "the configured custodial bridge account, 32 bytes of hex, or \"none\" (required)")
	logsDir := flags.String("logs", "", "directory of <lease id>.json log files (required)")
	trust := flags.String("trust", "", "comma-separated hex keys trusted to sign Control Plane logs; without it those logs are refused")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *rpc == "" || *logsDir == "" || *bridge == "" {
		return errors.New(usage)
	}
	if raw, err := hex.DecodeString(strings.TrimPrefix(*genesis, "0x")); err != nil || len(raw) != 32 {
		return errors.New("-genesis must be 32 bytes of hex")
	}
	options := portal.Options{Genesis: "0x" + strings.ToLower(strings.TrimPrefix(*genesis, "0x"))}
	if *trust != "" {
		keys, err := portalindex.ParseTrustedKeys(*trust)
		if err != nil {
			return err
		}
		options.ControlPlaneKeys = keys
	}
	chain := nodeChain{bridgeNone: *bridge == "none"}
	if !chain.bridgeNone {
		raw, err := hex.DecodeString(strings.TrimPrefix(*bridge, "0x"))
		if err != nil || len(raw) != 32 {
			return errors.New("-bridge must be 32 bytes of hex, or \"none\"")
		}
		copy(chain.bridge[:], raw)
	}
	client, err := blockchainbridge.NewRPCClient(*rpc, nil)
	if err != nil {
		return err
	}
	chain.RPCClient = client
	logs, err := readLogs(*logsDir)
	if err != nil {
		return err
	}
	return withIndex(ctx, func(index *portal.Index) error {
		rows, asOf, err := index.Rebuild(ctx, chain, logs, options)
		if err != nil {
			return fmt.Errorf("index unchanged: %w", err)
		}
		_, err = fmt.Fprintf(stdout, "index rebuilt: %d leases, as of finalized block %d (%s)\n", len(rows), asOf.Block, asOf.Hash)
		return err
	})
}

// nodeChain reads the chain from one node, for one configured bridge account.
type nodeChain struct {
	*blockchainbridge.RPCClient
	bridge     tenantcall.Account
	bridgeNone bool
}

func (chain nodeChain) TenantCalls(ctx context.Context, leaseID uint64, anchorHash string) (blockchainbridge.TenantExport, error) {
	return chain.ExportTenantRequested(ctx, leaseID, anchorHash, chain.bridge, chain.bridgeNone)
}

// readLogs reads every file of dir. A file whose name is not a canonical lease
// number is an error, so nothing is left out in silence.
func readLogs(dir string) ([]portal.Log, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	logs := make([]portal.Log, 0, len(files))
	for _, file := range files {
		name, isJSON := strings.CutSuffix(file.Name(), ".json")
		leaseID, err := strconv.ParseUint(name, 10, 64)
		if !isJSON || err != nil || strconv.FormatUint(leaseID, 10) != name {
			return nil, fmt.Errorf("%s is not named <lease id>.json", file.Name())
		}
		data, err := os.ReadFile(filepath.Join(dir, file.Name()))
		if err != nil {
			return nil, err
		}
		logs = append(logs, portal.Log{LeaseID: leaseID, Data: data})
	}
	return logs, nil
}

func withIndex(ctx context.Context, use func(*portal.Index) error) error {
	databaseURL := os.Getenv("PORTAL_DATABASE_URL")
	if databaseURL == "" {
		return errors.New("PORTAL_DATABASE_URL is required: the Portal's own database")
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	defer pool.Close()
	return use(portal.NewIndex(pool))
}

// limits is what the index cannot establish, printed with it.
var limits = []string{
	"the logs may be missing later entries: a log cut while its lease was running is not detected",
	"the chain is read from one node its operator trusts",
	"the workload id is the one the log's signer wrote: the chain does not hold it",
}

// printIndex prints one line for the index, then one per lease.
func printIndex(stdout io.Writer, asOf portal.AsOf, rows []portal.Row) error {
	encoder := json.NewEncoder(stdout)
	if err := encoder.Encode(struct {
		portal.AsOf
		Leases int      `json:"leases"`
		Limits []string `json:"limits"`
	}{asOf, len(rows), limits}); err != nil {
		return err
	}
	for _, row := range rows {
		if err := encoder.Encode(row); err != nil {
			return err
		}
	}
	return nil
}
