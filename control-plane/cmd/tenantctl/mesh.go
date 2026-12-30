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
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/pkg/tenantclient"
)

// `tenantctl mesh` (ADR-065 §1): the tenant's private network between their
// own leases. A network is named by the tenant and exists as long as a lease
// is in it, so adding the first lease creates it. The chain holds a tag, not
// the name, and only the wallet turns one into the other.

const meshUsage = `usage: tenantctl mesh add    --wallet <seed-file> --chain <json-rpc> --network <name> --lease-id <n>   (the first lease creates the network)
   or: tenantctl mesh remove --wallet <seed-file> --chain <json-rpc> --lease-id <n>
   or: tenantctl mesh status --chain <json-rpc> --wallet <seed-file> --network <name>
   or: tenantctl mesh status --chain <json-rpc> --account <hex> --tag <hex>   (without the wallet, by the tag "add" printed)`

func runMesh(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(meshUsage)
	}
	verb := args[0]
	if verb != "add" && verb != "remove" && verb != "status" {
		return errors.New(meshUsage)
	}
	flags := flag.NewFlagSet("tenantctl mesh "+verb, flag.ContinueOnError)
	walletPath := flags.String("wallet", "", "the tenant's wallet seed file or keystore (the leases' consumer)")
	accountHex := flags.String("account", "", "status only: the tenant's account in hex, instead of a wallet")
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	network := flags.String("network", "", "your name for the network; the chain holds a tag only your wallet can derive from it")
	tagHex := flags.String("tag", "", "status only: the network's on-chain tag in hex, instead of its name")
	leaseID := flags.Uint64("lease-id", 0, "the lease to add or remove")
	waitSecs := flags.Int("wait-secs", 120, "how long to wait for finalized state to show the change")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	genesisOpts := genesisFlags(flags)
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	switch {
	case *chainRPC == "":
		return errors.New("missing required flag: --chain")
	case verb != "status" && (*walletPath == "" || *leaseID == 0):
		return errors.New("missing required flags: --wallet and --lease-id")
	case verb != "status" && (*accountHex != "" || *tagHex != ""):
		return errors.New("--account and --tag only read: a change needs --wallet and --network")
	case verb == "add" && *network == "":
		return errors.New("missing required flag: --network")
	case verb == "status" && (*walletPath == "") == (*accountHex == ""):
		return errors.New("give one of --wallet and --account")
	case verb == "status" && (*network == "") == (*tagHex == ""):
		return errors.New("give one of --network and --tag")
	case *network != "" && *walletPath == "":
		return errors.New("--network needs --wallet: without it, give --tag")
	}
	var tag [32]byte
	if *tagHex != "" {
		if err := parseHex32(*tagHex, &tag); err != nil {
			return fmt.Errorf("--tag %w", err)
		}
	}
	var account [32]byte
	// Reading needs no key: a zero seed stands in and never signs.
	seed := make([]byte, tenantkeystore.SeedLen)
	if *accountHex != "" {
		if err := parseHex32(*accountHex, &account); err != nil {
			return fmt.Errorf("--account %w", err)
		}
	}
	if *walletPath != "" {
		loaded, err := loadWalletSeed(*walletPath)
		if err != nil {
			return err
		}
		defer zeroBytes(loaded)
		seed = loaded
	}
	endpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	if *walletPath != "" {
		account = client.Account()
		if *network != "" {
			if tag, err = client.MeshNetworkTag(*network); err != nil {
				return err
			}
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	wait := time.Duration(*waitSecs) * time.Second

	// A change is signed, and the signature binds the chain's genesis: pin it
	// before the key signs.
	if verb != "status" {
		if _, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, os.Stderr); err != nil {
			return err
		}
		// Leaving only: a network's tag comes from the wallet's seed, so a rotated key would join another network
		// under the same name.
		if verb == "remove" {
			if err := client.ActForItsAccount(ctx); err != nil {
				return err
			}
		}
	}

	switch verb {
	case "add":
		membership, err := client.JoinNetwork(ctx, *leaseID, tag, wait)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "lease %d is in network %q, slot %d, address %s\n", *leaseID, *network, membership.Slot, overlayAddress(int(membership.Slot)))
		fmt.Fprintf(out, "network tag: %x\n", tag)
	case "remove":
		if err := client.LeaveNetwork(ctx, *leaseID, wait); err != nil {
			return err
		}
		fmt.Fprintf(out, "lease %d is in no network\n", *leaseID)
	case "status":
		return printMesh(ctx, client, out, account, *network, tag)
	}
	return nil
}

func parseHex32(text string, into *[32]byte) error {
	decoded, err := hex.DecodeString(strings.TrimPrefix(text, "0x"))
	if err != nil || len(decoded) != len(into) {
		return errors.New("is 32 bytes in hex")
	}
	copy(into[:], decoded)
	return nil
}

// overlayAddress is the address a member's workload has in its network: the
// Agent derives it from the slot (agent-mesh addressing.rs).
func overlayAddress(slot int) string {
	return fmt.Sprintf("10.254.0.%d", slot+1)
}

// printMesh shows what the chain knows. Whether two members reach each other
// is known to their providers only.
func printMesh(ctx context.Context, client *tenantclient.Client, out io.Writer, account [32]byte, network string, tag [32]byte) error {
	slots, err := client.MeshSlots(ctx, account, tag)
	if err != nil {
		return err
	}
	if network != "" {
		fmt.Fprintf(out, "network %q\n", network)
	}
	fmt.Fprintf(out, "network tag: %x\n", tag)
	members := 0
	for slot, leaseID := range slots {
		if leaseID == nil {
			continue
		}
		members++
		membership, member, err := client.MeshMembership(ctx, *leaseID)
		if err != nil {
			return err
		}
		lease, found, err := client.Lease(ctx, *leaseID)
		if err != nil {
			return err
		}
		key := "waiting for its provider's key"
		if member && membership.KeyPublished {
			key = "key published"
		}
		provider := "unknown"
		if found {
			provider = hex.EncodeToString(lease.Provider[:])
		}
		fmt.Fprintf(out, "  slot %d  address %s  lease %d  %s  provider %s\n", slot, overlayAddress(slot), *leaseID, key, provider)
	}
	if members == 0 {
		fmt.Fprintln(out, "  no member")
	}
	return nil
}
