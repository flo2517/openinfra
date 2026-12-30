// Command specseal -- test-only E2E helper for
// tests/e2e/suites/70-agent-spec-delivery.sh (issue #229 slice 2, ADR-045
// §3-§4). It is NOT part of any component and is never deployed: it exists
// because the "mismatched spec refused" row needs an envelope that opens
// cleanly (right key, right lease/chain info) but whose SPEC BYTES are not
// the committed ones -- the tenant client only ever seals what it committed,
// so the suite needs a second sealer to build the mismatch.
//
// It lives under control-plane/ (not tests/e2e/tools/) because it imports
// the module's internal packages (hybridkem, tenantclient, blockchainbridge)
// -- Go's internal-import rule allows that only from inside the module. The
// suite builds it from there (cd control-plane && go build ./tools/specseal).
//
// Subcommands:
//
//	seal    Read the provider's published encryption key + the chain's
//	        genesis from the chain, build a spec from the given inputs
//	        (salt ‖ DeployRequest payload -- the pinned serialization),
//	        seal it under info(genesis, lease_id), and print the envelope
//	        as hex. The suite signs it with the tenant's key (tenantctl
//	        put-envelope -- ADR-045 Amendment 1: PutEnvelope is
//	        consumer-signed only) and PUTs it to a mailbox; the Agent must
//	        OPEN it and REFUSE it by hash when the inputs differ from what
//	        schedule_workload committed (the row's assertion).
//
// Exit codes: 0 = sealed (the printed line is the envelope), 1 = usage
// error, 2 = transport/chain error, 3 = malformed value (refused loudly,
// never guessed -- AGENTS.md).
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/pkg/tenantclient"
)

const (
	exitUsage     = 1
	exitTransport = 2
	exitMalformed = 3
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "seal":
		err = runSeal(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "specseal: unknown subcommand %q\n", os.Args[1])
		usage()
		os.Exit(exitUsage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "specseal:", err)
		os.Exit(exitTransport)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  specseal seal --chain <json-rpc> --provider <32-byte-hex> --lease-id <n> \
      --workload-id <id> --image <ref> --salt-hex <32-byte-hex> [--cpus <f>] [--ram-mb <n>]`)
	os.Exit(exitUsage)
}

func runSeal(args []string) error {
	flags := flag.NewFlagSet("seal", flag.ExitOnError)
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint")
	providerHex := flags.String("provider", "", "the provider's account (32-byte hex)")
	leaseID := flags.Uint64("lease-id", 0, "the lease id the envelope binds to")
	workloadID := flags.String("workload-id", "", "the spec's workload id")
	image := flags.String("image", "", "the spec's image")
	saltHex := flags.String("salt-hex", "", "the spec's 32-byte salt (hex)")
	cpus := flags.Float64("cpus", 0.5, "the spec's CPU cores")
	ramMB := flags.Int64("ram-mb", 128, "the spec's RAM MB")
	outPath := flags.String("out", "", "also write the envelope (raw bytes) to this file (the suite PUTs it with curl --data-binary @file)")
	// Test-only: seal to a public key the caller gives, not the chain's current
	// one. The suite uses it to seal to a key that has been replaced on chain
	// (ADR-045 test 9: an envelope to the old key must be refused once the old
	// seed is erased).
	encryptionKeyHex := flags.String("encryption-key-hex", "", "test only: seal to this X-Wing public key (hex, as published on chain) instead of the chain's current key")
	flags.Usage = usage
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *chainRPC == "" || *providerHex == "" || *leaseID == 0 || *workloadID == "" || *image == "" || *saltHex == "" {
		usage()
	}
	salt, err := hex.DecodeString(*saltHex)
	if err != nil || len(salt) != tenantclient.SaltLen {
		fmt.Fprintf(os.Stderr, "specseal: --salt-hex must be %d bytes of hex\n", tenantclient.SaltLen)
		os.Exit(exitMalformed)
	}
	var provider [32]byte
	decoded, err := hex.DecodeString(trimPrefix(*providerHex))
	if err != nil || len(decoded) != 32 {
		fmt.Fprintln(os.Stderr, "specseal: --provider must be 32 bytes of hex")
		os.Exit(exitMalformed)
	}
	copy(provider[:], decoded)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rpc, err := blockchainbridge.NewRPCClient(*chainRPC, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		return err
	}

	// The provider's published encryption key (the tenant client's read), unless
	// the caller names one.
	var encryptionKey []byte
	if *encryptionKeyHex != "" {
		decodedKey, err := hex.DecodeString(trimPrefix(*encryptionKeyHex))
		if err != nil {
			fmt.Fprintln(os.Stderr, "specseal: --encryption-key-hex is not hex")
			os.Exit(exitMalformed)
		}
		encryptionKey = decodedKey
	} else {
		readKey, found, err := readEncryptionKey(ctx, rpc, provider)
		if err != nil {
			return err
		}
		if !found {
			fmt.Fprintln(os.Stderr, "specseal: the provider has no published encryption key")
			os.Exit(exitMalformed)
		}
		encryptionKey = readKey
	}
	publicKey, err := hybridkem.NewPublicKey(encryptionKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "specseal: the provider's key is malformed: %v\n", err)
		os.Exit(exitMalformed)
	}

	// The genesis block hash (the info's chain binding).
	genesisHex, err := rpc.BlockHash(ctx, 0)
	if err != nil {
		return err
	}
	genesisBytes, err := hex.DecodeString(trimPrefix(genesisHex))
	if err != nil || len(genesisBytes) != 32 {
		fmt.Fprintln(os.Stderr, "specseal: the genesis hash is not 32 bytes")
		os.Exit(exitMalformed)
	}
	var genesis [32]byte
	copy(genesis[:], genesisBytes)

	// The spec + the seal (the tenant client's own construction -- the tool
	// reuses it so the mismatch differs ONLY in the inputs, never in the
	// serialization).
	specBytes, err := tenantclient.BuildSpecBytes(tenantclient.SpecInputs{
		WorkloadID: *workloadID,
		Image:      *image,
		CPUCores:   float32(*cpus),
		MemoryMB:   *ramMB,
		Runtime:    agentv1.Runtime_RUNTIME_CONTAINER,
	}, salt)
	if err != nil {
		return err
	}
	info := hybridkem.EnvelopeInfo(genesis, *leaseID)
	envelope, err := hybridkem.Seal(publicKey, info, specBytes)
	if err != nil {
		return err
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, envelope, 0o600); err != nil {
			return fmt.Errorf("write the envelope file: %w", err)
		}
	}
	specHash, err := tenantclient.SpecHash(specBytes)
	if err != nil {
		return err
	}
	fmt.Printf("spec_hash: %x\n", specHash)
	fmt.Printf("envelope: %s\n", hex.EncodeToString(envelope))
	return nil
}

func readEncryptionKey(ctx context.Context, rpc *blockchainbridge.RPCClient, provider [32]byte) ([]byte, bool, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return nil, false, err
	}
	value, found, err := rpc.Storage(ctx, blockchainbridge.EncryptionKeysStorageKey(provider), head)
	if err != nil {
		return nil, false, err
	}
	return value, found, nil
}

func trimPrefix(value string) string {
	if len(value) > 2 && value[:2] == "0x" {
		return value[2:]
	}
	return value
}
