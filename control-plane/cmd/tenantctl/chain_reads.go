package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
)

// chainReader returns a finalized-state reader over the first endpoint of
// chainURL. A non-loopback endpoint needs trust, as in the other commands.
func chainReader(chainURL string, trust bool) (*queueregistry.ChainReader, error) {
	endpoints, err := tenantclient.ParseEndpoints(chainURL)
	if err != nil {
		return nil, err
	}
	if err := checkChainTrust(endpoints, trust, os.Stderr); err != nil {
		return nil, err
	}
	return queueregistry.NewChainReader(queueregistry.NewHTTPRPC(endpoints[0]), ""), nil
}

// chainQueueRecord reads the registry record of a queue owned by owner.
func chainQueueRecord(chainURL string, trust bool, owner [32]byte, queueID []byte) (queueregistry.Record, error) {
	reader, err := chainReader(chainURL, trust)
	if err != nil {
		return queueregistry.Record{}, err
	}
	rec, err := reader.Queue(owner, tenantclient.QueueIDHash(owner, queueID))
	if err != nil {
		return queueregistry.Record{}, fmt.Errorf("read the queue on chain: %w", err)
	}
	if !rec.Found {
		return queueregistry.Record{}, errors.New("no queue is registered on chain for this owner and queue id")
	}
	return rec, nil
}

// hex32 parses 32 bytes of hex (an account or a producer id).
func hex32(s string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return out, errors.New("want 64 hex characters")
	}
	copy(out[:], raw)
	return out, nil
}

// runQueueVersion implements `tenantctl queue version --chain <json-rpc>
// --owner-hex <account> --queue-id-hex <hex>`: it prints the queue's version
// on chain (the number queue setup takes as --version) and whether it is
// retired. It reads finalized state and needs no wallet.
func runQueueVersion(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("tenantctl queue version", flag.ContinueOnError)
	chainRPC := fs.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	trustRPC := fs.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning on every run)")
	ownerHex := fs.String("owner-hex", "", "the queue owner's account, 64 hex characters (tenantctl account)")
	queueIDHex := fs.String("queue-id-hex", "", "the queue id as hex")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *chainRPC == "" || *ownerHex == "" || *queueIDHex == "" {
		return errors.New("usage: tenantctl queue version --chain <json-rpc> --owner-hex <account> --queue-id-hex <hex>")
	}
	owner, err := hex32(*ownerHex)
	if err != nil {
		return fmt.Errorf("--owner-hex: %w", err)
	}
	queueID, err := hex.DecodeString(*queueIDHex)
	if err != nil || len(queueID) == 0 {
		return errors.New("--queue-id-hex must be hex")
	}
	rec, err := chainQueueRecord(*chainRPC, *trustRPC, owner, queueID)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "version: %d\nretired: %t\n", rec.Version, rec.Retired)
	return nil
}

// runAccountBalance implements `tenantctl account balance --wallet <file>
// --chain <json-rpc>`: the free balance of the wallet's account, read at the
// finalized head. Read only: nothing is sent and nothing is funded.
func runAccountBalance(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("tenantctl account balance", flag.ContinueOnError)
	walletPath := fs.String("wallet", "", "the tenant's wallet seed file or keystore")
	chainRPC := fs.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	trustRPC := fs.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning on every run)")
	accountHex := fs.String("account", "", "read this account (64 hex digits) instead of a wallet's; no key is needed")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*walletPath == "") == (*accountHex == "") || *chainRPC == "" {
		return errors.New("usage: tenantctl account balance (--wallet <file> | --account <hex32>) --chain <json-rpc>")
	}
	var account [32]byte
	if *accountHex != "" {
		raw, err := hex.DecodeString(*accountHex)
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("--account %q is not 32 bytes of hex", *accountHex)
		}
		copy(account[:], raw)
	} else {
		seed, err := loadWalletSeed(*walletPath)
		if err != nil {
			return err
		}
		defer zeroBytes(seed)
		account, err = tenantclient.AccountFromSeed(seed)
		if err != nil {
			return err
		}
	}
	reader, err := chainReader(*chainRPC, *trustRPC)
	if err != nil {
		return err
	}
	key := blockchainbridge.MapStorageKey("System", "Account", account[:])
	raw, found, err := reader.StorageAtFinalized(key)
	if err != nil {
		return fmt.Errorf("read the balance: %w", err)
	}
	free, reserved := big.NewInt(0), big.NewInt(0)
	if found {
		var err error
		free, reserved, err = decodeAccountBalances(raw)
		if err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "free: %s\n", free.String())
	fmt.Fprintf(stdout, "reserved: %s\n", reserved.String())
	return nil
}

// decodeAccountBalances reads free and reserved from a System.Account record. The runtime's
// Balance is u64 (AccountData<u64>): AccountInfo is nonce, consumers, providers and sufficients
// (4 bytes each), then free at offset 16 and reserved at offset 24, both u64 little-endian.
// Holds (the scheduling deposit is one) are counted in reserved.
func decodeAccountBalances(raw []byte) (*big.Int, *big.Int, error) {
	if len(raw) < 32 {
		return nil, nil, fmt.Errorf("account record is %d bytes, too short", len(raw))
	}
	free := new(big.Int).SetUint64(binary.LittleEndian.Uint64(raw[16:24]))
	reserved := new(big.Int).SetUint64(binary.LittleEndian.Uint64(raw[24:32]))
	return free, reserved, nil
}
