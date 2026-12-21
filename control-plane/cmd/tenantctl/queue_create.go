package main

import (
	"context"
	"crypto/rand"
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

// `tenantctl queue create` (ADR-073, pallet-queue-registry, runtime index 24).
// Unrun until the pallet is in the runtime: it signs register(queue_id_hash,
// commitment) as the tenant and submits it. The queue id is random by default,
// so the chain never sees a name; the name stays on the client. The hashes
// are computed here (ADR-073 Amendment 1, Proposed), not taken as input.
func runQueueCreate(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue create", flag.ContinueOnError)
	walletPath := fs.String("wallet", "", "the tenant's wallet seed file or keystore (the queue's owner)")
	chainRPC := fs.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	queueIDHex := fs.String("queue-id-hex", "", "optional 32-byte random queue id; generated when empty")
	replicaSetHex := fs.String("replica-set-commitment-hex", "", "the replica set commitment, 32 bytes (ADR-070 R=5, W=3)")
	policyHex := fs.String("policy-hash-hex", "", "the queue policy hash, 32 bytes")
	trustRPC := fs.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning on every run)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: tenantctl queue create --wallet <seed-file> --chain <json-rpc> --replica-set-commitment-hex <hex32> --policy-hash-hex <hex32> [--queue-id-hex <hex32>] [--trust-rpc]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *chainRPC == "" || *replicaSetHex == "" || *policyHex == "" {
		return errors.New("missing required flags: --wallet, --chain, --replica-set-commitment-hex and --policy-hash-hex")
	}
	replicaSet, err := parseHex32Flag("--replica-set-commitment-hex", *replicaSetHex)
	if err != nil {
		return err
	}
	policy, err := parseHex32Flag("--policy-hash-hex", *policyHex)
	if err != nil {
		return err
	}
	queueID, err := queueIDBytes(*queueIDHex)
	if err != nil {
		return err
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
	if err := checkChainTrust(endpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	owner := client.Account()
	idHash := tenantclient.QueueIDHash(owner, queueID)
	commitment := tenantclient.QueueCommitment(queueID, owner, replicaSet, policy)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	extrinsic, err := client.RegisterQueue(ctx, idHash, commitment)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "queue_id: %s\n", hex.EncodeToString(queueID))
	fmt.Fprintf(out, "queue_id_hash: %s\n", hex.EncodeToString(idHash[:]))
	fmt.Fprintf(out, "commitment: %s\n", hex.EncodeToString(commitment[:]))
	fmt.Fprintf(out, "submitted register: %s\n", extrinsic)
	return nil
}

// queueIDBytes returns the given 32-byte id, or 32 fresh random bytes.
func queueIDBytes(raw string) ([]byte, error) {
	if raw == "" {
		id := make([]byte, 32)
		if _, err := rand.Read(id); err != nil {
			return nil, fmt.Errorf("random queue id: %w", err)
		}
		return id, nil
	}
	id, err := hex.DecodeString(raw)
	if err != nil || len(id) != 32 {
		return nil, errors.New("--queue-id-hex must be 32 bytes of hex")
	}
	return id, nil
}

func parseHex32Flag(name, raw string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("%s must be 32 bytes of hex", name)
	}
	copy(out[:], b)
	return out, nil
}
