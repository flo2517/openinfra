package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/openinfra/network/internal/queueregistry"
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
	genesisOpts := genesisFlags(fs)
	walletPath := fs.String("wallet", "", "the tenant's wallet seed file or keystore (the queue's owner)")
	chainRPC := fs.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	nonceHex := fs.String("nonce-hex", "", "optional 32-byte random nonce; generated when empty. The queue id is derived from the owner and this nonce")
	replicasFile := fs.String("replicas-file", "", "the replica set: one provider id (64 hex chars) per line; sorted and hashed here, duplicates refused")
	policyFile := fs.String("policy-file", "", "the policy: key=value lines for replication_factor, write_quorum, retention_days, max_receives, max_bytes (the most the queue may hold on each replica; it counts each entry with its signatures, about 3.6 KB an entry, so small messages fill it faster than their count suggests; space comes back after the messages are acknowledged and retention has passed). retention_days is 1 to 14: a replica that is down for longer than this can miss messages for good and then no longer counts for the queue, so a short one makes the queue less safe")
	waitSecs := fs.Int("wait-secs", 120, "how long to wait for the finalized chain to show the queue (its own wait, not the submit's)")
	trustRPC := fs.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning on every run)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: tenantctl queue create --wallet <seed-file> --chain <json-rpc> --replicas-file <file> --policy-file <file> [--nonce-hex <hex32>] [--trust-rpc]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *chainRPC == "" || *replicasFile == "" || *policyFile == "" {
		return errors.New("missing required flags: --wallet, --chain, --replicas-file and --policy-file")
	}
	replicaSet, policy, policyOwner, err := readReplicaAndPolicy(*replicasFile, *policyFile)
	if err != nil {
		return err
	}
	nonce, err := nonceBytes(*nonceHex)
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
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, os.Stderr); err != nil {
		return err
	}
	// After a change of key the wallet acts for its account, which owns the queue (ADR-045 Amendment 12).
	if err := client.ActForItsAccount(ctx); err != nil {
		return err
	}
	owner := client.Account()
	if policyOwner != owner {
		return errors.New("--policy-file names an owner other than this wallet's account")
	}
	id := tenantclient.QueueIDFromNonce(owner, nonce)
	queueID := id[:]
	idHash := tenantclient.QueueIDHash(owner, queueID)
	commitment := tenantclient.QueueCommitment(queueID, owner, replicaSet, policy)

	if err := showQueueDeposit(ctx, client, out); err != nil {
		return err
	}
	extrinsic, err := client.RegisterQueue(ctx, idHash, commitment)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "queue_id: %s\n", hex.EncodeToString(queueID))
	fmt.Fprintf(out, "nonce: %s\n", hex.EncodeToString(nonce[:]))
	fmt.Fprintf(out, "queue_id_hash: %s\n", hex.EncodeToString(idHash[:]))
	fmt.Fprintf(out, "commitment: %s\n", hex.EncodeToString(commitment[:]))
	fmt.Fprintf(out, "submitted register: %s\n", extrinsic)
	// The ids are printed before the wait, so a timeout never leaves the customer without them.
	return waitQueueFinal(out, *chainRPC, *trustRPC, owner, queueID, *waitSecs, nonce[:], extrinsic)
}

// queueFinalRead reads the queue from the finalized chain. A variable, so the tests can drive the wait.
var queueFinalRead = func(chainURL string, trust bool, owner [32]byte, queueID []byte) (queueregistry.Record, error) {
	return chainQueueRecord(chainURL, trust, owner, queueID)
}

// waitQueueFinal polls the finalized chain until it has the queue, for waitSecs of its own (not the submit's
// context). A timeout names the queue and the nonce to run setup with, and the last read error when there was one.
func waitQueueFinal(out io.Writer, chainURL string, trust bool, owner [32]byte, queueID []byte, waitSecs int,
	nonce []byte, extrinsic string) error {
	deadline := time.Now().Add(time.Duration(waitSecs) * time.Second)
	for {
		rec, err := queueFinalRead(chainURL, trust, owner, queueID)
		if err == nil && rec.Found {
			fmt.Fprintf(out, "finalized: the queue is readable on chain\n")
			return nil
		}
		if time.Now().After(deadline) {
			ids := fmt.Sprintf("queue %x, nonce %x", queueID, nonce)
			if err != nil {
				return fmt.Errorf("the queue (%s) is not readable on the finalized chain after %ds (submitted %s); the last read failed: %v. Do not run create again: run queue setup with this queue's nonce once the chain answers", ids, waitSecs, extrinsic, err)
			}
			return fmt.Errorf("the queue (%s) is not in the finalized chain after %ds (submitted %s). Do not run create again: run queue setup with this queue's nonce later", ids, waitSecs, extrinsic)
		}
		time.Sleep(2 * time.Second)
	}
}

// nonceBytes returns the given 32-byte nonce, or 32 fresh random bytes. The
// queue id is derived from the owner and this nonce (tenantclient.QueueIDFromNonce).
func nonceBytes(raw string) ([32]byte, error) {
	var nonce [32]byte
	if raw == "" {
		if _, err := rand.Read(nonce[:]); err != nil {
			return nonce, fmt.Errorf("random nonce: %w", err)
		}
		return nonce, nil
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 32 {
		return nonce, errors.New("--nonce-hex must be 32 bytes of hex")
	}
	copy(nonce[:], b)
	return nonce, nil
}

// readReplicaAndPolicy reads the two commitment inputs from their files and
// returns their 32-byte hashes (ADR-073 Amendment 1).
func readReplicaAndPolicy(replicasPath, policyPath string) ([32]byte, [32]byte, [32]byte, error) {
	var zero [32]byte
	rawReplicas, err := os.ReadFile(replicasPath)
	if err != nil {
		return zero, zero, zero, fmt.Errorf("read --replicas-file: %w", err)
	}
	ids, err := tenantclient.ParseReplicaList(string(rawReplicas))
	if err != nil {
		return zero, zero, zero, fmt.Errorf("--replicas-file: %w", err)
	}
	replicaSet, err := tenantclient.ReplicaSetCommitment(ids)
	if err != nil {
		return zero, zero, zero, err
	}
	rawPolicy, err := os.ReadFile(policyPath)
	if err != nil {
		return zero, zero, zero, fmt.Errorf("read --policy-file: %w", err)
	}
	p, err := tenantclient.ParsePolicyList(string(rawPolicy))
	if err != nil {
		return zero, zero, zero, fmt.Errorf("--policy-file: %w", err)
	}
	policy, err := tenantclient.PolicyHash(p)
	if err != nil {
		return zero, zero, zero, err
	}
	return replicaSet, policy, p.Owner, nil
}
