package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantwallet"
)

// loadWalletComposite returns the wallet's composite signing key: the same
// identity that `queue send` uses. Its account is the Ed25519 part.
func loadWalletComposite(walletPath string) (*compositesig.PrivateKey, error) {
	var passphrase tenantwallet.PassphraseFunc = memoPassphrase(promptPassphrase)
	edSeed, err := tenantwallet.LoadSeed(walletPath, passphrase, os.Stderr)
	if err != nil {
		return nil, err
	}
	defer tenantwallet.Zero(edSeed)
	mlSeed, err := loadOrCreateMLDSASeed(walletPath, passphrase)
	if err != nil {
		return nil, err
	}
	defer tenantwallet.Zero(mlSeed)
	full := append(append([]byte(nil), edSeed...), mlSeed...)
	defer tenantwallet.Zero(full)
	return compositesig.NewPrivateKey(compositesig.Composite65, full)
}

// runQueueSetup signs the owner's setup bundle that the node installs (ADR-073
// policy amendment). It is idempotent: the same policy at the same version
// leaves the file as it is. It refuses an older version than the file holds,
// and a different policy under a version that is already written.
func runQueueSetup(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue setup", flag.ContinueOnError)
	genesisOpts := genesisFlags(fs)
	walletPath := fs.String("wallet", "", "the owner's wallet (the policy's owner account)")
	nonceHex := fs.String("nonce-hex", "", "the queue's 32-byte nonce, as printed by queue create; the queue id is derived from the owner and this nonce")
	replicasPath := fs.String("replicas-file", "", "the replica set: one hex provider id per line")
	policyPath := fs.String("policy-file", "", "the policy: key=value lines")
	version := fs.Uint64("version", 0, "the chain's version of this queue's commitment; when 0, read from the chain with --chain")
	chainRPC := fs.String("chain", "", "the chain's JSON-RPC endpoint: the bundle's network is checked against it, and the version is read from it when --version is not given")
	trustRPC := fs.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning on every run)")
	outPath := fs.String("out", "", "where to write the signed bundle for the node")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *chainRPC == "" || *nonceHex == "" || *replicasPath == "" || *policyPath == "" || *outPath == "" {
		return errors.New("missing required flags: --wallet, --chain, --nonce-hex, --replicas-file, --policy-file and --out")
	}
	if *version > math.MaxUint32 {
		return errors.New("--version must be from 1 to 4294967295")
	}
	nonceRaw, err := hex.DecodeString(*nonceHex)
	if err != nil || len(nonceRaw) != 32 {
		return errors.New("--nonce-hex must be 32 bytes of hex")
	}
	var nonce [32]byte
	copy(nonce[:], nonceRaw)
	// The bundle is signed for a network, so the wallet is checked against the
	// node and pinned the same way as every other signing command (EF4).
	endpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, os.Stderr); err != nil {
		return err
	}
	// After a change of key the wallet acts for the account that owns the queue (ADR-045 Amendment 12).
	if err := client.ActForItsAccount(ctx); err != nil {
		return err
	}
	owner := client.Account()
	inForce, err := client.KeyInForce(ctx, owner)
	if err != nil {
		return fmt.Errorf("the account's key in force cannot be read; not signing: %w", err)
	}
	id := tenantclient.QueueIDFromNonce(owner, nonce)
	queueID := id[:]
	if *version == 0 {
		rec, err := chainQueueRecord(*chainRPC, *trustRPC, owner, queueID)
		if err != nil {
			return err
		}
		if rec.Retired {
			return errors.New("the queue is retired on chain; it takes no new setup")
		}
		*version = uint64(rec.Version)
		fmt.Fprintf(os.Stderr, "queue setup: using version %d read from the chain\n", rec.Version)
	}
	if *version == 0 {
		return errors.New("the chain reports version 0 for this queue, which is not a registered version")
	}
	rawReplicas, err := os.ReadFile(*replicasPath)
	if err != nil {
		return fmt.Errorf("read --replicas-file: %w", err)
	}
	ids, err := tenantclient.ParseReplicaList(string(rawReplicas))
	if err != nil {
		return fmt.Errorf("--replicas-file: %w", err)
	}
	replicaSet, err := tenantclient.ReplicaSetCommitment(ids)
	if err != nil {
		return err
	}
	rawPolicy, err := os.ReadFile(*policyPath)
	if err != nil {
		return fmt.Errorf("read --policy-file: %w", err)
	}
	policy, err := tenantclient.ParsePolicyList(string(rawPolicy))
	if err != nil {
		return fmt.Errorf("--policy-file: %w", err)
	}
	if policy.Owner != owner {
		return errors.New("--policy-file names an owner other than this wallet's account")
	}
	ck, err := loadWalletComposite(*walletPath)
	if err != nil {
		return err
	}
	v64, err := checkedUint("--version", *version, 1<<32-1)
	if err != nil {
		return err
	}
	v := uint32(v64)
	if raw, err := os.ReadFile(*outPath); err == nil {
		prev, err := queueregistry.ParseBundle(raw)
		if err != nil {
			return fmt.Errorf("--out holds a bundle that does not parse: %w", err)
		}
		if prev.Policy.Owner != owner {
			return errors.New("--out holds a bundle of another owner: refusing to replace it")
		}
		if err := refuseOtherQueueBundle(prev, queueID); err != nil {
			return err
		}
		// The owner's earlier bundle may be signed by a key replaced since. It is only compared with here, never
		// trusted: it must be whole under the key it names, and it is signed again unless that key is in force.
		var prevKey [32]byte
		copy(prevKey[:], prev.OwnerKey)
		if err := prev.Verify(prevKey); err != nil {
			return fmt.Errorf("--out holds a bundle that does not verify: %w", err)
		}
		same := sameBundleContent(prev, queueID, policy, replicaSet)
		switch {
		case prev.Version > v:
			return fmt.Errorf("--out holds version %d, newer than %d; refusing the older policy", prev.Version, v)
		case prev.Version == v && same && prevKey == inForce.Present:
			fmt.Fprintf(out, "already set: queue %s version %d is in %s\n", hex.EncodeToString(queueID), v, *outPath)
			return nil
		case prev.Version == v && !same:
			return fmt.Errorf("--out already holds version %d with a different policy; a change needs a new version", v)
		}
	}
	bundle, err := queueregistry.NewBundle(ck, inForce.Present, nonce, v, policy, replicaSet)
	if err != nil {
		return err
	}
	bundle.Replicas = ids // unsigned; Verify checks it against the signed commitment
	blob, err := queueregistry.MarshalBundle(bundle)
	if err != nil {
		return err
	}
	if err := writeStateAtomic(*outPath, blob); err != nil {
		return fmt.Errorf("write --out: %w", err)
	}
	if v > 1 {
		// ADR-084 Amendment 5, rule 4: the owner may add a consumer after entries were freed, with a notice.
		fmt.Fprint(readNoticeWriter, "notice: a consumer that this version adds does not receive the entries the replicas have already freed; its first read states the sequence it starts at\n")
	}
	return json.NewEncoder(out).Encode(map[string]any{"queue_id": hex.EncodeToString(queueID), "version": v, "file": *outPath})
}

// sameBundleContent compares what the owner decided, not the signature, which
// differs between signings.
// refuseOtherQueueBundle refuses to replace the bundle of another queue of the same owner, whatever its version: a
// lower version is not the same policy, and a higher one would replace the other queue's file.
func refuseOtherQueueBundle(prev *queueregistry.Bundle, queueID []byte) error {
	if !bytes.Equal(prev.QueueID, queueID) {
		return errors.New("--out holds the bundle of another queue: refusing to replace it")
	}
	return nil
}

func sameBundleContent(prev *queueregistry.Bundle, queueID []byte, policy tenantclient.QueuePolicy, replicaSet [32]byte) bool {
	if !bytes.Equal(prev.QueueID, queueID) || prev.ReplicaSet != replicaSet {
		return false
	}
	a, errA := tenantclient.CanonicalPolicy(prev.Policy)
	b, errB := tenantclient.CanonicalPolicy(policy)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}
