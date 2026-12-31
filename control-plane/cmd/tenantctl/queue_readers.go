package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
)

// repeatedHex is a flag that takes a 32-byte account in hex, once or more.
type repeatedHex [][32]byte

func (r *repeatedHex) String() string { return "" }

func (r *repeatedHex) Set(s string) error {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return errors.New("a reader is an account of 32 bytes (64 hex characters)")
	}
	var k [32]byte
	copy(k[:], raw)
	*r = append(*r, k)
	return nil
}

func readerHex(k [32]byte) string { return hex.EncodeToString(k[:]) }

// bundleCommitment is the commitment the bundle's policy and replica set make for its queue.
func bundleCommitment(b *queueregistry.Bundle) [32]byte {
	// A policy that does not hash gives the zero commitment, which the chain does not hold for a queue.
	h, _ := tenantclient.PolicyHash(b.Policy)
	return tenantclient.QueueCommitment(b.QueueID, b.Policy.Owner, b.ReplicaSet, h)
}

// readerPlan is a change to a queue's readers: the policy after it, the commitment that policy makes,
// and one line per reader added or removed, for the owner to read before anything is signed.
type readerPlan struct {
	policy     tenantclient.QueuePolicy
	commitment [32]byte
	lines      []string
}

// planReaders adds and removes readers on the bundle's policy. The writers, the owner, the limits and the
// replica set stay as they are, and the other readers stay in their order. A change that adds nobody and
// removes nobody, leaves a queue with no reader, or names a reader twice, or both adds and removes the same
// reader, is refused.
func planReaders(b *queueregistry.Bundle, add, remove [][32]byte) (readerPlan, error) {
	var none readerPlan
	if len(add) == 0 && len(remove) == 0 {
		return none, errors.New("nothing to change: give --add or --remove")
	}
	current := map[[32]byte]bool{}
	for _, c := range b.Policy.Consumers {
		current[c] = true
	}
	drop := map[[32]byte]bool{}
	var lines []string
	for _, r := range remove {
		if !current[r] {
			return none, fmt.Errorf("%s is not a reader of this queue", readerHex(r))
		}
		if drop[r] {
			return none, fmt.Errorf("%s is named twice in --remove", readerHex(r))
		}
		drop[r] = true
		lines = append(lines, "- reader "+readerHex(r))
	}
	added := map[[32]byte]bool{}
	for _, a := range add {
		if drop[a] {
			return none, fmt.Errorf("%s is named in both --add and --remove", readerHex(a))
		}
		if current[a] {
			return none, fmt.Errorf("%s is already a reader of this queue", readerHex(a))
		}
		if added[a] {
			return none, fmt.Errorf("%s is named twice in --add", readerHex(a))
		}
		added[a] = true
		lines = append(lines, "+ reader "+readerHex(a))
	}
	next := b.Policy
	next.Consumers = nil
	for _, c := range b.Policy.Consumers {
		if !drop[c] {
			next.Consumers = append(next.Consumers, c)
		}
	}
	next.Consumers = append(next.Consumers, add...)
	if len(next.Consumers) == 0 {
		return none, errors.New("a queue keeps at least one reader: this change would leave none")
	}
	h, err := tenantclient.PolicyHash(next)
	if err != nil {
		return none, err
	}
	return readerPlan{policy: next,
		commitment: tenantclient.QueueCommitment(b.QueueID, next.Owner, b.ReplicaSet, h), lines: lines}, nil
}

// checkNotStale refuses a bundle the chain has moved past. The readers are planned on the bundle's policy,
// so that policy must be the one the finalized chain holds at the bundle's version.
func checkNotStale(b *queueregistry.Bundle, rec queueregistry.Record) error {
	if !rec.Found {
		return errors.New("the queue is not on the finalized chain: nothing to change")
	}
	if rec.Retired {
		return errors.New("the queue is retired on chain; it takes no reader change")
	}
	if rec.Version != b.Version {
		return fmt.Errorf("the chain is at version %d and the bundle at %d: the queue changed since this bundle was signed; use the newer bundle", rec.Version, b.Version)
	}
	if rec.Commitment != bundleCommitment(b) {
		return errors.New("the chain's commitment differs from this bundle's: the bundle is not the policy on chain")
	}
	return nil
}

// blockSeconds is the chain's block time (BLOCK_TIME_MS in the runtime: 3 seconds).
const blockSeconds = 3

// readerChangeWarnings are printed before any change is signed. A replica keeps serving the old
// policy with no chain read for RenewEvery blocks after its last check, and keeps it up to LapseAfter
// blocks when the chain cannot be read (registry.go). A replica restarted with the old bundle does not
// serve the queue after that, so every provider of the queue must restart with the new bundle.
func readerChangeWarnings() []string {
	minutes := func(blocks int) int { return blocks * blockSeconds / 60 }
	return []string{
		fmt.Sprintf("a removed reader can still read from a node that has not re-checked the chain, for %d blocks (about %d minutes) after this change is final;",
			queueregistry.RenewEvery, minutes(queueregistry.RenewEvery)),
		fmt.Sprintf("%d blocks (about %d minutes) if that node cannot read the chain.",
			queueregistry.LapseAfter, minutes(queueregistry.LapseAfter)),
		"every provider of this queue must restart its node with the new bundle (--bundle <the new --out file>).",
		"a node still on the old bundle stops serving this queue after that delay, and a node restarted with the old bundle does not start.",
	}
}

// alreadyOnChain reports whether the finalized chain already holds the planned change: an earlier run submitted
// it and stopped before it wrote the bundle. The commitment covers the queue, the owner, the replica set and the
// whole policy, so an equal one is this change and nothing else. The version may be more than one ahead when an
// earlier run was repeated before its call was final.
func alreadyOnChain(b *queueregistry.Bundle, plan readerPlan, rec queueregistry.Record) bool {
	return rec.Found && !rec.Retired && rec.Version > b.Version && rec.Commitment == plan.commitment
}

// waitCommitmentFinal polls the finalized chain until it holds the planned commitment, for waitSecs, and
// returns the version it holds it at.
func waitCommitmentFinal(out io.Writer, chainURL string, trust bool, owner [32]byte, b *queueregistry.Bundle,
	plan readerPlan, waitSecs int, extrinsic string) (uint32, error) {
	deadline := time.Now().Add(time.Duration(waitSecs) * time.Second)
	for {
		rec, err := queueFinalRead(chainURL, trust, owner, b.QueueID)
		if err == nil && alreadyOnChain(b, plan, rec) {
			fmt.Fprintf(out, "finalized: the chain is at version %d with the new readers\n", rec.Version)
			return rec.Version, nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return 0, fmt.Errorf("the finalized chain does not show the new readers after %ds (submitted %s); the last read failed: %v. No bundle is written yet: once the chain answers, run the same command again with the same --bundle, --add and --remove; it writes the bundle and signs nothing when the change is final",
					waitSecs, extrinsic, err)
			}
			return 0, fmt.Errorf("the finalized chain does not show the new readers after %ds (submitted %s). No bundle is written yet: wait, then run the same command again with the same --bundle, --add and --remove; it writes the bundle and signs nothing when the change is final",
				waitSecs, extrinsic)
		}
		time.Sleep(2 * time.Second)
	}
}

// runQueueReaders adds and removes readers on a queue (ADR-073 update_commitment). Without --yes it reads
// the bundle, reads the chain, and prints the change: nothing is signed or submitted. With --yes it submits the
// new commitment as the owner, waits until the finalized chain shows it, and writes the new signed bundle
// to --out for the replicas. A run that stopped after the submission is repeated with the same flags: it finds the
// change on the finalized chain, signs no call, and writes the bundle. The replicas admit the queue only from a
// bundle that matches the chain, so each replica must be given the new bundle, and each reader and writer too.
func runQueueReaders(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue readers", flag.ContinueOnError)
	genesisOpts := genesisFlags(fs)
	walletPath := fs.String("wallet", "", "the owner's wallet (the policy's owner account)")
	bundlePath := fs.String("bundle", "", "the queue's current signed bundle (written by queue setup or by an earlier readers change)")
	chainRPC := fs.String("chain", "", "the chain's JSON-RPC endpoint")
	trustRPC := fs.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning on every run)")
	outPath := fs.String("out", "", "where to write the new signed bundle; required with --yes, and must not exist")
	yes := fs.Bool("yes", false, "sign and submit the change; without it, only the change is printed")
	waitSecs := fs.Int("wait-secs", 120, "how long to wait for the finalized chain to show the new version")
	var adds, removes repeatedHex
	fs.Var(&adds, "add", "a reader to add: its account, 64 hex characters (repeatable)")
	fs.Var(&removes, "remove", "a reader to remove: its account, 64 hex characters (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *bundlePath == "" || *chainRPC == "" {
		return errors.New("missing required flags: --wallet, --bundle and --chain")
	}
	if *yes && *outPath == "" {
		return errors.New("--yes needs --out: the new bundle is written there for the replicas")
	}
	raw, err := os.ReadFile(*bundlePath)
	if err != nil {
		return fmt.Errorf("read --bundle: %w", err)
	}
	bundle, err := queueregistry.ParseBundle(raw)
	if err != nil {
		return fmt.Errorf("--bundle does not parse: %w", err)
	}
	plan, err := planReaders(bundle, adds, removes)
	if err != nil {
		return err
	}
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
	keyCtx, cancelKey := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelKey()
	// After a change of key the wallet acts for the account that owns the queue (ADR-045 Amendment 12).
	if err := client.ActForItsAccount(keyCtx); err != nil {
		return err
	}
	owner := client.Account()
	if owner != bundle.Policy.Owner {
		return errors.New("the wallet is not the queue's owner in the bundle: only the owner changes its readers")
	}
	inForce, err := client.KeyInForce(keyCtx, owner)
	if err != nil {
		return fmt.Errorf("the account's key in force cannot be read; not changing readers: %w", err)
	}
	rec, err := queueFinalRead(*chainRPC, *trustRPC, owner, bundle.QueueID)
	if err != nil {
		return err
	}
	done := alreadyOnChain(bundle, plan, rec)
	if !done {
		if err := checkNotStale(bundle, rec); err != nil {
			return err
		}
		// The chain holds this bundle's version, so the key that signed it may have been replaced since.
		if err := bundle.VerifyRecorded(rec.Commitment, rec.Version); err != nil {
			return fmt.Errorf("--bundle does not verify: %w", err)
		}
	}
	printReaderPlan(out, bundle, plan, len(adds) > 0, len(removes) > 0)
	if done {
		fmt.Fprintf(out, "this change is already on the finalized chain at version %d: only the bundle is left to write\n", rec.Version)
	}
	for _, w := range readerChangeWarnings() {
		fmt.Fprintln(out, "warning: "+w)
	}
	if !*yes {
		fmt.Fprintln(out, "not signed: run again with --yes --out <file> to submit this change")
		return nil
	}
	if _, err := os.Stat(*outPath); err == nil {
		return fmt.Errorf("--out %s already exists: choose a new file, so the bundle the nodes hold is not overwritten", *outPath)
	}
	ck, err := loadWalletComposite(*walletPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, os.Stderr); err != nil {
		return err
	}
	sign := func(version uint32) (*queueregistry.Bundle, error) {
		next, err := queueregistry.NewBundle(ck, inForce.Present, bundle.Nonce, version, plan.policy, bundle.ReplicaSet)
		if err != nil {
			return nil, err
		}
		next.Replicas = bundle.Replicas
		// The bundle's replica list and nonce are checked here too, for a change that an earlier run made final.
		if err := next.VerifyRecorded(plan.commitment, version); err != nil {
			return nil, fmt.Errorf("the new bundle does not verify: %w", err)
		}
		return next, nil
	}
	version := rec.Version
	if !done {
		// The nodes stop serving the queue once the chain moves, so a wallet that cannot sign the new bundle is
		// refused before the call, not after it.
		if _, err := sign(bundle.Version + 1); err != nil {
			return err
		}
		if version, err = submitReaders(ctx, out, client, *chainRPC, *trustRPC, bundle, plan, *waitSecs); err != nil {
			return err
		}
	}
	next, err := sign(version)
	if err != nil {
		return err
	}
	blob, err := queueregistry.MarshalBundle(next)
	if err != nil {
		return err
	}
	if err := writeStateAtomic(*outPath, blob); err != nil {
		return fmt.Errorf("write --out: %w. The change is final on chain: run the same command again to write the bundle", err)
	}
	return json.NewEncoder(out).Encode(map[string]any{"queue_id": hex.EncodeToString(bundle.QueueID),
		"version": version, "readers": len(plan.policy.Consumers), "file": *outPath})
}

// submitReaders signs and submits the planned commitment as the owner, and waits until it is final.
func submitReaders(ctx context.Context, out io.Writer, client *tenantclient.Client, chainURL string, trust bool,
	b *queueregistry.Bundle, plan readerPlan, waitSecs int) (uint32, error) {
	owner := b.Policy.Owner
	extrinsic, err := client.UpdateQueueCommitment(ctx, tenantclient.QueueIDHash(owner, b.QueueID), plan.commitment)
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(out, "submitted update_commitment: %s\n", extrinsic)
	return waitCommitmentFinal(out, chainURL, trust, owner, b, plan, waitSecs, extrinsic)
}

// printReaderPlan prints what the owner signs: the change, then every reader the queue has after it. The whole
// list matters: the policy comes from --bundle, and only the chain says that this bundle is the latest. With an old
// bundle and a node that hides the newer version, the list is where a reader removed since then shows up again.
func printReaderPlan(out io.Writer, b *queueregistry.Bundle, plan readerPlan, adding, removing bool) {
	fmt.Fprintf(out, "queue %s: version %d -> %d\n", hex.EncodeToString(b.QueueID), b.Version, b.Version+1)
	for _, line := range plan.lines {
		fmt.Fprintln(out, line)
	}
	fmt.Fprintf(out, "readers after the change: %d\n", len(plan.policy.Consumers))
	for _, c := range plan.policy.Consumers {
		fmt.Fprintln(out, "  reader "+readerHex(c))
	}
	fmt.Fprintln(out, "writers, owner, limits and replica set unchanged")
	fmt.Fprintln(out, "every reader and writer needs the new bundle too: with the old one their commands are refused")
	if adding {
		fmt.Fprintln(out, "an added reader does not receive the entries the replicas have already freed; its first read states the sequence it starts at")
	}
	if removing {
		fmt.Fprintln(out, "a removed reader keeps the queue's private key if it was given one: make a new one (queue consumer-key) for the messages sent from now on")
	}
}
