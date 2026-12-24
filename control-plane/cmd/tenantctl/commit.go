package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// commitObjects records on chain what each node of --nodes is to keep (ADR-080
// §2): the tenant computes the terms from what it downloads, the node records
// the same list, and the node accepts the proposal if the terms are its own.
func commitObjects(ctx context.Context, store *tenantobjects.Store, chain tenantobjects.Chain,
	nodes []tenantobjects.NodeAddress, f objectFlags, stdout io.Writer) error {
	most, err := strconv.ParseUint(f.maxDeposit, 10, 64)
	if err != nil {
		return errors.New("--max-deposit: a number of units")
	}
	bucket, ok := chain.(bucketChain)
	if !ok || !bucket.signs {
		return errors.New("`object commit` signs with --wallet")
	}
	client := bucket.client
	hold, err := client.CommitmentHold(ctx)
	if err != nil {
		return fmt.Errorf("read the chain's deposits: %w", err)
	}
	if hold > most {
		return fmt.Errorf("a commitment holds %d units from the wallet for each node, more than --max-deposit %d", hold, most)
	}
	for _, address := range nodes {
		state, err := client.CommitmentState(ctx, address.Account)
		if err != nil {
			return fmt.Errorf("node %s: %w", address, err)
		}
		list, err := store.RecordCommitment(ctx, address)
		if err != nil {
			return fmt.Errorf("node %s: %w", address, err)
		}
		terms := tenantclient.CommitmentTerms{Root: list.Terms.Root, Leaves: list.Terms.Leaves}
		if a := state.Accepted; a != nil && !state.Ending && a.Root == terms.Root && a.Leaves == terms.Leaves {
			fmt.Fprintf(stdout, "%s\talready committed\tsequence %d, %d objects\n", address, a.Sequence, list.Blobs)
			continue
		}
		if other := state.Replaced(terms.Root, terms.Leaves); other != nil && !f.replace {
			return fmt.Errorf("node %s: your wallet already has another list of %d leaves there (sequence %d), "+
				"and this index gives %d: a node has one commitment per wallet, so --replace puts this list in its place "+
				"and the objects only the other one names are no longer checked", address, other.Leaves, other.Sequence, terms.Leaves)
		}
		terms.Sequence = state.NextSequence()
		if err := client.ProposeCommitment(ctx, address.Account, terms, chainWait); err != nil {
			return fmt.Errorf("node %s: %w", address, err)
		}
		fmt.Fprintf(stdout, "%s\tproposed\tsequence %d, %d objects, %d leaves\n", address, terms.Sequence, list.Blobs, terms.Leaves)
	}
	fmt.Fprintln(stdout, "A node accepts within a round if the commitment is no smaller than its minimum; "+
		"it applies from the next window.")
	return nil
}

// uncommitObjects takes one step back for each node of --nodes: it withdraws a
// pending proposal, ends a commitment, or clears one that has ended.
func uncommitObjects(ctx context.Context, chain tenantobjects.Chain, nodes []tenantobjects.NodeAddress,
	stdout io.Writer) error {
	bucket, ok := chain.(bucketChain)
	if !ok || !bucket.signs {
		return errors.New("`object uncommit` signs with --wallet")
	}
	client := bucket.client
	for _, address := range nodes {
		state, err := client.CommitmentState(ctx, address.Account)
		if err != nil {
			return fmt.Errorf("node %s: %w", address, err)
		}
		if state.Accepted == nil && state.Proposed == nil {
			fmt.Fprintf(stdout, "%s\tnothing committed\n", address)
		}
		if state.Proposed != nil {
			if err := client.WithdrawProposal(ctx, address.Account, chainWait); err != nil {
				return fmt.Errorf("node %s: %w", address, err)
			}
			fmt.Fprintf(stdout, "%s\tproposal withdrawn\n", address)
		}
		switch {
		case state.Accepted == nil:
		case !state.Ending:
			if err := client.EndCommitment(ctx, address.Account, chainWait); err != nil {
				return fmt.Errorf("node %s: %w", address, err)
			}
			fmt.Fprintf(stdout, "%s\tended from the next window; run this again after it to get the deposit back\n", address)
		default:
			if err := client.ClearCommitment(ctx, address.Account, chainWait); err != nil {
				return fmt.Errorf("node %s: not cleared, an ended commitment stays until its window ends: %w", address, err)
			}
			fmt.Fprintf(stdout, "%s\tcleared\n", address)
		}
	}
	return nil
}
