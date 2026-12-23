package blockchainbridge

import (
	"context"
	"fmt"
	"sync"
)

// Reading pallet-governance for display (issue #795).
//
// Executed and expired proposals are removed from Governance::Proposals (the
// pallet keeps the events as the permanent record, and the bridge does not
// decode events), so this reader sees only the proposals still live: those
// collecting votes, and those approved and waiting for execution. It scans the
// newest ids only, so a live proposal older than the window is not listed.

const (
	// DefaultGovernanceWindow is how many of the newest proposal ids one read
	// scans when the caller does not choose.
	DefaultGovernanceWindow = 100
	// MaxGovernanceWindow bounds a single read: each id is one storage read.
	MaxGovernanceWindow = 200
	// governanceReadWorkers bounds the concurrent storage reads of one scan.
	governanceReadWorkers = 8
)

// GovernanceProposalEntry is one live proposal together with its id.
type GovernanceProposalEntry struct {
	ID       uint32
	Proposal GovernanceProposal
}

// GovernanceProposals is what one finalized-block read of pallet-governance
// shows: the id the next proposal will take, the lowest id that was scanned
// (every id in [ScannedFrom, NextProposalID) was read), and the live proposals
// found among those ids, newest first.
type GovernanceProposals struct {
	NextProposalID uint32
	ScannedFrom    uint32
	Live           []GovernanceProposalEntry
}

// ListGovernanceProposals reads the newest window proposal ids at blockHash.
// window is clamped to [1, MaxGovernanceWindow]. Any failed read or any record
// that does not decode fails the whole list: a partial list would show a
// proposal as absent when the chain could not say so.
func ListGovernanceProposals(ctx context.Context, rpc *RPCClient, blockHash string, window uint32) (GovernanceProposals, error) {
	if window == 0 {
		window = DefaultGovernanceWindow
	}
	if window > MaxGovernanceWindow {
		window = MaxGovernanceWindow
	}
	next, err := ReadNextProposalID(ctx, rpc, blockHash)
	if err != nil {
		return GovernanceProposals{}, err
	}
	var from uint32
	if next > window {
		from = next - window
	}
	count := int(next - from)
	type slot struct {
		entry GovernanceProposalEntry
		live  bool
		err   error
	}
	slots := make([]slot, count)
	sem := make(chan struct{}, governanceReadWorkers)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		// Newest first: slot 0 is next-1.
		id := next - 1 - uint32(i)
		wg.Add(1)
		go func(i int, id uint32) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				slots[i].err = ctx.Err()
				return
			}
			defer func() { <-sem }()
			proposal, live, err := ReadGovernanceProposal(ctx, rpc, blockHash, id)
			if err != nil {
				slots[i].err = fmt.Errorf("read Governance.Proposals[%d]: %w", id, err)
				return
			}
			slots[i] = slot{entry: GovernanceProposalEntry{ID: id, Proposal: proposal}, live: live}
		}(i, id)
	}
	wg.Wait()

	out := GovernanceProposals{NextProposalID: next, ScannedFrom: from}
	for _, s := range slots {
		if s.err != nil {
			return GovernanceProposals{}, s.err
		}
		if s.live {
			out.Live = append(out.Live, s.entry)
		}
	}
	return out, nil
}
