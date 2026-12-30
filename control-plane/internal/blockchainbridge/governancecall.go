package blockchainbridge

// Validator-side governance steps for ONE call at a time (ADR-049): propose,
// vote and execute, each signed by this Registrar's own key and nothing else.
// The validator's own tool (cmd/networkvalidator `governance`) uses these for
// the two calls a public chain needs before its first provider can run:
// set_on_chain_scheduling(enabled) and set_status(provider, Verified).
//
// Nothing here takes several keys: a validator's tool signs with its own key
// only, and the Control Plane's dev tooling (RunGovernanceCall, controlplane-admin)
// stays the dev-chain path and never reaches these.

import (
	"context"
	"errors"
	"fmt"
)

// ProviderVerifiedStatus is the Verified status byte that set_status writes
// for a provider (the Registered -> Verified step).
const ProviderVerifiedStatus = statusVerified

// SetOnChainSchedulingCall is the inner call of a proposal that sets the
// on-chain scheduling flag to enabled.
func SetOnChainSchedulingCall(enabled bool) []byte {
	return encodeSetOnChainSchedulingCall(enabled)
}

// ProposeGovernanceCall proposes inner (an encoded RuntimeCall) with this
// account and returns the proposal id. It refuses a call that is already
// proposed unless again is true, as ProposeUpgrade does.
func (r *Registrar) ProposeGovernanceCall(ctx context.Context, inner []byte, finalityStalled, again bool) (uint32, Included, error) {
	if len(inner) == 0 {
		return 0, Included{}, errors.New("the call is empty")
	}
	if !again {
		id, found, err := r.findProposalOf(ctx, inner)
		if err != nil {
			return 0, Included{}, err
		}
		if found {
			return 0, Included{}, fmt.Errorf("%w: see proposal %d", ErrAlreadyProposed, id)
		}
	}
	included, err := r.submitIncluded(ctx, encodeGovernanceProposeCall(inner), finalityStalled)
	if err != nil {
		return 0, Included{}, err
	}
	from, err := ReadNextProposalID(ctx, r.rpc, included.at.parentHash)
	if err != nil {
		return 0, Included{}, err
	}
	to, err := ReadNextProposalID(ctx, r.rpc, included.at.hash)
	if err != nil {
		return 0, Included{}, err
	}
	// Another validator may have proposed in the same block.
	for id := from; id < to; id++ {
		proposal, found, err := ReadGovernanceProposal(ctx, r.rpc, included.at.hash, id)
		if err != nil {
			return 0, Included{}, err
		}
		if found && proposal.Proposer == r.Account() && string(proposal.Call) == string(inner) {
			return id, included, nil
		}
	}
	return 0, Included{}, fmt.Errorf("block %d holds the call but no new proposal of this account", included.Block)
}

// VoteGovernanceProposal votes approve or reject on proposal id with this
// account and returns the proposal as the voted block holds it.
func (r *Registrar) VoteGovernanceProposal(ctx context.Context, id uint32, approve, finalityStalled bool) (GovernanceProposal, Included, error) {
	included, err := r.submitIncluded(ctx, encodeGovernanceVoteCall(id, approve), finalityStalled)
	if err != nil {
		return GovernanceProposal{}, Included{}, err
	}
	proposal, found, err := ReadGovernanceProposal(ctx, r.rpc, included.at.hash, id)
	if err != nil {
		return GovernanceProposal{}, Included{}, err
	}
	if !found {
		return GovernanceProposal{}, Included{}, fmt.Errorf("block %d holds the vote but not proposal %d", included.Block, id)
	}
	return proposal, included, nil
}

// ExecuteGovernanceProposal executes approved proposal id with this account.
// The caller checks the window (ExecutableAt, ExpiresAt) against finalized
// state before signing; the chain refuses a call outside it.
func (r *Registrar) ExecuteGovernanceProposal(ctx context.Context, id uint32, finalityStalled bool) (Included, error) {
	return r.submitIncluded(ctx, encodeGovernanceExecuteCall(id, DefaultExecuteWeightBound), finalityStalled)
}

// FinalizedProposal is one proposal as the finalized head holds it.
type FinalizedProposal struct {
	Head     string
	Number   uint64
	Proposal GovernanceProposal
	Found    bool
}

// ReadFinalizedProposal reads proposal id at the finalized head (never a
// best-chain read), with that head's block number.
func ReadFinalizedProposal(ctx context.Context, rpc *RPCClient, id uint32) (FinalizedProposal, error) {
	view, err := newFinalizedView(ctx, rpc)
	if err != nil {
		return FinalizedProposal{}, err
	}
	proposal, found, err := view.proposal(ctx, id)
	if err != nil {
		return FinalizedProposal{}, err
	}
	return FinalizedProposal{Head: view.head, Number: view.number, Proposal: proposal, Found: found}, nil
}

// ReadFinalizedProviderStatus reads a provider's status byte at the finalized
// head. found is false when the provider has no record.
func ReadFinalizedProviderStatus(ctx context.Context, rpc *RPCClient, provider [32]byte) (status byte, found bool, err error) {
	view, err := newFinalizedView(ctx, rpc)
	if err != nil {
		return 0, false, err
	}
	return view.providerStatus(ctx, provider)
}
