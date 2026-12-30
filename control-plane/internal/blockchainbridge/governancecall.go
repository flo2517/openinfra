package blockchainbridge

// Validator-side governance steps for ONE call at a time (ADR-049): propose,
// vote and execute, each signed by this Registrar's own key and nothing else.
// The validator's own tool (cmd/networkvalidator `governance`) uses these for
// the two calls a public chain needs before its first provider can run,
// set_on_chain_scheduling(enabled) and set_status(provider, Verified), and for the
// chain authorities (authorities.go).
//
// Nothing here takes several keys: a validator's tool signs with its own key
// only, and the Control Plane's dev tooling (RunGovernanceCall, controlplane-admin)
// stays the dev-chain path and never reaches these.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
)

// ProviderStatusName is a provider's status in words.
func ProviderStatusName(status byte) string {
	switch status {
	case ProviderStatusRegistered:
		return "Registered (not verified)"
	case ProviderStatusVerified:
		return "Verified"
	case ProviderStatusActive:
		return "Active"
	case ProviderStatusSuspended:
		return "Suspended"
	case ProviderStatusRemoved:
		return "Removed"
	}
	return fmt.Sprintf("unknown status %d", status)
}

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

// holdsCall is holdsProposal for any call: in the block the vote is signed
// from, proposal id must carry the call the member was shown.
func (r *Registrar) holdsCall(id uint32, call []byte) func(context.Context, EraAnchor) error {
	return func(ctx context.Context, anchor EraAnchor) error {
		proposal, found, err := ReadGovernanceProposal(ctx, r.rpc, "0x"+hex.EncodeToString(anchor.Hash[:]), id)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: proposal %d is not in block %d", ErrProposalNotHeld, id, anchor.Number)
		}
		if !bytes.Equal(proposal.Call, call) {
			return fmt.Errorf("proposal %d in block %d carries another call than the one shown", id, anchor.Number)
		}
		return nil
	}
}

// VoteGovernanceProposal votes approve or reject on proposal id, which must
// carry call, with this account and returns the proposal as the voted block
// holds it.
func (r *Registrar) VoteGovernanceProposal(ctx context.Context, id uint32, call []byte, approve, finalityStalled bool) (GovernanceProposal, Included, error) {
	included, err := r.submitChecked(ctx, encodeGovernanceVoteCall(id, approve), finalityStalled, r.holdsCall(id, call))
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

// ExecuteGovernanceProposal executes approved proposal id, which must carry
// call, with this account, and checks that the call took effect. The caller
// checks the window (ExecutableAt, ExpiresAt) against finalized state before
// signing; the chain refuses a call outside it.
func (r *Registrar) ExecuteGovernanceProposal(ctx context.Context, id uint32, call []byte, finalityStalled bool) (Included, error) {
	if _, err := DescribeGovernanceCall(call); err != nil {
		return Included{}, err
	}
	included, err := r.submitChecked(ctx, encodeGovernanceExecuteCall(id, DefaultExecuteWeightBound), finalityStalled, r.holdsCall(id, call))
	if err != nil {
		return Included{}, err
	}
	// The proposal is consumed whatever its call did, so what the chain now
	// stores is what counts.
	done, err := r.callTookEffect(ctx, call, included.at.hash)
	if err != nil {
		return Included{}, fmt.Errorf("block %d holds the execution, but its effect could not be read: %w", included.Block, err)
	}
	if !done {
		return Included{}, fmt.Errorf("%w: block %d holds the execution and proposal %d is used up, but the chain does not show its effect (see the Governance.Executed event)", errEffectMissing, included.Block, id)
	}
	return included, nil
}

// callTookEffect reads, in blockHash, what a call DescribeGovernanceCall
// recognizes should have written.
func (r *Registrar) callTookEffect(ctx context.Context, call []byte, blockHash string) (bool, error) {
	if proposal, ok := ParseAuthorityProposal(call); ok {
		state, err := readAuthorities(ctx, r.rpc, blockHash)
		return err == nil && proposal.TookEffect(state), err
	}
	provider, want, isStatus := GovernanceCallProvider(call)
	if !isStatus {
		state, err := readOnChainSchedulingEnabledAt(ctx, r.rpc, blockHash)
		return err == nil && bytes.Equal(call, encodeSetOnChainSchedulingCall(state.Enabled)), err
	}
	got, found, err := finalizedView{rpc: r.rpc, head: blockHash}.providerStatus(ctx, provider)
	if err != nil || !found {
		return false, err
	}
	// A provider may activate itself in the block that verifies it.
	return got == want || (want == ProviderStatusVerified && got == ProviderStatusActive), nil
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

// DescribeGovernanceCall says, in words, what an encoded proposal call does, so
// a member votes on the effect and not on bytes. It recognizes the scheduling
// flag, a provider's status and the chain authorities (ADR-085), and refuses any
// other shape.
func DescribeGovernanceCall(call []byte) (string, error) {
	if bytes.Equal(call, encodeSetOnChainSchedulingCall(true)) {
		return "set_on_chain_scheduling(true): turn on on-chain scheduling", nil
	}
	if bytes.Equal(call, encodeSetOnChainSchedulingCall(false)) {
		return "set_on_chain_scheduling(false): turn off on-chain scheduling", nil
	}
	if provider, status, ok := GovernanceCallProvider(call); ok {
		switch status {
		case ProviderStatusVerified:
			return fmt.Sprintf("set_status(provider 0x%x, Verified): verify this provider", provider), nil
		case ProviderStatusActive:
			return fmt.Sprintf("set_status(provider 0x%x, Active): reinstate this suspended provider", provider), nil
		case ProviderStatusSuspended:
			return fmt.Sprintf("set_status(provider 0x%x, Suspended): SUSPEND this provider", provider), nil
		case ProviderStatusRemoved:
			return fmt.Sprintf("set_status(provider 0x%x, Removed): REMOVE this provider, which cannot be undone", provider), nil
		}
	}
	if proposal, ok := ParseAuthorityProposal(call); ok {
		return proposal.Describe(), nil
	}
	return "", fmt.Errorf("unrecognized call 0x%x", call)
}

// GovernanceCallProvider returns the provider a set_status call is about and
// the status it sets. ok is false for any other call.
func GovernanceCallProvider(call []byte) (provider [32]byte, status byte, ok bool) {
	if len(call) != 2+32+1 || call[0] != providerRegistryPalletIndex || call[1] != setStatusCallIndex {
		return provider, 0, false
	}
	copy(provider[:], call[2:34])
	return provider, call[34], true
}

// StatusChangeIsValid mirrors pallet-provider-registry's valid_transition, less
// Verified to Active, which only the provider itself can do. An executed
// proposal for any other change fails and is used up.
func StatusChangeIsValid(from, to byte) bool {
	switch to {
	case ProviderStatusVerified:
		return from == ProviderStatusRegistered
	case ProviderStatusSuspended:
		return from == ProviderStatusActive
	case ProviderStatusActive:
		return from == ProviderStatusSuspended
	case ProviderStatusRemoved:
		return from <= ProviderStatusSuspended
	}
	return false
}
