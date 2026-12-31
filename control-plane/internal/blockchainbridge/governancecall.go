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
// call, with this account, and checks what the chain recorded for it. The
// caller checks the window (ExecutableAt, ExpiresAt) against finalized state
// before signing; the chain refuses a call outside it.
func (r *Registrar) ExecuteGovernanceProposal(ctx context.Context, id uint32, call []byte, finalityStalled bool) (Included, error) {
	execution, err := r.ExecuteGovernanceProposalReport(ctx, id, call, finalityStalled)
	return execution.Included, err
}

// GovernanceExecution is what the chain recorded for one execution, read at the block that holds it.
type GovernanceExecution struct {
	Included Included
	// RecordFound is false when the ended-proposal record is no longer kept (the ring has moved on, or the runtime
	// is older). Then only the state of the call is known.
	RecordFound bool
	// Outcome is the recorded result when RecordFound is true.
	Outcome GovernanceOutcome
	// StateHolds is true when the call's effect is in the state at the block that holds the execution.
	StateHolds bool
}

// errCallFailed: the execution was included and its call returned an error.
var errCallFailed = errors.New("the executed call failed")

// errNotExecuted: the record of the included execution says something other than an execution.
var errNotExecuted = errors.New("the record does not show an execution")

// ExecuteGovernanceProposalReport is ExecuteGovernanceProposal, and says what the chain recorded: the result of the
// call from the ended-proposal record, and whether its state holds. A failure is an error that names the failure
// and says whether the state already holds.
func (r *Registrar) ExecuteGovernanceProposalReport(ctx context.Context, id uint32, call []byte, finalityStalled bool) (GovernanceExecution, error) {
	if _, err := DescribeGovernanceCall(call); err != nil {
		return GovernanceExecution{}, err
	}
	included, err := r.submitChecked(ctx, encodeGovernanceExecuteCall(id, executeWeightBound(call)), finalityStalled, r.holdsCall(id, call))
	if err != nil {
		return GovernanceExecution{}, err
	}
	// The proposal is consumed whatever its call did. The record of this execution, at the block that holds it, is
	// the chain's own account of the result; the state is read at the same block.
	holds, err := r.callTookEffect(ctx, call, included.at.hash)
	if err != nil {
		return GovernanceExecution{}, fmt.Errorf("block %d holds the execution, but its effect could not be read: %w", included.Block, err)
	}
	ended, found, err := r.endedProposalAt(ctx, id, included.at.hash)
	if err != nil {
		return GovernanceExecution{}, fmt.Errorf("block %d holds the execution, but its result could not be read: %w", included.Block, err)
	}
	execution := GovernanceExecution{Included: included, RecordFound: found, StateHolds: holds}
	if found {
		execution.Outcome = ended.Outcome
	}
	return execution, judgeExecution(execution, ended.Error, included.Block, id)
}

// judgeExecution turns what the chain recorded into the result of ExecuteGovernanceProposalReport. Only a
// recorded success is reported as executed; a record that is not kept is reported as the state the chain shows.
func judgeExecution(execution GovernanceExecution, callError string, block uint64, id uint32) error {
	switch {
	case execution.RecordFound && execution.Outcome == GovernanceFailed:
		return fmt.Errorf("%w: block %d holds the execution of proposal %d, and the call failed: %s; the chain state %s",
			errCallFailed, block, id, callError, holdsWord(execution.StateHolds))
	case execution.RecordFound && execution.Outcome != GovernanceExecuted:
		return fmt.Errorf("%w: block %d holds the execution of proposal %d, but the record says %s", errNotExecuted, block, id, execution.Outcome)
	case !execution.StateHolds:
		return fmt.Errorf("%w: block %d holds the execution and proposal %d is used up, but the chain does not show its effect (see the Governance.Executed event)", errEffectMissing, block, id)
	}
	return nil
}

func holdsWord(holds bool) string {
	if holds {
		return "already holds"
	}
	return "does not hold"
}

// endedProposalAt looks proposal id up in the ended-proposal record at blockHash. Both halves of the ring are
// searched by the proposal's own id, never by slot. found is false when the record is no longer kept.
func (r *Registrar) endedProposalAt(ctx context.Context, id uint32, blockHash string) (EndedGovernanceProposal, bool, error) {
	version, err := r.rpc.RuntimeVersionAt(ctx, blockHash)
	if err != nil {
		return EndedGovernanceProposal{}, false, err
	}
	if version.SpecVersion < GovernanceHistorySpec {
		return EndedGovernanceProposal{}, false, nil
	}
	var found EndedGovernanceProposal
	ok := false
	err = r.rpc.eachGovernanceEntry(ctx, "EndedProposals", 5, blockHash, func(key, value []byte) error {
		ended, err := decodeEndedGovernanceProposal(value, errorNamer(uint32(version.SpecVersion)))
		if err != nil {
			return fmt.Errorf("decode Governance.EndedProposals[%x]: %w", key, err)
		}
		if ended.ID == id {
			ended.Approved = key[0] == 1
			found, ok = ended, true
		}
		return nil
	})
	if err != nil {
		return EndedGovernanceProposal{}, false, err
	}
	return found, ok, nil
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
