package tenantclient

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"golang.org/x/crypto/blake2b"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// pallet-storage (ADR-080): a tenant's proposal of what a node keeps for it.
const (
	proposeCommitmentCallIndex = 2
	withdrawProposalCallIndex  = 3
	endCommitmentCallIndex     = 7
	clearCommitmentCallIndex   = 8

	proposalsItemName   = "Proposals"
	commitmentsItemName = "Commitments"

	// A Proposal is the terms (sequence, root, leaves), two deposits and the
	// block it expires at.
	termsBytes    = 8 + 32 + 8
	proposalBytes = termsBytes + 8 + 8 + 4
	// Accepted terms carry their first window as well.
	acceptedTermsBytes = termsBytes + 8
)

// ErrCommitmentSequence reports that other terms took the sequence.
var ErrCommitmentSequence = errors.New("tenantclient: other terms were proposed for this node first")

// CommitmentTerms are the terms of what one node keeps for one tenant.
type CommitmentTerms struct {
	Sequence uint64
	Root     [32]byte
	Leaves   uint64
}

// CommitmentState is what the chain holds between this account and one node.
type CommitmentState struct {
	// Accepted are the newest accepted terms, in force or about to be.
	Accepted *CommitmentTerms
	// Ending says the accepted commitment has been ended.
	Ending bool
	// EndsAt is the first window an ended commitment is no longer in force
	// in: from then on it can be cleared.
	EndsAt uint64
	// Proposed are the terms waiting for the node.
	Proposed *CommitmentTerms
}

// NextSequence is the sequence the next proposal must carry.
func (s CommitmentState) NextSequence() uint64 {
	switch {
	case s.Accepted != nil:
		return s.Accepted.Sequence + 1
	case s.Proposed != nil:
		return s.Proposed.Sequence
	}
	return 1
}

// Replaced are the terms a proposal of root and leaves would put another list
// in the place of: those waiting for the node, or else those accepted and not
// ended. Nil if there is no other list.
func (s CommitmentState) Replaced(root [32]byte, leaves uint64) *CommitmentTerms {
	for _, stands := range []*CommitmentTerms{s.Proposed, s.accepted()} {
		if stands != nil && (stands.Root != root || stands.Leaves != leaves) {
			return stands
		}
	}
	return nil
}

func (s CommitmentState) accepted() *CommitmentTerms {
	if s.Ending {
		return nil
	}
	return s.Accepted
}

// shows reports whether s holds terms, proposed or already accepted. earlier is
// the proposal that was waiting when they were submitted, which the chain goes
// on showing until theirs takes its place.
func (s CommitmentState) shows(terms CommitmentTerms, earlier *CommitmentTerms) (bool, error) {
	switch {
	case s.Accepted != nil && *s.Accepted == terms:
		return true, nil
	case s.Accepted != nil && s.Accepted.Sequence >= terms.Sequence:
		return false, ErrCommitmentSequence
	case s.Proposed == nil || s.Proposed.Sequence < terms.Sequence:
		return false, nil
	case *s.Proposed == terms:
		return true, nil
	case earlier != nil && *s.Proposed == *earlier:
		return false, nil
	}
	return false, ErrCommitmentSequence
}

// EncodeProposeCommitmentCall encodes propose_commitment(node, sequence,
// root_hash, leaf_count).
func EncodeProposeCommitmentCall(node [32]byte, terms CommitmentTerms) []byte {
	call := []byte{StoragePalletIndex, proposeCommitmentCallIndex}
	call = append(call, node[:]...)
	call = binary.LittleEndian.AppendUint64(call, terms.Sequence)
	call = append(call, terms.Root[:]...)
	return binary.LittleEndian.AppendUint64(call, terms.Leaves)
}

// pairKey is the storage key of a map from a node, then a tenant.
func pairKey(item string, node, tenant [32]byte) string {
	digest, _ := blake2b.New(16, nil) // a fixed, valid size
	_, _ = digest.Write(tenant[:])
	return fmt.Sprintf("%s%x%x", blockchainbridge.MapStorageKey(storagePalletName, item, node[:]), digest.Sum(nil), tenant)
}

func decodeTerms(value []byte) *CommitmentTerms {
	return &CommitmentTerms{
		Sequence: binary.LittleEndian.Uint64(value),
		Root:     [32]byte(value[8:40]),
		Leaves:   binary.LittleEndian.Uint64(value[40:termsBytes]),
	}
}

// decodeAccepted reads the start of a Commitment: current, previous, ending.
func decodeAccepted(value []byte) (*CommitmentTerms, uint64, bool, error) {
	bad := fmt.Errorf("tenantclient: a commitment record of %d bytes does not decode", len(value))
	if len(value) < acceptedTermsBytes+1 || value[acceptedTermsBytes] > 1 {
		return nil, 0, false, bad
	}
	current := decodeTerms(value)
	ending := acceptedTermsBytes + 1 + int(value[acceptedTermsBytes])*acceptedTermsBytes
	if len(value) <= ending || value[ending] > 1 {
		return nil, 0, false, bad
	}
	if value[ending] == 0 {
		return current, 0, false, nil
	}
	if len(value) < ending+9 {
		return nil, 0, false, bad
	}
	return current, binary.LittleEndian.Uint64(value[ending+1:]), true, nil
}

// CommitmentState reads, at the finalized head, what stands between this
// account and node.
func (c *Client) CommitmentState(ctx context.Context, node [32]byte) (CommitmentState, error) {
	var state CommitmentState
	if err := c.EnsureVersion(ctx); err != nil {
		return state, err
	}
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return state, err
	}
	value, found, err := c.rpc.Storage(ctx, pairKey(commitmentsItemName, node, c.account), head)
	if err != nil {
		return state, err
	}
	if found {
		if state.Accepted, state.EndsAt, state.Ending, err = decodeAccepted(value); err != nil {
			return state, err
		}
	}
	value, found, err = c.rpc.Storage(ctx, pairKey(proposalsItemName, node, c.account), head)
	if err != nil {
		return state, err
	}
	if found {
		if len(value) != proposalBytes {
			return state, fmt.Errorf("tenantclient: a proposal record of %d bytes does not decode", len(value))
		}
		state.Proposed = decodeTerms(value)
	}
	return state, nil
}

// CommitmentHold is what a proposal holds from the account, at the chain's
// amounts: the commitment deposit and two span deposits.
func (c *Client) CommitmentHold(ctx context.Context) (uint64, error) {
	if err := c.EnsureVersion(ctx); err != nil {
		return 0, err
	}
	record, err := c.rpc.IntegerConstant(ctx, storagePalletName, "CommitmentDeposit")
	if err != nil {
		return 0, err
	}
	span, err := c.rpc.IntegerConstant(ctx, storagePalletName, "SpanDeposit")
	if err != nil {
		return 0, err
	}
	if span > (math.MaxUint64-record)/2 {
		return 0, errors.New("tenantclient: the chain's deposits do not add up")
	}
	return record + 2*span, nil
}

// ProposeCommitment signs and submits terms for node and waits for the
// finalized chain to show them, proposed or already accepted.
func (c *Client) ProposeCommitment(ctx context.Context, node [32]byte, terms CommitmentTerms, wait time.Duration) error {
	before, err := c.CommitmentState(ctx, node)
	if err != nil {
		return err
	}
	return c.submitAndWait(ctx, EncodeProposeCommitmentCall(node, terms), wait, func(ctx context.Context) (bool, error) {
		state, err := c.CommitmentState(ctx, node)
		if err != nil {
			return false, err
		}
		return state.shows(terms, before.Proposed)
	})
}

// WithdrawProposal takes back the terms waiting for node, with what they hold.
func (c *Client) WithdrawProposal(ctx context.Context, node [32]byte, wait time.Duration) error {
	call := append([]byte{StoragePalletIndex, withdrawProposalCallIndex}, node[:]...)
	return c.submitAndWait(ctx, call, wait, func(ctx context.Context) (bool, error) {
		state, err := c.CommitmentState(ctx, node)
		return err == nil && state.Proposed == nil, err
	})
}

// EndCommitment ends the commitment with node from the next window on.
func (c *Client) EndCommitment(ctx context.Context, node [32]byte, wait time.Duration) error {
	return c.submitAndWait(ctx, c.pairCall(endCommitmentCallIndex, node), wait, func(ctx context.Context) (bool, error) {
		state, err := c.CommitmentState(ctx, node)
		return err == nil && (state.Accepted == nil || state.Ending), err
	})
}

// ClearCommitment removes an ended commitment with node that is no longer in
// force, which returns its deposit.
func (c *Client) ClearCommitment(ctx context.Context, node [32]byte, wait time.Duration) error {
	return c.submitAndWait(ctx, c.pairCall(clearCommitmentCallIndex, node), wait, func(ctx context.Context) (bool, error) {
		state, err := c.CommitmentState(ctx, node)
		return err == nil && state.Accepted == nil, err
	})
}

// pairCall is a call that names a node and, as the tenant, this account.
func (c *Client) pairCall(index byte, node [32]byte) []byte {
	call := append([]byte{StoragePalletIndex, index}, node[:]...)
	return append(call, c.account[:]...)
}
