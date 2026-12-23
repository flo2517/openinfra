package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/blake2b"
)

// The governance steps of a runtime upgrade (ADR-049), one signer per call, so
// that each validator runs its own. A chain that stopped finalizing is
// repaired by such an upgrade, so every step takes finalityStalled
// (submitIncluded).

const (
	systemPalletIndex              = 0
	systemAuthorizeUpgradeIndex    = 9
	systemApplyAuthorizedCodeIndex = 11
)

// UpgradeCodeHash is the hash System.authorize_upgrade takes for code.
func UpgradeCodeHash(code []byte) [32]byte { return blake2b.Sum256(code) }

func encodeAuthorizeUpgradeCall(codeHash [32]byte) []byte {
	return append([]byte{systemPalletIndex, systemAuthorizeUpgradeIndex}, codeHash[:]...)
}

func encodeApplyAuthorizedUpgradeCall(code []byte) []byte {
	call := []byte{systemPalletIndex, systemApplyAuthorizedCodeIndex}
	call = append(call, compactUint(uint64(len(code)))...)
	return append(call, code...)
}

// ErrAlreadyProposed refuses a second proposal of a code that has one.
var ErrAlreadyProposed = errors.New("this code is already proposed")

// ProposeUpgrade proposes System.authorize_upgrade(codeHash) and returns the
// proposal's id. The signer must be an active validator. Unless again is set,
// it refuses a code that a proposal already authorizes.
func (r *Registrar) ProposeUpgrade(ctx context.Context, codeHash [32]byte, finalityStalled, again bool) (uint32, Included, error) {
	inner := encodeAuthorizeUpgradeCall(codeHash)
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
		if found && proposal.Proposer == r.Account() && bytes.Equal(proposal.Call, inner) {
			return id, included, nil
		}
	}
	return 0, Included{}, fmt.Errorf("block %d holds the call but no new proposal of this account", included.Block)
}

// findProposalOf returns a proposal of call held by the best block, leaving out
// those whose execution window is over.
func (r *Registrar) findProposalOf(ctx context.Context, call []byte) (uint32, bool, error) {
	header, err := r.rpc.LatestHeader(ctx)
	if err != nil {
		return 0, false, err
	}
	best, err := header.BlockNumber()
	if err != nil {
		return 0, false, err
	}
	head, found, err := r.rpc.BlockHashAt(ctx, best)
	if err != nil || !found {
		return 0, false, fmt.Errorf("read the best block %d: %w", best, err)
	}
	prefix := "0x" + hex.EncodeToString(append(twox128([]byte("Governance")), twox128([]byte("Proposals"))...))
	start := ""
	for {
		keys, err := r.rpc.stateGetKeysPaged(ctx, prefix, maxProposalKeysPerPage, start, head)
		if err != nil {
			return 0, false, err
		}
		for _, key := range keys {
			// The key ends with the id, as Blake2_128Concat keeps it.
			raw, err := decodeHex(key)
			if err != nil || len(raw) < 4 {
				return 0, false, fmt.Errorf("unexpected Governance.Proposals key %q", key)
			}
			id := binary.LittleEndian.Uint32(raw[len(raw)-4:])
			proposal, found, err := ReadGovernanceProposal(ctx, r.rpc, head, id)
			if err != nil {
				return 0, false, err
			}
			over := proposal.Approved && best >= uint64(proposal.ExpiresAt)
			if found && !over && bytes.Equal(proposal.Call, call) {
				return id, true, nil
			}
		}
		if len(keys) < maxProposalKeysPerPage {
			return 0, false, nil
		}
		start = keys[len(keys)-1]
	}
}

const maxProposalKeysPerPage = 64

// ProposesUpgrade reports whether p authorizes exactly this code.
func ProposesUpgrade(p GovernanceProposal, code []byte) bool {
	return bytes.Equal(p.Call, encodeAuthorizeUpgradeCall(UpgradeCodeHash(code)))
}

// ErrProposalNotHeld refuses to sign for a proposal that the block the call is
// signed from does not hold.
var ErrProposalNotHeld = errors.New("no such proposal in the block the call is signed from")

// ErrOtherProposal refuses to sign for a proposal that authorizes something
// else than the given code.
var ErrOtherProposal = errors.New("the proposal does not authorize this code")

// holdsProposal is the check of a call that names a proposal by its number.
// Numbers are given in order, so two forks can give the same one to different
// proposals: the proposal is read at the block the call is signed from, never
// at a later one. With code, it must authorize exactly that code.
func (r *Registrar) holdsProposal(id uint32, code []byte) func(context.Context, EraAnchor) error {
	return func(ctx context.Context, anchor EraAnchor) error {
		proposal, found, err := ReadGovernanceProposal(ctx, r.rpc, "0x"+hex.EncodeToString(anchor.Hash[:]), id)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: proposal %d is not in block %d (a new proposal can be named once %d blocks follow it)", ErrProposalNotHeld, id, anchor.Number, recoveryAnchorDepth)
		}
		if code != nil && !ProposesUpgrade(proposal, code) {
			return fmt.Errorf("%w: proposal %d in block %d", ErrOtherProposal, id, anchor.Number)
		}
		return nil
	}
}

// VoteProposal votes on a proposal. An approval needs the runtime code, and is
// signed only if the proposal authorizes it; a rejection takes nil. The
// returned proposal is the one the including block holds.
func (r *Registrar) VoteProposal(ctx context.Context, id uint32, approve bool, code []byte, finalityStalled bool) (GovernanceProposal, Included, error) {
	if approve && len(code) == 0 {
		return GovernanceProposal{}, Included{}, errors.New("an approval needs the runtime code")
	}
	included, err := r.submitChecked(ctx, encodeGovernanceVoteCall(id, approve), finalityStalled, r.holdsProposal(id, code))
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

// ExecuteUpgradeProposal executes an approved proposal authorizing code, and
// checks that the chain then authorizes that code.
func (r *Registrar) ExecuteUpgradeProposal(ctx context.Context, id uint32, code []byte, finalityStalled bool) (Included, error) {
	if len(code) == 0 {
		return Included{}, errors.New("the runtime code is empty")
	}
	included, err := r.submitChecked(ctx, encodeGovernanceExecuteCall(id, DefaultExecuteWeightBound), finalityStalled, r.holdsProposal(id, code))
	if err != nil {
		return Included{}, err
	}
	// The proposal is consumed whatever its call did, so the authorization in
	// storage is what counts.
	authorized, found, err := r.authorizedUpgradeAt(ctx, included.at.hash)
	if err != nil {
		return Included{}, err
	}
	if !found {
		return Included{}, fmt.Errorf("block %d holds the execution but no upgrade is authorized: see the Governance.Executed event", included.Block)
	}
	if authorized != UpgradeCodeHash(code) {
		return Included{}, fmt.Errorf("block %d holds the execution but the chain authorizes code 0x%x, not this file's", included.Block, authorized)
	}
	return included, nil
}

// ApplyUpgrade sends the authorized runtime code. Any funded account can.
func (r *Registrar) ApplyUpgrade(ctx context.Context, code []byte, finalityStalled bool) (Included, error) {
	if len(code) == 0 {
		return Included{}, errors.New("the runtime code is empty")
	}
	// act_as carries Normal calls only, and apply_authorized_upgrade is
	// Operational. Any signer may send it.
	if r.actsFor != nil {
		return Included{}, errors.New("a rotated key cannot send apply-upgrade: send it with any other funded key")
	}
	at, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return Included{}, err
	}
	if finalityStalled {
		lag, err := ReadFinalityLag(ctx, r.rpc)
		if err != nil {
			return Included{}, err
		}
		var found bool
		if at, found, err = r.rpc.BlockHashAt(ctx, lag.Best); err != nil || !found {
			return Included{}, fmt.Errorf("read the best block %d: %w", lag.Best, err)
		}
	}
	authorized, found, err := r.authorizedUpgradeAt(ctx, at)
	if err != nil {
		return Included{}, err
	}
	// Refused here so that a wrong file does not cost a block's worth of fees.
	if !found || authorized != UpgradeCodeHash(code) {
		return Included{}, fmt.Errorf("the chain does not authorize this code (hash %x)", UpgradeCodeHash(code))
	}
	included, err := r.submitIncluded(ctx, encodeApplyAuthorizedUpgradeCall(code), finalityStalled)
	if err != nil {
		return Included{}, err
	}
	stored, found, err := r.rpc.StorageHash(ctx, runtimeCodeStorageKey, included.head)
	if err != nil {
		return Included{}, err
	}
	if !found || stored != UpgradeCodeHash(code) {
		return Included{}, fmt.Errorf("block %d holds the call but the runtime code did not change", included.Block)
	}
	return included, nil
}

// runtimeCodeStorageKey is the well-known key ":code".
const runtimeCodeStorageKey = "0x3a636f6465"

func authorizedUpgradeKey() string {
	key := append(twox128([]byte("System")), twox128([]byte("AuthorizedUpgrade"))...)
	return "0x" + hex.EncodeToString(key)
}

// authorizedUpgradeAt reads System.AuthorizedUpgrade: the code hash followed by
// one byte.
func (r *Registrar) authorizedUpgradeAt(ctx context.Context, blockHash string) ([32]byte, bool, error) {
	var hash [32]byte
	value, found, err := r.rpc.Storage(ctx, authorizedUpgradeKey(), blockHash)
	if err != nil || !found {
		return hash, false, err
	}
	if len(value) != 33 {
		return hash, false, fmt.Errorf("System.AuthorizedUpgrade is %d bytes, want 33", len(value))
	}
	copy(hash[:], value)
	return hash, true, nil
}

// GovernanceVoteCounts returns how many votes approve and how many reject.
func GovernanceVoteCounts(p GovernanceProposal) (approve, reject int) {
	for _, vote := range p.Votes {
		if vote.Approve {
			approve++
		} else {
			reject++
		}
	}
	return approve, reject
}
