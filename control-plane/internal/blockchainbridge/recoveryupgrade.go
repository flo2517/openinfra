package blockchainbridge

import (
	"bytes"
	"context"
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

// ProposeUpgrade proposes System.authorize_upgrade(codeHash) and returns the
// proposal's id. The signer must be an active validator.
func (r *Registrar) ProposeUpgrade(ctx context.Context, codeHash [32]byte, finalityStalled bool) (uint32, Included, error) {
	inner := encodeAuthorizeUpgradeCall(codeHash)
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
		if found && proposal.Proposer == r.account && bytes.Equal(proposal.Call, inner) {
			return id, included, nil
		}
	}
	return 0, Included{}, fmt.Errorf("block %d holds the call but no new proposal of this account", included.Block)
}

// ProposesUpgrade reports whether p authorizes exactly this code.
func ProposesUpgrade(p GovernanceProposal, code []byte) bool {
	return bytes.Equal(p.Call, encodeAuthorizeUpgradeCall(UpgradeCodeHash(code)))
}

// ReadProposalNow reads a proposal from the finalized head, or from the best
// block when finalityStalled.
func ReadProposalNow(ctx context.Context, rpc *RPCClient, id uint32, finalityStalled bool) (GovernanceProposal, bool, error) {
	var head string
	var err error
	if finalityStalled {
		var lag FinalityLag
		if lag, err = ReadFinalityLag(ctx, rpc); err == nil {
			var found bool
			if head, found, err = rpc.BlockHashAt(ctx, lag.Best); err == nil && !found {
				err = fmt.Errorf("block %d has no hash", lag.Best)
			}
		}
	} else {
		head, err = rpc.FinalizedHead(ctx)
	}
	if err != nil {
		return GovernanceProposal{}, false, err
	}
	return ReadGovernanceProposal(ctx, rpc, head, id)
}

// VoteProposal votes on a proposal. The returned proposal is the one the
// including block holds.
func (r *Registrar) VoteProposal(ctx context.Context, id uint32, approve, finalityStalled bool) (GovernanceProposal, Included, error) {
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

// ExecuteUpgradeProposal executes an approved upgrade proposal and returns the
// code hash the chain then authorizes.
func (r *Registrar) ExecuteUpgradeProposal(ctx context.Context, id uint32, finalityStalled bool) ([32]byte, Included, error) {
	var none [32]byte
	included, err := r.submitIncluded(ctx, encodeGovernanceExecuteCall(id, DefaultExecuteWeightBound), finalityStalled)
	if err != nil {
		return none, Included{}, err
	}
	// The proposal is consumed whatever its call did, so the authorization in
	// storage is what counts.
	authorized, found, err := r.authorizedUpgradeAt(ctx, included.at.hash)
	if err != nil {
		return none, Included{}, err
	}
	if !found {
		return none, Included{}, fmt.Errorf("block %d holds the execution but no upgrade is authorized: see the Governance.Executed event", included.Block)
	}
	return authorized, included, nil
}

// ApplyUpgrade sends the authorized runtime code. Any funded account can.
func (r *Registrar) ApplyUpgrade(ctx context.Context, code []byte, finalityStalled bool) (Included, error) {
	if len(code) == 0 {
		return Included{}, errors.New("the runtime code is empty")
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

// authorizedUpgradeAt reads System.AuthorizedUpgrade: the code hash followed by
// one byte.
func (r *Registrar) authorizedUpgradeAt(ctx context.Context, blockHash string) ([32]byte, bool, error) {
	var hash [32]byte
	key := append(twox128([]byte("System")), twox128([]byte("AuthorizedUpgrade"))...)
	value, found, err := r.rpc.Storage(ctx, "0x"+hex.EncodeToString(key), blockHash)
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
