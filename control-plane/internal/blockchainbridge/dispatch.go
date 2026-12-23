package blockchainbridge

// What became of a submitted extrinsic. The bridge has no runtime metadata to
// decode the whole of System.Events, so it looks for the one record it needs.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// errEvicted reports a submission the pool accepted and no block included,
// while the account's nonce moved past it: another transaction of the same
// account took its place.
var errEvicted = errors.New("another transaction of the same account took its nonce, so this one was never included")

// governanceErrorNames are pallet_governance::Error's variants in order
// (pinned to the pallet source by a test).
var governanceErrorNames = []string{
	"NotActiveValidator", "BelowBootstrapFloor", "TooManyActiveProposals",
	"CallTooLarge", "UnknownProposal", "NotVoting", "VotingClosed",
	"AlreadyVoted", "TooManyVotes", "NotApproved", "TimelockActive",
	"ExecutionWindowClosed", "ThresholdNoLongerMet", "CallUndecodable",
	"WrongCallWeight", "NotExpired", "ProposalIdOverflow", "NotAdmitted",
	"AlreadyAdmitted", "Halted", "TooManyMembers", "StillActive",
}

// dispatchErrorNames are sp_runtime::DispatchError's variants in order.
var dispatchErrorNames = []string{
	"Other", "CannotLookup", "BadOrigin", "Module", "ConsumerRemaining",
	"NoProviders", "TooManyConsumers", "Token", "Arithmetic", "Transactional",
	"Exhausted", "Corruption", "Unavailable", "RootNotAllowed", "Trie",
}

// dispatchFailure is an extrinsic that was included and failed.
type dispatchFailure struct {
	block   uint64
	variant byte
	// pallet and code are set for a module error.
	pallet, code byte
}

func (f *dispatchFailure) Error() string {
	reason := fmt.Sprintf("dispatch error %d", f.variant)
	if int(f.variant) < len(dispatchErrorNames) {
		reason = dispatchErrorNames[f.variant]
	}
	if f.variant == dispatchErrorModule {
		reason = fmt.Sprintf("pallet %d error %d", f.pallet, f.code)
		if f.pallet == governancePalletIndex && int(f.code) < len(governanceErrorNames) {
			reason = "Governance." + governanceErrorNames[f.code]
		}
	}
	return fmt.Sprintf("included in block %d and failed: %s", f.block, reason)
}

const dispatchErrorModule = 3

func systemEventsStorageKey() string {
	key := append(twox128([]byte("System")), twox128([]byte("Events"))...)
	return "0x" + hex.EncodeToString(key)
}

// findDispatchFailure looks in the encoded System.Events of a block for the
// ExtrinsicFailed record of the extrinsic at index: Phase::ApplyExtrinsic(index)
// (0x00 and a u32) followed by System's pallet index 0, the event's variant 1
// and the DispatchError. It returns nil when there is none.
func findDispatchFailure(events []byte, index uint32) *dispatchFailure {
	pattern := binary.LittleEndian.AppendUint32([]byte{0}, index)
	pattern = append(pattern, 0, 1)
	at := bytes.Index(events, pattern)
	if at < 0 || len(events) <= at+len(pattern) {
		return nil
	}
	rest := events[at+len(pattern):]
	failure := &dispatchFailure{variant: rest[0]}
	if failure.variant == dispatchErrorModule {
		if len(rest) < 3 {
			return nil
		}
		failure.pallet, failure.code = rest[1], rest[2]
	}
	return failure
}

// dispatchFailureIn reads the block's events and reports how the extrinsic
// failed, or nil when it succeeded.
func (r *Registrar) dispatchFailureIn(ctx context.Context, included inclusionBlock) (*dispatchFailure, error) {
	events, found, err := r.rpc.Storage(ctx, systemEventsStorageKey(), included.hash)
	if err != nil || !found {
		return nil, err
	}
	failure := findDispatchFailure(events, included.index)
	if failure != nil {
		failure.block = included.number
	}
	return failure, nil
}
