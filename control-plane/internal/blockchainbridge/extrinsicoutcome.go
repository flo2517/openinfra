package blockchainbridge

import (
	"context"
	"fmt"

	"golang.org/x/crypto/blake2b"
)

// InclusionResult is what the chain did with one extrinsic, read from the finalized blocks.
type InclusionResult struct {
	// Included is true once a finalized block holds the extrinsic.
	Included bool
	// Block is the number of that block.
	Block uint64
	// FailureReason names why the extrinsic failed to dispatch, as the chain's events name it:
	// "Scheduling.NoEligibleProvider" for a pallet error, or the DispatchError variant such as
	// "BadOrigin". It is empty when the extrinsic dispatched.
	FailureReason string
}

// FinalizedInclusion scans the finalized blocks from fromBlock up to the finalized head for the
// extrinsic whose blake2-256 hash is hash. It returns Included false and no error when no finalized
// block holds it yet, and an error only when the node cannot be read.
func FinalizedInclusion(ctx context.Context, rpc *RPCClient, hash [32]byte, fromBlock uint64) (InclusionResult, error) {
	anchor, err := FinalizedEraAnchor(ctx, rpc)
	if err != nil {
		return InclusionResult{}, err
	}
	for number := fromBlock; number <= anchor.Number; number++ {
		blockHash, found, err := rpc.BlockHashAt(ctx, number)
		if err != nil {
			return InclusionResult{}, err
		}
		if !found {
			return InclusionResult{}, fmt.Errorf("block %d has no hash", number)
		}
		block, err := rpc.Block(ctx, blockHash)
		if err != nil {
			return InclusionResult{}, err
		}
		for index, encoded := range block.Extrinsics {
			raw, err := decodeHex(encoded)
			if err != nil {
				return InclusionResult{}, fmt.Errorf("decode block %d extrinsic: %w", number, err)
			}
			if blake2b.Sum256(raw) != hash {
				continue
			}
			outcome := InclusionResult{Included: true, Block: number}
			events, found, err := rpc.Storage(ctx, systemEventsStorageKey(), blockHash)
			if err != nil {
				return InclusionResult{}, err
			}
			if found {
				if failure := findDispatchFailure(events, uint32(index)); failure != nil {
					outcome.FailureReason = failure.reason()
				}
			}
			return outcome, nil
		}
	}
	return InclusionResult{}, nil
}

// reason names the failure the way InclusionResult.FailureReason does.
func (f *dispatchFailure) reason() string {
	if f.variant == dispatchErrorModule {
		return moduleErrorName(f.pallet, f.code)
	}
	if int(f.variant) < len(dispatchErrorNames) {
		return dispatchErrorNames[f.variant]
	}
	return fmt.Sprintf("dispatch error %d", f.variant)
}
