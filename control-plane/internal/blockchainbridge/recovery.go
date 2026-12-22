package blockchainbridge

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Recovery from a chain that stopped finalizing.
//
// The bridge anchors every mortal era at the finalized head, and the runtime
// accepts an era for mortalEraPeriod blocks from its anchor. When finality
// stops and block production goes on, everything signed this way is refused
// from mortalEraPeriod blocks into the stall, the emergency pause included.
// The calls here can anchor at a recent best block instead, and only when the
// operator asks for it.
//
// The risk that choice carries: a call anchored at a block that is not final
// is valid only on a chain holding that block. If the block is reorganised
// away the call is dropped, and a call seen in a best block can still leave it.

const (
	// recoveryMinLag is how far finality must trail the best block before a
	// call may be anchored at a block that is not final. A healthy chain
	// trails by a few blocks.
	recoveryMinLag = 32
	// recoveryAnchorDepth keeps the anchor this far below the best block, so
	// that a short reorganisation does not drop the call. It leaves
	// mortalEraPeriod-recoveryAnchorDepth blocks to include it in.
	recoveryAnchorDepth = 8

	escrowSetPausedCallIndex = 5
)

// ErrFinalityNotStalled refuses to sign from a block that is not final while
// finality is keeping up.
var ErrFinalityNotStalled = errors.New("finality is not stalled")

// ErrFinalityStalled marks the failure of a call signed from the finalized head
// while finality trails far behind.
var ErrFinalityStalled = errors.New("finality is stalled")

// FinalityLag is the distance between the best block and the finalized one.
type FinalityLag struct {
	Best, Finalized uint64
}

// Blocks is how many blocks are waiting to be finalized.
func (l FinalityLag) Blocks() uint64 {
	if l.Best < l.Finalized {
		return 0
	}
	return l.Best - l.Finalized
}

// ReadFinalityLag reads the best and finalized block numbers.
func ReadFinalityLag(ctx context.Context, rpc *RPCClient) (FinalityLag, error) {
	finalized, err := FinalizedEraAnchor(ctx, rpc)
	if err != nil {
		return FinalityLag{}, err
	}
	header, err := rpc.LatestHeader(ctx)
	if err != nil {
		return FinalityLag{}, err
	}
	best, err := header.BlockNumber()
	if err != nil {
		return FinalityLag{}, err
	}
	return FinalityLag{Best: best, Finalized: finalized.Number}, nil
}

// unfinalizedAnchor returns the era anchor used while finality is stalled, or
// ErrFinalityNotStalled.
func unfinalizedAnchor(ctx context.Context, rpc *RPCClient) (EraAnchor, error) {
	lag, err := ReadFinalityLag(ctx, rpc)
	if err != nil {
		return EraAnchor{}, err
	}
	if lag.Blocks() < recoveryMinLag {
		return EraAnchor{}, fmt.Errorf("%w: the finalized head is %d blocks behind the best block, and signing from a block that is not final needs at least %d", ErrFinalityNotStalled, lag.Blocks(), recoveryMinLag)
	}
	number := lag.Best - recoveryAnchorDepth
	value, found, err := rpc.BlockHashAt(ctx, number)
	if err != nil {
		return EraAnchor{}, err
	}
	if !found {
		return EraAnchor{}, fmt.Errorf("block %d has no hash", number)
	}
	hash, err := fixedHash(value)
	if err != nil {
		return EraAnchor{}, err
	}
	return EraAnchor{Number: number, Hash: hash}, nil
}

// EscrowPause reports where a pause or resume call landed.
type EscrowPause struct {
	Block uint64
	// Final is false when the block was not finalized when it was read, as
	// is always so while finality is stalled.
	Final bool
}

// SetEscrowPaused sends sudo(Escrow.set_paused) and waits until a block shows
// the new value. The signer must hold the sudo key.
//
// With finalityStalled false the call is anchored at the finalized head, like
// every other call of the bridge, and the result is read from finalized
// blocks. With true it is anchored at a recent best block, the nonce counts the
// pool, and the result is read from the best chain.
func (r *Registrar) SetEscrowPaused(ctx context.Context, paused, finalityStalled bool) (EscrowPause, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	version, genesis, err := r.signingChain(ctx)
	if err != nil {
		return EscrowPause{}, err
	}
	var anchor EraAnchor
	var nonce uint64
	if finalityStalled {
		if anchor, err = unfinalizedAnchor(ctx, r.rpc); err != nil {
			return EscrowPause{}, err
		}
		nonce, err = r.pendingAccountNonce(ctx)
	} else {
		if anchor, err = r.finalizedEraAnchor(ctx); err != nil {
			return EscrowPause{}, err
		}
		nonce, err = r.finalizedAccountNonce(ctx)
	}
	if err != nil {
		return EscrowPause{}, err
	}
	value := byte(0)
	if paused {
		value = 1
	}
	call := []byte{sudoPalletIndex, sudoCallIndex, escrowPalletIndex, escrowSetPausedCallIndex, value}
	extrinsic, hash, err := r.signCall(call, nonce, 0, version, genesis, anchor)
	if err != nil {
		return EscrowPause{}, err
	}
	submitted, err := r.rpc.SubmitExtrinsic(ctx, "0x"+hex.EncodeToString(extrinsic))
	if err != nil {
		if !finalityStalled {
			err = r.explainStall(ctx, err)
		}
		return EscrowPause{}, err
	}
	if submitted != "0x"+hex.EncodeToString(hash[:]) {
		return EscrowPause{}, errors.New("Substrate returned an unexpected extrinsic hash")
	}

	next := anchor.Number + 1
	ticker := time.NewTicker(r.pollInterval)
	defer ticker.Stop()
	for {
		lag, err := ReadFinalityLag(ctx, r.rpc)
		var included *inclusionBlock
		if err == nil {
			upTo := lag.Finalized
			if finalityStalled {
				upTo = lag.Best
			}
			included, err = r.findIncluded(ctx, &next, upTo, hash)
		}
		// A read cut short by ctx is the timeout below, not a failure of its own.
		if err != nil && ctx.Err() == nil {
			return EscrowPause{}, err
		}
		if included != nil {
			if err := r.checkEscrowPause(ctx, *included, paused); err != nil {
				return EscrowPause{}, err
			}
			return EscrowPause{Block: included.number, Final: included.number <= lag.Finalized}, nil
		}
		select {
		case <-ctx.Done():
			err := fmt.Errorf("the call was submitted but not seen in a block: %w", ctx.Err())
			if !finalityStalled {
				err = r.explainStall(context.WithoutCancel(ctx), err)
			}
			return EscrowPause{}, err
		case <-ticker.C:
		}
	}
}

// explainStall adds ErrFinalityStalled to the failure of a call signed from the
// finalized head when finality is far behind.
func (r *Registrar) explainStall(ctx context.Context, err error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	lag, lagErr := ReadFinalityLag(ctx, r.rpc)
	if lagErr != nil || lag.Blocks() < recoveryMinLag {
		return err
	}
	return fmt.Errorf("%w (the finalized head is %d blocks behind the best block): %w", ErrFinalityStalled, lag.Blocks(), err)
}

// checkEscrowPause reports whether the included call did what it asked. A call
// that sudo dispatched and that failed leaves the extrinsic successful, so the
// stored value is what counts.
func (r *Registrar) checkEscrowPause(ctx context.Context, included inclusionBlock, paused bool) error {
	failure, err := r.dispatchFailureIn(ctx, included)
	if err != nil {
		return err
	}
	if failure != nil {
		return fmt.Errorf("sudo(Escrow.set_paused) failed: %w", failure)
	}
	value, found, err := r.rpc.Storage(ctx, escrowPausedStorageKey(), included.hash)
	if err != nil {
		return err
	}
	got := found && len(value) == 1 && value[0] == 1
	if got != paused {
		return fmt.Errorf("block %d holds the call but the escrow pause is still %t: is the signer the sudo key?", included.number, got)
	}
	return nil
}

func escrowPausedStorageKey() string {
	key := append(twox128([]byte("Escrow")), twox128([]byte("EscrowPaused"))...)
	return "0x" + hex.EncodeToString(key)
}
