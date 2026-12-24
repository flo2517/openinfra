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
// So such a call is reported only once recoveryConfirmations blocks stand on
// it, and it can be sent again.

const (
	// recoveryMinLag is how far finality must trail the best block before a
	// call may be anchored at a block that is not final. A healthy chain
	// trails by a few blocks.
	recoveryMinLag = 32
	// recoveryAnchorDepth keeps the anchor this far below the best block, so
	// that a short reorganisation does not drop the call. It leaves
	// mortalEraPeriod-recoveryAnchorDepth blocks to include it in.
	recoveryAnchorDepth = 8
	// recoveryConfirmations is how many blocks must follow the one holding a
	// call anchored this way before it is reported as applied.
	recoveryConfirmations = 6

	escrowSetPausedCallIndex = 5
)

// ErrFinalityNotStalled refuses to sign from a block that is not final while
// finality is keeping up.
var ErrFinalityNotStalled = errors.New("finality is not stalled")

// ErrFinalityStalled marks the failure of a call signed from the finalized head
// while finality trails far behind.
var ErrFinalityStalled = errors.New("finality is stalled")

// ErrNodeSyncing refuses to sign from the best block of a node that is still
// catching up: that block may be far from the head of the chain.
var ErrNodeSyncing = errors.New("the node is syncing")

// ErrResumeNeedsFinality refuses lifting the pause while finality is stalled.
// Recovery does not need it: it is the last step, once finality is back.
var ErrResumeNeedsFinality = errors.New("the pause is lifted once finality is back, not with a call signed from a block that is not final")

// ErrCallDropped reports a call that did not stay on the best chain.
var ErrCallDropped = errors.New("the call did not stay on the chain: send it again")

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
	health, err := rpc.Health(ctx)
	if err != nil {
		return EraAnchor{}, err
	}
	if health.IsSyncing {
		return EraAnchor{}, fmt.Errorf("%w: wait until it has caught up, or use another node", ErrNodeSyncing)
	}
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

// Included is the block a call of this file landed in.
type Included struct {
	Block uint64
	// Final is false when the block was not finalized when it was read, as
	// is always so while finality is stalled.
	Final bool

	at inclusionBlock
	// head is the block the inclusion was last checked from.
	head string
}

// SetEscrowPaused sends sudo(Escrow.set_paused) and waits until the chain shows
// the new value. The signer must hold the sudo key. See submitIncluded for
// finalityStalled, with which only pausing is allowed. Sending the pause again
// is harmless.
func (r *Registrar) SetEscrowPaused(ctx context.Context, paused, finalityStalled bool) (Included, error) {
	if finalityStalled && !paused {
		return Included{}, ErrResumeNeedsFinality
	}
	value := byte(0)
	if paused {
		value = 1
	}
	call := []byte{sudoPalletIndex, sudoCallIndex, escrowPalletIndex, escrowSetPausedCallIndex, value}
	included, err := r.submitIncluded(ctx, call, finalityStalled)
	if err != nil {
		return Included{}, err
	}
	// A call that sudo dispatched and that failed leaves the extrinsic
	// successful, so the stored value is what counts.
	// Read at the newest block the call was checked against, not only at the one
	// holding it: what counts is what the chain holds now.
	stored, found, err := r.rpc.Storage(ctx, escrowPausedStorageKey(), included.head)
	if err != nil {
		return Included{}, err
	}
	got := found && len(stored) == 1 && stored[0] == 1
	if got != paused {
		return Included{}, fmt.Errorf("block %d holds the call but the escrow pause reads %t: is the signer the sudo key?", included.Block, got)
	}
	return included, nil
}

// submitIncluded is submitChecked with nothing to check.
func (r *Registrar) submitIncluded(ctx context.Context, call []byte, finalityStalled bool) (Included, error) {
	return r.submitChecked(ctx, call, finalityStalled, nil)
}

// submitChecked signs call with this account, submits it once and waits until
// a block holds it, then reports a failed dispatch as an error. The nonce
// counts the pool, since other processes may sign with the same key.
//
// With finalityStalled false the call is anchored at the finalized head, like
// every other call of the bridge, and searched for in finalized blocks. With
// true it is anchored at a recent best block and searched for on the best
// chain.
//
// check, when set, reads what the call refers to at the block the call is
// signed from, and can refuse to sign. The call is valid only on chains holding
// that block, so what check saw there is so on every one of them.
func (r *Registrar) submitChecked(ctx context.Context, call []byte, finalityStalled bool, check func(context.Context, EraAnchor) error) (Included, error) {
	if err := r.lock(ctx); err != nil {
		return Included{}, err
	}
	defer r.mu.Unlock()

	version, genesis, err := r.signingChain(ctx)
	if err != nil {
		return Included{}, err
	}
	var anchor EraAnchor
	if finalityStalled {
		anchor, err = unfinalizedAnchor(ctx, r.rpc)
	} else {
		anchor, err = r.finalizedEraAnchor(ctx)
	}
	if err != nil {
		return Included{}, err
	}
	if check != nil {
		if err := check(ctx, anchor); err != nil {
			return Included{}, err
		}
	}
	nonce, err := r.pendingAccountNonce(ctx)
	if err != nil {
		return Included{}, err
	}
	extrinsic, hash, err := r.signCall(call, nonce, 0, version, genesis, anchor)
	if err != nil {
		return Included{}, err
	}
	submitted, err := r.rpc.SubmitExtrinsic(ctx, "0x"+hex.EncodeToString(extrinsic))
	if err != nil {
		if !finalityStalled {
			err = r.explainStall(ctx, err)
		}
		return Included{}, err
	}
	if submitted != "0x"+hex.EncodeToString(hash[:]) {
		return Included{}, errors.New("Substrate returned an unexpected extrinsic hash")
	}

	next := anchor.Number + 1
	ticker := time.NewTicker(r.pollInterval)
	defer ticker.Stop()
	var included *inclusionBlock
	for {
		lag, err := ReadFinalityLag(ctx, r.rpc)
		if err == nil && included == nil {
			upTo := lag.Finalized
			if finalityStalled {
				upTo = lag.Best
			}
			included, err = r.findIncluded(ctx, &next, upTo, hash)
		}
		var head string
		if err == nil && included != nil {
			// A finalized block stays. Any other can be replaced until enough
			// blocks stand on it, and possibly after.
			switch {
			case !finalityStalled || included.number <= lag.Finalized:
				head = included.hash
			case lag.Best >= included.number+recoveryConfirmations:
				head, err = r.canonicalHead(ctx, *included, lag.Best)
				if err == nil && head == "" {
					// Replaced: the pool holds the call again, or nothing does.
					included, next = nil, anchor.Number+1
				}
			}
		}
		// A read cut short by ctx is the timeout below, not a failure of its own.
		if err != nil && ctx.Err() == nil {
			return Included{}, err
		}
		if err == nil && head != "" {
			failure, err := r.dispatchFailureIn(ctx, *included)
			if err != nil {
				return Included{}, err
			}
			if failure != nil {
				return Included{}, fmt.Errorf("the call failed: %w", failure)
			}
			return Included{Block: included.number, Final: included.number <= lag.Finalized, at: *included, head: head}, nil
		}
		select {
		case <-ctx.Done():
			if finalityStalled {
				return Included{}, fmt.Errorf("%w (%w)", ErrCallDropped, ctx.Err())
			}
			err := fmt.Errorf("the call was submitted but not seen in a block: %w", ctx.Err())
			return Included{}, r.explainStall(context.WithoutCancel(ctx), err)
		case <-ticker.C:
		}
	}
}

// canonicalHead returns the hash of block best when the best chain still holds
// included, and "" when that block was replaced.
func (r *Registrar) canonicalHead(ctx context.Context, included inclusionBlock, best uint64) (string, error) {
	head, found, err := r.rpc.BlockHashAt(ctx, best)
	if err != nil || !found {
		return "", err
	}
	// Read after the head, so that a replacement in between is seen.
	hash, found, err := r.rpc.BlockHashAt(ctx, included.number)
	if err != nil || !found || hash != included.hash {
		return "", err
	}
	return head, nil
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

func escrowPausedStorageKey() string {
	key := append(twox128([]byte("Escrow")), twox128([]byte("EscrowPaused"))...)
	return "0x" + hex.EncodeToString(key)
}
