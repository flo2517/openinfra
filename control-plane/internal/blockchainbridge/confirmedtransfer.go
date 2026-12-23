package blockchainbridge

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/blake2b"
)

// ErrTransferNotSent means a transfer certainly did not happen and will not:
// either nothing reached the node, or the node answered with a rejection.
// Any other error from TransferConfirmed leaves the outcome unknown, because
// the transfer may still be in the pool or already in a block.
var ErrTransferNotSent = errors.New("transfer was not sent")

// TransferConfirmed moves amount from this Registrar's own account to dest,
// like FundAccount, and returns nil only once the transfer is in a finalized
// block and dest's free balance rose by at least amount in that block.
//
// It submits once, with no tip, so it never replaces an extrinsic that is
// already in the pool. It holds the registrar lock until it returns, so the
// next call reads a nonce that already counts this transfer. The caller must
// bound ctx.
func (r *Registrar) TransferConfirmed(ctx context.Context, dest [32]byte, amount uint64) error {
	if err := r.lock(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrTransferNotSent, err)
	}
	defer r.mu.Unlock()

	extrinsic, hash, anchor, err := r.signTransfer(ctx, dest, amount)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTransferNotSent, err)
	}
	submitted, err := r.rpc.SubmitExtrinsic(ctx, "0x"+hex.EncodeToString(extrinsic))
	if err != nil {
		if isSubmitRejection(err) {
			return fmt.Errorf("%w: %w", ErrTransferNotSent, err)
		}
		return fmt.Errorf("submit transfer: %w", err)
	}
	if submitted != "0x"+hex.EncodeToString(hash[:]) {
		return errors.New("Substrate returned an unexpected extrinsic hash")
	}
	return r.confirmTransfer(ctx, dest, amount, hash, anchor.Number)
}

func (r *Registrar) signTransfer(ctx context.Context, dest [32]byte, amount uint64) ([]byte, [32]byte, EraAnchor, error) {
	var none [32]byte
	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return nil, none, EraAnchor{}, err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return nil, none, EraAnchor{}, fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}
	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return nil, none, EraAnchor{}, err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return nil, none, EraAnchor{}, err
	}
	nonce, err := r.finalizedAccountNonce(ctx)
	if err != nil {
		return nil, none, EraAnchor{}, err
	}
	anchor, err := r.finalizedEraAnchor(ctx)
	if err != nil {
		return nil, none, EraAnchor{}, err
	}
	extrinsic, hash, err := r.signCall(encodeTransferAllowDeathCall(dest, amount), nonce, 0, version, genesis, anchor)
	if err != nil {
		return nil, none, EraAnchor{}, err
	}
	return extrinsic, hash, anchor, nil
}

// isSubmitRejection reports whether err is an answer from the node saying it
// did not take the extrinsic. 1013 ("already imported") is left out on
// purpose: there the pool does hold it.
func isSubmitRejection(err error) bool {
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) {
		return false
	}
	switch rpcErr.Code {
	case 1001, 1002, // bad format, verification error
		1010, 1011, 1012, 1014, 1016, // invalid, unknown, banned, priority, dropped
		-32700, -32600, -32601, -32602: // JSON-RPC request errors
		return true
	}
	return false
}

// confirmTransfer waits for hash to appear in a finalized block after the era
// anchor, then checks that the destination was credited there. Read errors
// are retried until ctx ends.
func (r *Registrar) confirmTransfer(ctx context.Context, dest [32]byte, amount uint64, hash [32]byte, anchor uint64) error {
	next := anchor + 1
	ticker := time.NewTicker(r.pollInterval)
	defer ticker.Stop()
	var lastErr error
	for {
		inclusion, err := r.findFinalized(ctx, &next, hash)
		if err == nil && inclusion != nil {
			var credited bool
			credited, err = r.creditedIn(ctx, dest, amount, inclusion.parentHash, inclusion.hash)
			if err == nil {
				if !credited {
					return fmt.Errorf("transfer was included in block %d but the destination was not credited", next)
				}
				return nil
			}
		}
		if err != nil {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("transfer not confirmed: %w", errors.Join(ctx.Err(), lastErr))
		case <-ticker.C:
		}
	}
}

type inclusionBlock struct {
	hash, parentHash string
	number           uint64
	// index is the extrinsic's position in the block, which is how
	// System.Events names it.
	index uint32
}

// findFinalized scans finalized blocks from *next for the extrinsic with
// hash, advancing *next past each block that does not hold it. It returns nil
// when the extrinsic is not finalized yet.
func (r *Registrar) findFinalized(ctx context.Context, next *uint64, hash [32]byte) (*inclusionBlock, error) {
	finalized, err := r.finalizedEraAnchor(ctx)
	if err != nil {
		return nil, err
	}
	return r.findIncluded(ctx, next, finalized.Number, hash)
}

// findIncluded is findFinalized up to block upTo of the node's best chain.
func (r *Registrar) findIncluded(ctx context.Context, next *uint64, upTo uint64, hash [32]byte) (*inclusionBlock, error) {
	for ; *next <= upTo; *next++ {
		blockHash, found, err := r.rpc.BlockHashAt(ctx, *next)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("block %d has no hash", *next)
		}
		block, err := r.rpc.Block(ctx, blockHash)
		if err != nil {
			return nil, err
		}
		for index, encoded := range block.Extrinsics {
			raw, err := decodeHex(encoded)
			if err != nil {
				return nil, fmt.Errorf("decode block %d extrinsic: %w", *next, err)
			}
			if blake2b.Sum256(raw) == hash {
				return &inclusionBlock{hash: blockHash, parentHash: block.Header.ParentHash, number: *next, index: uint32(index)}, nil
			}
		}
	}
	return nil, nil
}

// creditedIn compares dest's free balance before and after one block. An
// included extrinsic can still fail to dispatch, so inclusion alone does not
// show that the funds moved.
func (r *Registrar) creditedIn(ctx context.Context, dest [32]byte, amount uint64, parentHash, blockHash string) (bool, error) {
	before, err := freeBalanceAt(ctx, r.rpc, dest, parentHash)
	if err != nil {
		return false, err
	}
	after, err := freeBalanceAt(ctx, r.rpc, dest, blockHash)
	if err != nil {
		return false, err
	}
	return after >= before && after-before >= amount, nil
}

// freeBalanceAt reads System.Account's data.free: it follows the four u32
// fields nonce, consumers, providers and sufficients. A missing account holds
// nothing.
func freeBalanceAt(ctx context.Context, rpc *RPCClient, account [32]byte, blockHash string) (uint64, error) {
	value, found, err := rpc.Storage(ctx, accountStorageKey(account), blockHash)
	if err != nil || !found {
		return 0, err
	}
	if len(value) < 24 {
		return 0, errors.New("system account storage is shorter than its free balance")
	}
	return binary.LittleEndian.Uint64(value[16:24]), nil
}
