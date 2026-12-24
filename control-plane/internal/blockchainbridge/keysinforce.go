package blockchainbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
)

// KeyInForceRead is one provider account's key in force at one finalized block (ADR-045 Amendment 9 §1): the
// Keys::CurrentKey value, nil before any rotation, and the Keys::Rotations counter, zero before any rotation.
type KeyInForceRead struct {
	Account   [32]byte
	Current   []byte
	Rotations uint64
	Block     uint64
}

// errInvalidKeyInForce refuses a stored key or counter that does not have the size its pallet type has.
var errInvalidKeyInForce = errors.New("chain returned an invalid key in force")

// FinalizedKeysInForce reads, at one finalized head, the key in force and the rotation counter of every account
// in accounts. All reads are made at the same block, so a counter and a key always belong together.
func (c *RPCClient) FinalizedKeysInForce(ctx context.Context, accounts [][32]byte) ([]KeyInForceRead, error) {
	ctx, cancel := context.WithTimeout(ctx, providerListTimeout)
	defer cancel()
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return nil, err
	}
	header, err := c.HeaderAt(ctx, head)
	if err != nil {
		return nil, err
	}
	block, err := parseHeight(header.Number)
	if err != nil {
		return nil, err
	}
	reads := make([]KeyInForceRead, len(accounts))
	for start := 0; start < len(accounts); start += providerListBatch {
		end := min(start+providerListBatch, len(accounts))
		chunk := accounts[start:end]
		currentKeys := make([]string, len(chunk))
		rotationKeys := make([]string, len(chunk))
		for i, account := range chunk {
			currentKeys[i] = currentKeyStorageKey(account)
			rotationKeys[i] = mapStorageKey("Keys", "Rotations", account)
		}
		currents, err := c.batchStorage(ctx, currentKeys, head)
		if err != nil {
			return nil, err
		}
		rotations, err := c.batchStorage(ctx, rotationKeys, head)
		if err != nil {
			return nil, err
		}
		for i, account := range chunk {
			read := KeyInForceRead{Account: account, Block: block}
			if current := currents[i]; current != nil {
				if len(current) != 32 {
					return nil, errInvalidKeyInForce
				}
				read.Current = current
			}
			if raw := rotations[i]; raw != nil {
				if len(raw) != 4 {
					return nil, fmt.Errorf("%w: Keys.Rotations is not a u32", errInvalidKeyInForce)
				}
				read.Rotations = uint64(binary.LittleEndian.Uint32(raw))
			}
			reads[start+i] = read
		}
	}
	return reads, nil
}
