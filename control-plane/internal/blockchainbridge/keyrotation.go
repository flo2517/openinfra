package blockchainbridge

// Key rotation (ADR-049 Amendment 6). An identity keeps its account, stake and
// records; a new key signs for it through Keys.act_as.

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/OneOfOne/xxhash"
)

const (
	keysPalletIndex     = 27
	keysActAsCallIndex  = 0
	keysRotateCallIndex = 1
	// keySignatureEd25519 is the KeySignature::Ed25519 variant.
	keySignatureEd25519 = 0
	keyRotationDomain   = "openinfra/key-rotation/v1"
	// keyRotationDeadlineBlocks is how long a signed rotation stays valid,
	// under the runtime's bound of one hour.
	keyRotationDeadlineBlocks = 200
)

// ErrNotPresentKey refuses to rotate an identity whose present key is not this
// signer's.
var ErrNotPresentKey = errors.New("the chain's present key for this identity is not the signer's")

// ResolveIdentity makes the Registrar act for the identity its key was rotated
// in for, if any: every call but a balance transfer is then sent through
// act_as, and Account reports that identity. A key that was never rotated in
// acts for itself.
func (r *Registrar) ResolveIdentity(ctx context.Context) error {
	identity, found, err := r.identityOfKey(ctx, r.account)
	if err != nil || !found {
		return err
	}
	r.actsFor = &identity
	return nil
}

// identityOfKey is the identity that key was rotated in for, at the finalized
// head.
func (r *Registrar) identityOfKey(ctx context.Context, key [32]byte) ([32]byte, bool, error) {
	var identity [32]byte
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return identity, false, err
	}
	value, found, err := r.rpc.Storage(ctx, MapStorageKey("Keys", "IdentityOfKey", key[:]), head)
	if err != nil || !found {
		return identity, false, err
	}
	if len(value) != ed25519.PublicKeySize {
		return identity, false, fmt.Errorf("Keys.IdentityOfKey is %d bytes, want %d", len(value), ed25519.PublicKeySize)
	}
	copy(identity[:], value)
	return identity, true, nil
}

// rotations is how many times identity has changed its key.
func (r *Registrar) rotations(ctx context.Context, identity [32]byte) (uint32, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, err
	}
	value, found, err := r.rpc.Storage(ctx, MapStorageKey("Keys", "Rotations", identity[:]), head)
	if err != nil || !found {
		return 0, err
	}
	if len(value) != 4 {
		return 0, fmt.Errorf("Keys.Rotations is %d bytes, want 4", len(value))
	}
	return binary.LittleEndian.Uint32(value), nil
}

// servedBefore reports whether key signed for identity before its present key.
func (r *Registrar) servedBefore(ctx context.Context, identity, key [32]byte) (bool, error) {
	count, err := r.rotations(ctx, identity)
	if err != nil {
		return false, err
	}
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return false, err
	}
	// The latest first: the usual case is the key just replaced.
	for i := count; i > 0; i-- {
		value, found, err := r.rpc.Storage(ctx, keyHistoryStorageKey(identity, i-1), head)
		if err != nil {
			return false, err
		}
		if found && len(value) >= len(key) && [32]byte(value[:32]) == key {
			return true, nil
		}
	}
	return false, nil
}

// keyHistoryStorageKey is Keys::KeyHistory[identity][rotation]
// (Blake2_128Concat, then Twox64Concat).
func keyHistoryStorageKey(identity [32]byte, rotation uint32) string {
	index := binary.LittleEndian.AppendUint32(nil, rotation)
	suffix := binary.LittleEndian.AppendUint64(nil, xxhash.Checksum64S(index, 0))
	return mapStorageKey("Keys", "KeyHistory", identity) + hex.EncodeToString(append(suffix, index...))
}

// signedCall is what this signer puts in an extrinsic for call. A present key
// signs only act_as and balance transfers, so anything else is wrapped.
func (r *Registrar) signedCall(call []byte) []byte {
	if r.actsFor == nil || (len(call) > 0 && call[0] == balancesPalletIndex) {
		return call
	}
	wrapped := []byte{keysPalletIndex, keysActAsCallIndex}
	wrapped = append(wrapped, r.actsFor[:]...)
	return append(wrapped, call...)
}

// presentKey is the key that acts for identity at the finalized head.
func (r *Registrar) presentKey(ctx context.Context, identity [32]byte) ([32]byte, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return identity, err
	}
	value, found, err := r.rpc.Storage(ctx, MapStorageKey("Keys", "CurrentKey", identity[:]), head)
	if err != nil || !found {
		return identity, err
	}
	if len(value) != ed25519.PublicKeySize {
		return identity, fmt.Errorf("Keys.CurrentKey is %d bytes, want %d", len(value), ed25519.PublicKeySize)
	}
	var key [32]byte
	copy(key[:], value)
	return key, nil
}

func keyRotationMessage(genesis, identity, present, newKey [32]byte, rotations, deadline uint32) []byte {
	message := []byte(keyRotationDomain)
	for _, part := range [][32]byte{genesis, identity, present, newKey} {
		message = append(message, part[:]...)
	}
	message = binary.LittleEndian.AppendUint32(message, rotations)
	return binary.LittleEndian.AppendUint32(message, deadline)
}

// RotateKey moves this signer's identity to the key of next and returns once
// the finalized chain shows it. Calling it again after it succeeded, or after
// an interrupted run, finishes it.
func (r *Registrar) RotateKey(ctx context.Context, next *Registrar) error {
	identity := r.Account()
	// The old key of a rotation that is over no longer leads to the identity:
	// the new key does, and the history says whether the old one served it.
	held, found, err := r.identityOfKey(ctx, next.account)
	if err != nil {
		return err
	}
	if found {
		if held == identity {
			return nil
		}
		served, err := r.servedBefore(ctx, held, r.account)
		if err != nil {
			return err
		}
		if served {
			return nil
		}
		return fmt.Errorf("the new key already signs for another identity, %x", held)
	}
	present, err := r.presentKey(ctx, identity)
	if err != nil {
		return err
	}
	if present == next.account {
		return nil
	}
	if present != r.account {
		return ErrNotPresentKey
	}

	rotations, err := r.rotations(ctx, identity)
	if err != nil {
		return err
	}
	_, genesis, err := r.signingChain(ctx)
	if err != nil {
		return err
	}
	anchor, err := r.finalizedEraAnchor(ctx)
	if err != nil {
		return err
	}
	deadline := uint32(anchor.Number) + keyRotationDeadlineBlocks
	signature := ed25519.Sign(next.privateKey, keyRotationMessage(genesis, identity, present, next.account, rotations, deadline))

	call := []byte{keysPalletIndex, keysRotateCallIndex}
	call = append(call, next.account[:]...)
	call = binary.LittleEndian.AppendUint32(call, deadline)
	call = append(call, keySignatureEd25519)
	call = append(call, signature...)
	if err := r.SubmitDirectPending(ctx, call); err != nil {
		return err
	}

	ticker := time.NewTicker(r.pollInterval)
	defer ticker.Stop()
	for {
		key, err := r.presentKey(ctx, identity)
		if err == nil && key == next.account {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the rotation was submitted but is not finalized yet, run it again: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// LatestActiveValidatorKeys is the key each active validator signs with, at the
// finalized head: its account until it rotates (ADR-049 Amendment 6). Agents
// admit the holders of these keys.
func (c *RPCClient) LatestActiveValidatorKeys(ctx context.Context) ([][32]byte, error) {
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return nil, err
	}
	accounts, err := c.ActiveNetworkValidators(ctx, head)
	if err != nil {
		return nil, err
	}
	for start := 0; start < len(accounts); start += providerListBatch {
		batch := accounts[start:min(start+providerListBatch, len(accounts))]
		keys := make([]string, len(batch))
		for i, account := range batch {
			keys[i] = currentKeyStorageKey(account)
		}
		values, err := c.batchStorage(ctx, keys, head)
		if err != nil {
			return nil, err
		}
		for i, value := range values {
			if value == nil {
				continue
			}
			if len(value) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("Keys.CurrentKey is %d bytes, want %d", len(value), ed25519.PublicKeySize)
			}
			copy(batch[i][:], value)
		}
	}
	return accounts, nil
}

// RotationsAt returns how many times account has changed its key at head: Keys::Rotations, a u32 that is
// 0 before the first change. A value of another length is an error, never a guess.
func (r *Registrar) RotationsAt(ctx context.Context, head string, account [32]byte) (uint64, error) {
	value, found, err := r.rpc.Storage(ctx, MapStorageKey("Keys", "Rotations", account[:]), head)
	if err != nil || !found {
		return 0, err
	}
	return decodeRotations(value)
}

// decodeRotations reads Keys::Rotations: a u32 little-endian, and no value is 0. Any other length is an error.
func decodeRotations(value []byte) (uint64, error) {
	if value == nil {
		return 0, nil
	}
	if len(value) != 4 {
		return 0, fmt.Errorf("Keys.Rotations is %d bytes, want 4", len(value))
	}
	return uint64(binary.LittleEndian.Uint32(value)), nil
}
