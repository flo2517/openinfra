package blockchainbridge

// Finalized reads for the ADR-069 gateway. Each read takes the finalized head as an
// argument, so a caller reads its records at one block. The group and lease decoders
// are the ones the chain's own records use (onchainreplicagroup.go, registrar.go);
// an undecodable value is an error, never a guess, and the gateway then fails closed.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ReadHead returns the finalized head as the RPC layer names it.
func (r *Registrar) ReadHead(ctx context.Context) (string, error) {
	return r.rpc.FinalizedHead(ctx)
}

// ReplicaLeasesAt returns the lease ids of the replica group that consumer placed
// under commitment, at the given finalized head. A commitment alone does not name a
// group: any account may use the same commitment, so the consumer is part of the key.
// found is false for a group the chain does not know.
func (r *Registrar) ReplicaLeasesAt(ctx context.Context, head string, consumer, commitment [32]byte) ([]uint64, bool, error) {
	value, found, err := r.rpc.Storage(ctx, ScheduledGroupStorageKey(consumer, commitment), head)
	if err != nil || !found {
		return nil, found, err
	}
	_, _, leases, err := decodeScheduledGroup(value)
	if err != nil {
		return nil, true, fmt.Errorf("ScheduledGroups[%x][%x]: %w", consumer, commitment, err)
	}
	return leases, true, nil
}

// LeaseFacts is what the chain says about one lease at one finalized block: its
// provider, its consumer (the tenant), its state, its end block, and the block the
// read was taken at. Active is the state alone; a lease is live only when it is
// Active and the block is before End (ADR-069 Amendment 3, reader rule 3).
type LeaseFacts struct {
	Provider    [32]byte
	Consumer    [32]byte
	Active      bool
	End         uint32
	BlockNumber uint64
	// Over is the clear answer that the lease has ended at this block: Completed or
	// Expired in storage, or Active with the block at or past its end. Created, Disputed
	// and a missing lease are not a clear answer, so they do not set it.
	Over bool
}

// Lease states as the pallet stores them (lease.State).
const (
	leaseStateOverCompleted = 2
	leaseStateOverExpired   = 3
)

// FinalizedLeaseFactsAt reads one lease at the given finalized head. found is false
// for a lease the chain does not know.
func (r *Registrar) FinalizedLeaseFactsAt(ctx context.Context, head string, lease uint64) (LeaseFacts, bool, error) {
	l, found, err := r.finalizedLeaseAt(ctx, head, lease)
	if err != nil || !found {
		return LeaseFacts{}, found, err
	}
	return LeaseFacts{
		Provider:    l.Provider,
		Consumer:    l.Consumer,
		Active:      l.State == leaseStateActive,
		End:         l.End,
		BlockNumber: l.FinalizedBlockNumber,
		Over: l.State == leaseStateOverCompleted || l.State == leaseStateOverExpired ||
			(l.State == leaseStateActive && l.FinalizedBlockNumber >= uint64(l.End)),
	}, true, nil
}

// PresentKeyAt returns the key that signs for account at head (ADR-049 Amendment 6):
// Keys::CurrentKey when one is set, the account itself otherwise. A value that is not
// 32 bytes is an error, never a guess.
func (r *Registrar) PresentKeyAt(ctx context.Context, head string, account [32]byte) ([32]byte, error) {
	value, found, err := r.rpc.Storage(ctx, MapStorageKey("Keys", "CurrentKey", account[:]), head)
	if err != nil {
		return [32]byte{}, err
	}
	if !found {
		return account, nil
	}
	if len(value) != 32 {
		return [32]byte{}, fmt.Errorf("Keys.CurrentKey is %d bytes, want 32", len(value))
	}
	var key [32]byte
	copy(key[:], value)
	return key, nil
}

// HeaderNumberAt returns the block number of head (chain_getHeader, hex in the node's answer).
func (r *Registrar) HeaderNumberAt(ctx context.Context, head string) (uint64, error) {
	header, err := r.rpc.HeaderAt(ctx, head)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(header.Number, "0x"), 16, 64)
	if err != nil {
		return 0, fmt.Errorf("header number %q: %w", header.Number, err)
	}
	return n, nil
}

// ChainTimeAt reads the chain's own clock at a finalized head: Timestamp.Now, u64 little-endian milliseconds
// The gateway compares it with its clock to tell how old its view is.
func (r *Registrar) ChainTimeAt(ctx context.Context, head string) (time.Time, error) {
	value, found, err := r.rpc.Storage(ctx, TimestampNowStorageKey(), head)
	if err != nil {
		return time.Time{}, err
	}
	if !found || len(value) != 8 {
		return time.Time{}, fmt.Errorf("Timestamp.Now is missing or not 8 bytes at the head")
	}
	return time.UnixMilli(int64(binary.LittleEndian.Uint64(value))), nil
}

// NewReadOnlyRegistrar returns a registrar for finalized reads only. It holds no key, so
// it cannot sign: the gateway and the route source use it to read the chain.
func NewReadOnlyRegistrar(rpc *RPCClient) (*Registrar, error) {
	if rpc == nil {
		return nil, errors.New("Substrate RPC client is required")
	}
	return &Registrar{rpc: rpc}, nil
}

// IdentityOfKeyAt returns the identity a key was rotated in for, at head (Keys::IdentityOfKey). found is false for a
// key that is not in force for any rotated identity: the account itself, or a retired key. A value that is not 32
// bytes is an error, never a guess.
func (r *Registrar) IdentityOfKeyAt(ctx context.Context, head string, key [32]byte) ([32]byte, bool, error) {
	var identity [32]byte
	value, found, err := r.rpc.Storage(ctx, MapStorageKey("Keys", "IdentityOfKey", key[:]), head)
	if err != nil || !found {
		return identity, false, err
	}
	if len(value) != 32 {
		return identity, false, fmt.Errorf("Keys.IdentityOfKey is %d bytes, want 32", len(value))
	}
	copy(identity[:], value)
	return identity, true, nil
}
