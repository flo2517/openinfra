package blockchainbridge

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/openinfra/network/internal/tenantcall"
)

// HeadLease is one lease as the chain holds it at the node's finalized head.
type HeadLease struct {
	Genesis  string
	Head     uint64
	HeadHash string
	Provider [32]byte
	// ProviderKeys are every key that has ever signed for the provider: its
	// own account first, then every key it rotated to, in no order.
	ProviderKeys [][32]byte
	// State is the lease state's name: created, active, completed, expired or
	// disputed.
	State string
}

// LeaseAtFinalizedHead reads one lease at the node's finalized head. A lease
// that does not exist, a state this build does not know and a runtime whose
// lease layout it does not know are errors, never an empty value. It reads no
// old state, so any node can answer.
func (c *RPCClient) LeaseAtFinalizedHead(ctx context.Context, leaseID uint64) (HeadLease, error) {
	hash, err := c.FinalizedHead(ctx)
	if err != nil {
		return HeadLease{}, err
	}
	header, err := c.HeaderAt(ctx, hash)
	if err != nil {
		return HeadLease{}, err
	}
	number, err := header.BlockNumber()
	if err != nil {
		return HeadLease{}, err
	}
	version, err := c.RuntimeVersionAt(ctx, hash)
	if err != nil {
		return HeadLease{}, err
	}
	if err := tenantcall.CheckRuntime(version.SpecVersion, version.TransactionVersion); err != nil {
		return HeadLease{}, err
	}
	raw, found, err := c.Storage(ctx, leaseStorageKey(leaseID), hash)
	if err != nil {
		return HeadLease{}, err
	}
	if !found {
		return HeadLease{}, fmt.Errorf("lease %d does not exist at finalized block %d", leaseID, number)
	}
	lease, err := tenantcall.DecodeLease(raw)
	if err != nil {
		return HeadLease{}, err
	}
	state := stateName(lease.State)
	if state == "unknown" {
		return HeadLease{}, fmt.Errorf("lease %d has a state this reader does not know", leaseID)
	}
	genesis, err := c.BlockHash(ctx, 0)
	if err != nil {
		return HeadLease{}, err
	}
	provider := [32]byte(lease.Provider)
	keys, err := c.keysOf(ctx, provider, hash)
	if err != nil {
		return HeadLease{}, err
	}
	return HeadLease{
		Genesis: strings.ToLower(genesis), Head: number, HeadHash: strings.ToLower(hash),
		Provider: provider, ProviderKeys: keys, State: state,
	}, nil
}

// keysOf reads every key that has signed for identity, up to the block. A
// missing or malformed record is an error: a key left out would only refuse a
// log, but the reader would not know why.
func (c *RPCClient) keysOf(ctx context.Context, identity [32]byte, hash string) ([][32]byte, error) {
	keys := [][32]byte{identity}
	rotations, err := c.rotationsAt(ctx, tenantcall.Account(identity), hash)
	if err != nil || rotations == 0 {
		return keys, err
	}
	// KeyHistory[0] is the identity's own account. Each record starts with the
	// key, followed by two block numbers.
	records := []string{currentKeyStorageKey(identity)}
	for i := uint32(1); i < rotations; i++ {
		records = append(records, keyHistoryStorageKey(identity, i))
	}
	for i, record := range records {
		value, found, err := c.Storage(ctx, record, hash)
		if err != nil {
			return nil, err
		}
		want := ed25519.PublicKeySize
		if i > 0 {
			want += 8
		}
		if !found || len(value) != want {
			return nil, fmt.Errorf("the provider's key record %d of %d is %d bytes, want %d", i, rotations, len(value), want)
		}
		keys = append(keys, [32]byte(value[:ed25519.PublicKeySize]))
	}
	return keys, nil
}
