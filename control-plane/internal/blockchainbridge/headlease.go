package blockchainbridge

import (
	"context"
	"fmt"
	"strings"

	"github.com/openinfra/network/internal/tenantcall"
)

// HeadLease is one lease as the chain holds it at the node's finalized head.
type HeadLease struct {
	Genesis  string
	Head     uint64
	Provider [32]byte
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
	return HeadLease{Genesis: strings.ToLower(genesis), Head: number, Provider: [32]byte(lease.Provider), State: state}, nil
}
