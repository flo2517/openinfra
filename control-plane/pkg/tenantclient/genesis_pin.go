package tenantclient

import (
	"context"
	"fmt"
)

// PinGenesis binds the client to one chain genesis. From then on every signing
// path (Submit, RequestCompletion, RegisterQueue) reads the node's genesis, refuses
// to sign if it differs, and signs with the pinned value, not the one just read.
// A client that was never pinned signs with the node's genesis, as before.
func (c *Client) PinGenesis(genesis [32]byte) {
	c.pinned = &genesis
}

// signingGenesis is the genesis a signature binds. It is the pinned value, after
// the node has been checked against it; an unpinned client takes the node's value.
func (c *Client) signingGenesis(ctx context.Context) ([32]byte, error) {
	node, err := c.GenesisHash(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	if c.pinned == nil {
		return node, nil
	}
	if node != *c.pinned {
		return [32]byte{}, fmt.Errorf("the node reports genesis %x, the pinned genesis is %x: refusing to sign", node, *c.pinned)
	}
	return *c.pinned, nil
}
