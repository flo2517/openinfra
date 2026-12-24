package tenantobjects

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"

	"github.com/openinfra/network/pkg/storagechallenge"
)

// maxCommittedBlobs is the most blobs a node takes in one commitment.
const maxCommittedBlobs = 1 << 16

// NodeCommitment is what a node is asked to keep for the tenant: the terms of
// the blobs the index has on it (ADR-080).
type NodeCommitment struct {
	Terms storagechallenge.Commitment
	Blobs int
}

// RecordCommitment downloads every object the index has on the node at
// address, computes the terms of their commitment and has the node record the
// list. The terms are computed here, from bytes checked against the blob ids:
// a node that gives other terms is an error. It changes nothing on chain.
func (s *Store) RecordCommitment(ctx context.Context, address NodeAddress) (NodeCommitment, error) {
	var out NodeCommitment
	if s.dialer == nil {
		return out, errors.New("tenantobjects: a commitment needs the storage key")
	}
	loaded, err := s.load()
	if err != nil {
		return out, err
	}
	// The stored size of each blob this node has.
	sizes := map[Hash]uint64{}
	for _, e := range loaded.Objects {
		for i, holder := range e.Holders {
			held, err := ParseNodeAddress(holder)
			if err != nil {
				return out, err
			}
			if held.Account == address.Account {
				sizes[e.blobID(i)] = blobSize(e.Size)
			}
		}
	}
	if len(sizes) == 0 {
		return out, errors.New("tenantobjects: the index has no object on this node")
	}
	if len(sizes) > maxCommittedBlobs {
		return out, fmt.Errorf("tenantobjects: a commitment covers at most %d objects", maxCommittedBlobs)
	}
	ids := slices.SortedFunc(maps.Keys(sizes), func(a, b Hash) int { return slices.Compare(a[:], b[:]) })

	n, err := s.dialer.dial(ctx, address)
	if err != nil {
		return out, err
	}
	defer n.close()
	blobs := make([]storagechallenge.Blob, 0, len(ids))
	request := &storagev1.RecordCommitmentRequest{}
	var total uint64
	for _, id := range ids {
		size := sizes[id]
		total += size
		blob, err := s.challengeTree(ctx, n, id, size)
		if err != nil {
			return out, fmt.Errorf("blob %x: %w", id, err)
		}
		blobs = append(blobs, blob)
		request.BlobIds = append(request.BlobIds, id[:])
	}
	tree, err := storagechallenge.NewTree(blobs)
	if err != nil {
		return out, err
	}
	out = NodeCommitment{Terms: tree.Commitment(), Blobs: len(blobs)}

	ctx, cancel := context.WithTimeout(ctx, s.bound(total))
	defer cancel()
	recorded, err := n.client.RecordCommitment(ctx, request)
	if err != nil {
		return out, fmt.Errorf("record the list on the node: %w", err)
	}
	if recorded.LeafCount != out.Terms.Leaves || !slices.Equal(recorded.RootHash, out.Terms.Root[:]) {
		return out, errors.New("tenantobjects: the node gives other terms than what was downloaded from it")
	}
	return out, nil
}

// challengeTree downloads one blob and returns its challenge tree.
func (s *Store) challengeTree(ctx context.Context, n *node, id Hash, size uint64) (storagechallenge.Blob, error) {
	ctx, cancel := context.WithTimeout(ctx, s.bound(size))
	defer cancel()
	var leaves []storagechallenge.Hash
	// A storage leaf is a multiple of a challenge leaf, so each one is cut on
	// its own.
	err := n.get(ctx, id, size, func(_, _ uint64, leaf []byte) error {
		leaves = append(leaves, storagechallenge.LeafHashes(leaf)...)
		return nil
	})
	if err != nil {
		return storagechallenge.Blob{}, err
	}
	return storagechallenge.BlobFromLeaves(storagechallenge.Hash(id), leaves)
}
