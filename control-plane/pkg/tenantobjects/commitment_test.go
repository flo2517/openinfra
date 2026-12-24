package tenantobjects

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"

	"github.com/openinfra/network/pkg/storagechallenge"
)

// RecordCommitment gives the terms of the blobs as this fake node holds them;
// a damaged one gives others.
func (n *fakeNode) RecordCommitment(_ context.Context, request *storagev1.RecordCommitmentRequest) (*storagev1.RecordCommitmentResponse, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var blobs []storagechallenge.Blob
	for _, id := range request.BlobIds {
		data, ok := n.blobs[Hash(id)]
		if !ok {
			return nil, status.Error(codes.NotFound, "no such blob")
		}
		blob, err := storagechallenge.NewBlob(storagechallenge.Hash(id), data)
		if err != nil {
			return nil, err
		}
		blobs = append(blobs, blob)
	}
	tree, err := storagechallenge.NewTree(blobs)
	if err != nil {
		return nil, err
	}
	terms := tree.Commitment()
	if n.denies {
		terms.Leaves++
	}
	return &storagev1.RecordCommitmentResponse{RootHash: terms.Root[:], LeafCount: terms.Leaves}, nil
}

func TestACommitmentCoversWhatTheIndexHasOnANode(t *testing.T) {
	f := newFixture(t, Replicas)
	ctx := context.Background()
	f.put(t, f.store, "one", string(pattern(2*LeafSize+17)), false)
	f.put(t, f.store, "two", "short", false)

	first := f.copiesOf(t, "one")
	address, err := ParseNodeAddress(first.Holders[0])
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.store.RecordCommitment(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	// Both objects, each as this node's own ciphertext.
	var blobs []storagechallenge.Blob
	var leaves uint64
	for _, name := range []string{"one", "two"} {
		e := f.copiesOf(t, name)
		for i, holder := range e.Holders {
			if holder != first.Holders[0] {
				continue
			}
			n := f.node(holder)
			blob, err := storagechallenge.NewBlob(storagechallenge.Hash(e.blobID(i)), n.blobs[e.blobID(i)])
			if err != nil {
				t.Fatal(err)
			}
			leaves += blob.Leaves()
			blobs = append(blobs, blob)
		}
	}
	tree, err := storagechallenge.NewTree(blobs)
	if err != nil {
		t.Fatal(err)
	}
	if got.Blobs != 2 || got.Terms != tree.Commitment() || got.Terms.Leaves != leaves {
		t.Fatalf("%+v, want the terms of %d leaves", got, leaves)
	}

	f.node(first.Holders[0]).denies = true
	if _, err := f.store.RecordCommitment(ctx, address); err == nil || !strings.Contains(err.Error(), "other terms") {
		t.Fatalf("a node that gives other terms: %v", err)
	}
	f.node(first.Holders[0]).denies = false
	f.node(first.Holders[0]).damage = true
	if _, err := f.store.RecordCommitment(ctx, address); err == nil {
		t.Fatal("a damaged copy was committed to")
	}
	address.Account = [32]byte{99}
	if _, err := f.store.RecordCommitment(ctx, address); err == nil {
		t.Fatal("a node that holds nothing was asked to commit")
	}
}
