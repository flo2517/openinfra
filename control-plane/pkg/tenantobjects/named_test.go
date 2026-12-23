package tenantobjects

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"
)

// namedNodeKeys answers the key of one fake node.
type namedNodeKeys struct{ node *fakeNode }

func (k namedNodeKeys) NodeKey(context.Context, [32]byte) ([32]byte, error) { return k.node.key, nil }

// ListNamedBlobs serves n.names two at a time, so that a client has to page.
func (n *fakeNode) ListNamedBlobs(_ context.Context, request *storagev1.ListNamedBlobsRequest) (*storagev1.ListNamedBlobsResponse, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	answer := &storagev1.ListNamedBlobsResponse{FinalizedHeight: 9}
	for _, name := range slices.Sorted(maps.Keys(n.names)) {
		if !strings.HasPrefix(name, request.Prefix) || name <= request.StartAfter && !n.disorder {
			continue
		}
		if len(answer.Entries) == 2 {
			answer.More = true
			break
		}
		id := n.names[name]
		_, held := n.blobs[id]
		answer.Entries = append(answer.Entries, &storagev1.NamedBlob{
			Name: name, BlobId: id[:], SizeBytes: 1, AcceptedHeight: 5, Held: held,
		})
	}
	return answer, nil
}

func TestNamedObjectsAreListedAndDeletedByName(t *testing.T) {
	node := startNode(t, 1)
	node.names = map[string]Hash{}
	for i, name := range []string{"observation/7/stdout/a/1", "observation/7/stdout/a/2", "observation/7/stdout/a/3",
		"observation/7/stdout/a/4", "observation/70/stdout/a/1"} {
		node.names[name] = Hash{byte(i + 1)}
		node.blobs[Hash{byte(i + 1)}] = []byte("x")
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(Config{Key: key, Keys: namedNodeKeys{node}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	page, err := store.ListNamed(ctx, node.address, "observation/7/", "")
	if err != nil || len(page.Objects) != 2 || !page.More || page.FinalizedHeight != 9 {
		t.Fatalf("first page: %+v, %v", page, err)
	}
	if _, err := store.ListNamed(ctx, node.address, "report", ""); err == nil {
		t.Fatal("a prefix outside a lease was asked")
	}

	// The last name is on the second page.
	deleted, err := store.DeleteNamed(ctx, node.address,
		[]string{"observation/7/stdout/a/4", "observation/7/stdout/a/1", "observation/7/stdout/a/9"})
	if !errors.Is(err, ErrNotNamed) || !slices.Equal(deleted, []string{"observation/7/stdout/a/1", "observation/7/stdout/a/4"}) {
		t.Fatalf("deleted %v, %v", deleted, err)
	}
	if len(node.blobs) != 3 {
		t.Fatalf("%d blobs left, want 3", len(node.blobs))
	}
	if _, err := store.DeleteNamed(ctx, node.address,
		[]string{"observation/7/stdout/a/2", "observation/70/stdout/a/1"}); err == nil {
		t.Fatal("names of two leases were taken together")
	}

	// A node that answers what was not asked is not believed.
	node.disorder = true
	if _, err := store.ListNamed(ctx, node.address, "observation/7/", "observation/7/stdout/a/2"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("a listing out of order: %v", err)
	}
}
