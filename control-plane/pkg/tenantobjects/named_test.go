package tenantobjects

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// namedNodeKeys answers the key of one fake node.
type namedNodeKeys struct{ node *fakeNode }

func (k namedNodeKeys) NodeKey(context.Context, [32]byte) ([32]byte, error) { return k.node.key, nil }

// ListNamedBlobs serves n.names two at a time, so that a client has to page.
func (n *fakeNode) ListNamedBlobs(_ context.Context, request *storagev1.ListNamedBlobsRequest) (*storagev1.ListNamedBlobsResponse, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pages > 0 && len(n.asked) == n.pages {
		return nil, status.Error(codes.ResourceExhausted, "too many listings")
	}
	if n.perWindow > 0 && n.inWindow >= n.perWindow {
		return nil, status.Error(codes.ResourceExhausted, "too many listings a minute")
	}
	n.inWindow++
	n.asked = append(n.asked, request.StartAfter)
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

func TestADeletionStartsAtTheFirstNameAndSaysWhereItStopped(t *testing.T) {
	node := startNode(t, 1)
	node.names = map[string]Hash{}
	const prefix = "observation/7/stdout/a/head-"
	name := func(i int) string { return fmt.Sprintf("%s%02d", prefix, i) }
	for i := range 20 {
		node.names[name(i)] = Hash{byte(i + 1)}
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
	wanted := []string{name(10), name(11), name(13), name(18)}

	// The node serves one page, then paces: what that page settled is deleted.
	node.pages = 1
	deleted, err := store.DeleteNamed(ctx, node.address, wanted)
	var stopped *StoppedError
	if !errors.As(err, &stopped) || stopped.After != name(11) || status.Code(stopped.Err) != codes.ResourceExhausted {
		t.Fatalf("deleted %v, %v", deleted, err)
	}
	if !slices.Equal(deleted, wanted[:2]) || len(node.blobs) != 18 {
		t.Fatalf("deleted %v, %d blobs left", deleted, len(node.blobs))
	}
	// Nothing before the first wanted name was listed.
	if len(node.asked) != 1 || node.asked[0] >= name(10) || node.asked[0] < name(9) {
		t.Fatalf("listed from %q", node.asked)
	}

	// Run again with what follows: the names between are skipped, not deleted.
	node.pages, node.asked = 0, nil
	deleted, err = store.DeleteNamed(ctx, node.address, wanted[2:])
	if err != nil || !slices.Equal(deleted, wanted[2:]) || len(node.blobs) != 16 {
		t.Fatalf("deleted %v, %v, %d blobs left", deleted, err, len(node.blobs))
	}
	if len(node.asked) != 2 || node.asked[1] < name(17) {
		t.Fatalf("listed from %q", node.asked)
	}
}

// SG28: a deletion is refused when the node holds other bytes under a name than the tenant's.
func TestCheckNamedIDsRefusesOtherBytes(t *testing.T) {
	node := startNode(t, 1)
	node.names = map[string]Hash{}
	name := "observation/7/stdout/a/1"
	node.names[name] = Hash{1}
	node.blobs[Hash{1}] = []byte("x")
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(Config{Key: key, Keys: namedNodeKeys{node}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := store.CheckNamedIDs(ctx, node.address, map[string]Hash{name: {1}}); err != nil {
		t.Fatalf("the same bytes were refused: %v", err)
	}
	if err := store.CheckNamedIDs(ctx, node.address, map[string]Hash{name: {2}}); err == nil || !strings.Contains(err.Error(), "other bytes") {
		t.Fatalf("other bytes under the name were not refused: %v", err)
	}
	if err := store.CheckNamedIDs(ctx, node.address, map[string]Hash{"observation/7/stdout/a/9": {2}}); err != nil {
		t.Fatalf("a name the node does not list is the deletion's to report, not a refusal here: %v", err)
	}
}

// SG28b: the check lists every segment, and each page is a listing. The node serves ten listings a
// minute, so a check over more segments must wait a minute between windows: it must not fail for
// the segments past the tenth, and nothing may be deleted by a check that did not finish.
func TestCheckNamedIDsPacesItsListingsBeyondTenSegments(t *testing.T) {
	node := startNode(t, 1)
	node.names = map[string]Hash{}
	want := map[string]Hash{}
	for segment := 1; segment <= 30; segment++ {
		name := fmt.Sprintf("observation/7/stdout/%x/9", segment)
		node.names[name] = Hash{byte(segment)}
		node.blobs[Hash{byte(segment)}] = []byte("x")
		want[name] = Hash{byte(segment)}
	}
	node.perWindow = 10
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(Config{Key: key, Keys: namedNodeKeys{node}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	refuseToWait := func(time.Duration) error { return errors.New("no wait allowed") }
	if err := store.CheckNamedIDsPaced(ctx, node.address, want, refuseToWait); err == nil {
		t.Fatal("a check with no wait passed beyond the node's listings a minute")
	}
	waits := 0
	wait := func(time.Duration) error {
		waits++
		node.mu.Lock()
		node.inWindow = 0
		node.mu.Unlock()
		return nil
	}
	node.mu.Lock()
	node.inWindow = 0 // a fresh minute: the refused run above used the first one
	node.mu.Unlock()
	if err := store.CheckNamedIDsPaced(ctx, node.address, want, wait); err != nil {
		t.Fatalf("a paced check over thirty segments failed: %v", err)
	}
	if waits == 0 {
		t.Fatal("the paced check never waited for a new window")
	}
}
