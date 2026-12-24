package tenantobjects

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeChain records pointers with pallet-storage's sequence rule.
type fakeChain struct {
	account  [32]byte
	pointers map[[32]byte]Pointer
	// drop fails the next submission without applying it; loseAnswer applies
	// it and fails all the same.
	drop, loseAnswer bool
}

func newFakeChain() *fakeChain {
	return &fakeChain{account: [32]byte{0xaa}, pointers: map[[32]byte]Pointer{}}
}

func (c *fakeChain) Account() [32]byte { return c.account }

func (c *fakeChain) Pointer(_ context.Context, account, bucketID [32]byte) (Pointer, bool, error) {
	pointer, found := c.pointers[bucketID]
	return pointer, found && account == c.account, nil
}

func (c *fakeChain) Pointers(_ context.Context, account [32]byte) (map[[32]byte]Pointer, error) {
	if account != c.account {
		return nil, nil
	}
	return maps.Clone(c.pointers), nil
}

func (c *fakeChain) SetManifest(_ context.Context, bucketID [32]byte, pointer Pointer) error {
	if c.drop {
		c.drop = false
		return errors.New("timed out")
	}
	if pointer.Sequence != c.pointers[bucketID].Sequence+1 {
		return errors.New("StaleSequence")
	}
	c.pointers[bucketID] = pointer
	if c.loseAnswer {
		c.loseAnswer = false
		return errors.New("timed out")
	}
	return nil
}

func (c *fakeChain) RemoveBucket(_ context.Context, bucketID [32]byte) error {
	delete(c.pointers, bucketID)
	return nil
}

// device is a second index over the same nodes, root and storage key: another
// machine of the tenant, or the same one after losing its files.
func (f *fixture) device(t *testing.T) *Store {
	t.Helper()
	other := *f.store
	other.indexPath = filepath.Join(t.TempDir(), "index.json")
	return &other
}

func (f *fixture) put(t *testing.T, store *Store, name, content string, replace bool) {
	t.Helper()
	if _, err := store.Put(context.Background(), name, strings.NewReader(content), f.addresses(), replace); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) publish(t *testing.T, store *Store, chain Chain) PublishResult {
	t.Helper()
	result, err := store.Publish(context.Background(), chain, "photos", f.addresses())
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func (f *fixture) pull(store *Store, chain *fakeChain, discard bool) (PullResult, error) {
	return store.Pull(context.Background(), chain, chain.account, "photos", f.addresses(), discard)
}

func read(t *testing.T, store *Store, name string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	if _, err := store.Get(context.Background(), name, out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAPublishedBucketIsRecoveredWithoutItsIndex(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	chain := newFakeChain()
	f.put(t, f.store, "holiday/secret-name.jpg", "the picture", false)
	f.put(t, f.store, "other", "more", false)
	result := f.publish(t, f.store, chain)
	if result.Sequence != 1 || result.Objects != 2 || len(result.Holders) != Replicas {
		t.Fatalf("%+v", result)
	}

	// No name, and no wrapped key, reaches a node or the chain in clear.
	loaded, err := loadIndex(f.store.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range f.nodes {
		received := node.received.Bytes()
		for _, secret := range [][]byte{
			[]byte("secret-name"), []byte("photos"), loaded.Objects["other"].WrappedKey[:32],
		} {
			if bytes.Contains(received, secret) {
				t.Fatalf("a node received %q", secret)
			}
		}
	}

	recovered := f.device(t)
	pulled, err := f.pull(recovered, chain, false)
	if err != nil || pulled.Sequence != 1 || pulled.Objects != 2 {
		t.Fatalf("%+v, %v", pulled, err)
	}
	if got := read(t, recovered, "holiday/secret-name.jpg"); got != "the picture" {
		t.Fatalf("read %q", got)
	}
	status, err := recovered.Status()
	if err != nil || !status.Published || status.Unpublished || status.Name != "photos" {
		t.Fatalf("%+v, %v", status, err)
	}
	buckets, err := f.device(t).Buckets(ctx, chain, chain.account, f.addresses())
	if err != nil || len(buckets) != 1 || buckets[0].Name != "photos" || buckets[0].Objects != 2 || buckets[0].Err != nil {
		t.Fatalf("%+v, %v", buckets, err)
	}
}

func TestAStaleIndexDoesNotPublishOverAnotherDevice(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	chain := newFakeChain()
	f.put(t, f.store, "a", "first", false)
	f.publish(t, f.store, chain)
	second := f.device(t)
	if _, err := f.pull(second, chain, false); err != nil {
		t.Fatal(err)
	}
	f.put(t, second, "b", "from the second device", false)
	f.publish(t, second, chain)

	f.put(t, f.store, "c", "not published", false)
	if _, err := f.store.Publish(ctx, chain, "photos", f.addresses()); !errors.Is(err, ErrStaleIndex) {
		t.Fatalf("publish: %v", err)
	}
	if _, err := f.pull(f.store, chain, false); !errors.Is(err, ErrUnpublished) {
		t.Fatalf("pull: %v", err)
	}
	if _, err := f.pull(f.store, chain, true); err != nil {
		t.Fatal(err)
	}
	if got := read(t, f.store, "b"); got != "from the second device" {
		t.Fatalf("read %q", got)
	}
	// What was discarded can still be named, and deleted.
	node := f.nodes[0]
	before := node.count()
	pruned, err := f.store.Prune(ctx)
	if err != nil || pruned.Cleared != Replicas || node.count() != before-1 {
		t.Fatalf("%+v, %v, %d then %d blobs", pruned, err, before, node.count())
	}
	if _, err := f.store.Publish(ctx, chain, "other-bucket", f.addresses()); !errors.Is(err, ErrOtherBucket) {
		t.Fatalf("publish under another name: %v", err)
	}
}

func TestAReplacedObjectStaysUntilPublishedAndARemovedOneGoesAtOnce(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	chain := newFakeChain()
	node := f.nodes[0]
	f.put(t, f.store, "a", "first", false)
	f.publish(t, f.store, chain)
	published := f.device(t)

	f.put(t, f.store, "a", "second", true)
	// The old object, the new one and the manifest.
	if node.count() != 3 {
		t.Fatalf("%d blobs", node.count())
	}
	if _, err := f.store.Prune(ctx); err != nil || node.count() != 3 {
		t.Fatalf("prune took a blob the published manifest names: %v, %d", err, node.count())
	}
	// The published bucket still reads as it was published.
	if _, err := f.pull(published, chain, false); err != nil || read(t, published, "a") != "first" {
		t.Fatalf("the published object is gone: %v", err)
	}
	status, err := f.store.Status()
	if err != nil || !status.Unpublished {
		t.Fatalf("%+v, %v", status, err)
	}
	f.publish(t, f.store, chain)
	if node.count() != 2 {
		t.Fatalf("after publishing: %d blobs", node.count())
	}

	// Removing erases at once, replaced versions included.
	f.put(t, f.store, "a", "third", true)
	if _, err := f.store.Remove(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if node.count() != 1 {
		t.Fatalf("after rm: %d blobs", node.count())
	}
}

func TestAnOlderPublicationIsRefused(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	chain := newFakeChain()
	// Nodes that ignore deletions keep the old manifest.
	for _, node := range f.nodes {
		node.set(func() { node.refuseDeletes = true })
	}
	f.put(t, f.store, "a", "first", false)
	f.publish(t, f.store, chain)
	id, err := f.root.BucketID("photos")
	if err != nil {
		t.Fatal(err)
	}
	old := chain.pointers[id]
	f.put(t, f.store, "b", "second", false)
	f.publish(t, f.store, chain)

	// The chain endpoint shows the old pointer again.
	chain.pointers[id] = old
	if _, err := f.store.Publish(ctx, chain, "photos", f.addresses()); !errors.Is(err, ErrRollback) {
		t.Fatalf("publish: %v", err)
	}
	if _, err := f.pull(f.store, chain, true); !errors.Is(err, ErrRollback) {
		t.Fatalf("pull: %v", err)
	}
	// Someone with the wallet points a newer sequence at the old manifest: an
	// index with no memory refuses it too.
	forged := old
	forged.Sequence = 3
	chain.pointers[id] = forged
	if _, err := f.pull(f.device(t), chain, false); !errors.Is(err, ErrRollback) {
		t.Fatalf("pull of a forged pointer: %v", err)
	}
}

func TestAnInterruptedPublicationIsRetried(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	chain := newFakeChain()
	node := f.nodes[0]
	f.put(t, f.store, "a", "first", false)

	// Never included: the manifest is kept while it still could be.
	chain.drop = true
	if _, err := f.store.Publish(ctx, chain, "photos", f.addresses()); err == nil {
		t.Fatal("published")
	}
	if _, err := f.store.Prune(ctx); err != nil || node.count() != 2 {
		t.Fatalf("%v, %d blobs", err, node.count())
	}
	if result := f.publish(t, f.store, chain); result.Sequence != 1 || node.count() != 2 {
		t.Fatalf("%+v, %d blobs", result, node.count())
	}

	// Included, and the answer lost: the next publication follows it.
	f.put(t, f.store, "b", "second", false)
	chain.loseAnswer = true
	if _, err := f.store.Publish(ctx, chain, "photos", f.addresses()); err == nil {
		t.Fatal("published")
	}
	if result := f.publish(t, f.store, chain); result.Sequence != 3 {
		t.Fatalf("%+v", result)
	}
	// Two objects and one manifest.
	if node.count() != 3 {
		t.Fatalf("%d blobs", node.count())
	}
}

func TestAPullForgetsNothingThisIndexSubmitted(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	chain := newFakeChain()
	node := f.nodes[0]
	f.put(t, f.store, "a", "first", false)
	f.publish(t, f.store, chain)

	// A submission that never made it, then another device publishes.
	f.put(t, f.store, "b", "second", false)
	chain.drop = true
	if _, err := f.store.Publish(ctx, chain, "photos", f.addresses()); err == nil {
		t.Fatal("published")
	}
	second := f.device(t)
	if _, err := f.pull(second, chain, false); err != nil {
		t.Fatal(err)
	}
	f.publish(t, second, chain)
	if _, err := f.pull(f.store, chain, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	// Object a and the current manifest: the dead submission and the discarded
	// object are gone.
	if node.count() != 2 {
		t.Fatalf("%d blobs", node.count())
	}
}

func TestUnpublishKeepsTheObjects(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	chain := newFakeChain()
	if _, err := f.store.Unpublish(ctx, chain); !errors.Is(err, ErrNotPublished) {
		t.Fatalf("%v", err)
	}
	f.put(t, f.store, "a", "first", false)
	f.publish(t, f.store, chain)
	if failed, err := f.store.Unpublish(ctx, chain); err != nil || len(failed) != 0 {
		t.Fatalf("%v, %v", failed, err)
	}
	if len(chain.pointers) != 0 || f.nodes[0].count() != 1 || read(t, f.store, "a") != "first" {
		t.Fatalf("%d pointers, %d blobs", len(chain.pointers), f.nodes[0].count())
	}
	if _, err := f.pull(f.device(t), chain, false); !errors.Is(err, ErrNoSuchBucket) {
		t.Fatalf("%v", err)
	}
}

func TestAManifestOpensUnderItsOwnRootOnly(t *testing.T) {
	f := newFixture(t, 3)
	chain := newFakeChain()
	f.put(t, f.store, "a", "first", false)
	f.publish(t, f.store, chain)
	id, err := f.root.BucketID("photos")
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stranger := newFixture(t, 0)
	other, err := Open(Config{
		IndexPath: filepath.Join(t.TempDir(), "index.json"), Root: stranger.root, Key: private, Keys: f.keys,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := other.fetchManifest(context.Background(), id, chain.pointers[id], f.addresses()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("another root read the manifest: %v", err)
	}
}

// The whole-index tag accepts an older copy of the file. For a published
// bucket the chain's sequence is what gives it away.
func TestAnOlderCopyOfAPublishedIndexDoesNotPublish(t *testing.T) {
	f := newFixture(t, 3)
	chain := newFakeChain()
	f.put(t, f.store, "a", "first", false)
	f.publish(t, f.store, chain)
	old, err := os.ReadFile(f.store.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, f.store, "b", "second", false)
	f.publish(t, f.store, chain)
	if err := os.WriteFile(f.store.indexPath, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.List(); err != nil {
		t.Fatalf("the older copy is authentic: %v", err)
	}
	_, err = f.store.Publish(context.Background(), chain, "photos", f.addresses())
	if !errors.Is(err, ErrStaleIndex) {
		t.Fatalf("got %v", err)
	}
}

// What an index says about its publications is under its tag, and `seal`,
// which is for indexes older than tags, does not vouch for it.
func TestAPublicationRecordIsNotAcceptedUnsigned(t *testing.T) {
	f := newFixture(t, 3)
	chain := newFakeChain()
	f.put(t, f.store, "a", "first", false)
	f.publish(t, f.store, chain)

	loaded, err := loadIndex(f.store.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	loaded.Bucket.Sequence = 0
	if err := loaded.save(f.store.indexPath); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.List(); !errors.Is(err, ErrIndex) {
		t.Fatalf("an edited publication record: %v", err)
	}
	loaded.Tag = nil
	if err := loaded.save(f.store.indexPath); err != nil {
		t.Fatal(err)
	}
	asked := false
	_, err = f.store.Seal(func(SealReport) bool { asked = true; return true })
	if !errors.Is(err, ErrIndex) || asked {
		t.Fatalf("sealed a publication record: %v (asked: %v)", err, asked)
	}
}
