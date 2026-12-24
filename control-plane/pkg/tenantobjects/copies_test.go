package tenantobjects

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// putSingle stores data under name as `put` did before each holder had its own
// ciphertext: one blob on three holders.
func (f *fixture) putSingle(t *testing.T, name string, data []byte) {
	t.Helper()
	ctx := context.Background()
	var objectID [tenantsecrets.ObjectIDSize]byte
	if _, err := rand.Read(objectID[:]); err != nil {
		t.Fatal(err)
	}
	key, err := tenantsecrets.NewDEK()
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := f.store.root.WrapObjectKey(objectID, key)
	if err != nil {
		t.Fatal(err)
	}
	blob := &sealed{file: tempFile(t)}
	size, leaves, err := sealObject(blob.file, bytes.NewReader(data), key, objectID)
	if err != nil {
		t.Fatal(err)
	}
	blob.id, _ = root(leaves)
	blob.size = blobSize(size)
	loaded, err := f.store.load()
	if err != nil {
		t.Fatal(err)
	}
	holders, _, err := f.store.replicate(ctx, &loaded, blob, f.addresses())
	if err != nil {
		t.Fatal(err)
	}
	e := entry{ObjectID: objectID[:], BlobID: blob.id[:], WrappedKey: wrapped, Size: size, Holders: holders}
	if err := tagEntry(f.store.root, name, &e); err != nil {
		t.Fatal(err)
	}
	loaded.Objects[name] = e
	loaded.setLeftover(blob.id[:], nil)
	if err := f.store.save(&loaded); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) copiesOf(t *testing.T, name string) entry {
	t.Helper()
	e, err := f.store.entry(name)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// has reports whether the node of holder holds blob.
func (f *fixture) has(holder string, blob Hash) bool {
	node := f.node(holder)
	node.mu.Lock()
	defer node.mu.Unlock()
	_, ok := node.blobs[blob]
	return ok
}

func TestEachHolderHasItsOwnCiphertext(t *testing.T) {
	f := newFixture(t, 4)
	ctx := context.Background()
	data := pattern(3*LeafSize + 17)
	f.put(t, f.store, "one", string(data), false)

	e := f.copiesOf(t, "one")
	ids := map[Hash]bool{}
	for i, holder := range e.Holders {
		ids[e.blobID(i)] = true
		if !f.has(holder, e.blobID(i)) {
			t.Fatalf("holder %d does not have its copy", i)
		}
	}
	if len(ids) != Replicas {
		t.Fatalf("%d distinct ciphertexts", len(ids))
	}
	version, err := f.store.load()
	if err != nil || version.Version != copiesIndexVersion {
		t.Fatalf("index version %d, %v", version.Version, err)
	}

	got, failed, err := f.get(t, "one")
	if err != nil || len(failed) != 0 || !bytes.Equal(got, data) {
		t.Fatalf("get: %v %v", failed, err)
	}
	object, err := f.store.Stat("one")
	if err != nil || object.BlobID != nil || len(object.Copies) != Replicas {
		t.Fatalf("%+v %v", object, err)
	}
	var part bytes.Buffer
	if _, err := f.store.GetRange(ctx, object, LeafSize-5, 100, &part); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(part.Bytes(), data[LeafSize-5:LeafSize+95]) {
		t.Fatal("range")
	}
	results, err := f.store.Audit(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range results {
		if result.Err != nil {
			t.Fatalf("audit: %v", result.Err)
		}
	}
}

func TestAnIndexCannotSwapOrChangeACopy(t *testing.T) {
	f := newFixture(t, 3)
	f.put(t, f.store, "one", string(pattern(10)), false)
	f.forgeAuthentic(t, func(i *index) {
		e := i.Objects["one"]
		e.Copies = slices.Clone(e.Copies)
		e.Copies[0], e.Copies[1] = e.Copies[1], e.Copies[0]
		i.Objects["one"] = e
	})
	if _, err := f.store.Stat("one"); err == nil {
		t.Fatal("an entry with its copies exchanged passed")
	}
}

func TestRepairOfCopies(t *testing.T) {
	f := newFixture(t, 5)
	ctx := context.Background()
	data := pattern(2*LeafSize + 9)
	f.put(t, f.store, "one", string(data), false)
	before := f.copiesOf(t, "one")

	// A holder that lost its copy gets the same bytes again.
	lose(f.node(before.Holders[0]))
	result, err := f.store.Repair(ctx, "one", f.addresses())
	if err != nil || len(result.Written) != 1 || result.Written[0] != before.Holders[0] {
		t.Fatalf("%+v %v", result, err)
	}
	if !f.has(before.Holders[0], before.blobID(0)) {
		t.Fatal("the copy was not rewritten")
	}

	// A holder that is gone is replaced by another node with a copy of its own.
	f.node(before.Holders[1]).server.Stop()
	result, err = f.store.Repair(ctx, "one", f.addresses())
	if err != nil || len(result.Written) != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	after := f.copiesOf(t, "one")
	if len(after.Holders) != 4 || len(after.Copies) != 4 {
		t.Fatalf("holders %v", after.Holders)
	}
	added := after.blobID(3)
	for i := range before.Holders {
		if added == before.blobID(i) {
			t.Fatal("the new node was given another holder's ciphertext")
		}
	}
	if !f.has(after.Holders[3], added) {
		t.Fatal("the new holder does not have its copy")
	}
	loaded, err := f.store.load()
	if err != nil || len(loaded.Leftovers) != 0 {
		t.Fatalf("leftovers %v %v", loaded.Leftovers, err)
	}
	got, _, err := f.get(t, "one")
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
}

func TestRemoveDeletesEveryCopy(t *testing.T) {
	f := newFixture(t, 3)
	f.put(t, f.store, "one", string(pattern(100)), false)
	failed, err := f.store.Remove(context.Background(), "one")
	if err != nil || len(failed) != 0 {
		t.Fatalf("%v %v", failed, err)
	}
	for _, node := range f.nodes {
		if holds(node) != 0 {
			t.Fatal("a copy was left")
		}
	}
}

func TestReplacingAnObjectWithCopiesDeletesThem(t *testing.T) {
	f := newFixture(t, 3)
	f.put(t, f.store, "one", string(pattern(100)), false)
	if _, err := f.store.Put(context.Background(), "one", bytes.NewReader(pattern(7)), f.addresses(), true); err != nil {
		t.Fatal(err)
	}
	for _, node := range f.nodes {
		if holds(node) != 1 {
			t.Fatalf("a node holds %d blobs", holds(node))
		}
	}
}

func TestDelegatedCopiesOpenWithTheirOwnKeys(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	data := pattern(5000)
	f.put(t, f.store, "one", string(data), false)
	grant, objects, err := f.store.Delegate([]string{"one"}, testGrantKey(t), GrantTerms{NotAfter: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if body := decodeBody(t, grant); len(body.Blobs) != Replicas {
		t.Fatalf("granted %d blobs", len(body.Blobs))
	}
	if _, _, ok := objects[0].Shared(); ok {
		t.Fatal("copies that differ were given as one")
	}
	e := f.copiesOf(t, "one")
	for _, c := range objects[0].Copies {
		var plain bytes.Buffer
		if err := f.store.download(ctx, c.Holder, e, c.BlobID, c.Key, &plain); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(plain.Bytes(), data) {
			t.Fatal("a delegated key does not open its copy")
		}
	}
}

func TestAPublishedBucketKeepsEveryCopy(t *testing.T) {
	f := newFixture(t, 3)
	chain := newFakeChain()
	data := pattern(100)
	f.put(t, f.store, "one", string(data), false)
	f.put(t, f.store, "two", "another", false)
	f.publish(t, f.store, chain)

	recovered := f.device(t)
	if _, err := f.pull(recovered, chain, false); err != nil {
		t.Fatal(err)
	}
	if got := read(t, recovered, "one"); got != string(data) {
		t.Fatal("read")
	}
	want := f.copiesOf(t, "one")
	got, err := recovered.entry("one")
	if err != nil {
		t.Fatal(err)
	}
	if !got.perHolder() || got.blobID(2) != want.blobID(2) || !slices.Equal(got.Holders, want.Holders) {
		t.Fatalf("%+v", got)
	}
	// A prune takes no copy the manifest or the index names.
	before := f.nodes[0].count()
	if _, err := f.store.Prune(context.Background()); err != nil || f.nodes[0].count() != before {
		t.Fatalf("%v %d", err, f.nodes[0].count())
	}
}

func tempFile(t *testing.T) *os.File {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "copy")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return file
}

func TestAnOlderObjectIsStillReadAndGetsItsOwnCopies(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	data := pattern(2*LeafSize + 3)
	f.putSingle(t, "old", data)
	before := f.copiesOf(t, "old")
	if before.perHolder() {
		t.Fatal("not the older form")
	}
	object, err := f.store.Stat("old")
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := f.get(t, "old")
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
	lose(f.node(before.Holders[0]))
	if result, err := f.store.Repair(ctx, "old", f.addresses()); err != nil || len(result.Written) != 1 {
		t.Fatalf("%+v %v", result, err)
	}

	// One holder without its copy does not stop the migration.
	lose(f.node(before.Holders[1]))
	result, err := f.store.Reencrypt(ctx, "old", f.addresses())
	if err != nil || len(result.Holders) != Replicas || len(result.Stale) != 0 {
		t.Fatalf("%+v %v", result, err)
	}
	after := f.copiesOf(t, "old")
	if !after.perHolder() || bytes.Equal(after.ObjectID, before.ObjectID) || bytes.Equal(after.WrappedKey, before.WrappedKey) {
		t.Fatalf("%+v", after)
	}
	for _, node := range f.nodes {
		if holds(node) != 1 || f.has(node.address.String(), before.blobID(0)) {
			t.Fatal("the old blob is still there")
		}
	}
	got, _, err = f.get(t, "old")
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
	// A reader of the earlier content is told it changed.
	var part bytes.Buffer
	if _, err := f.store.GetRange(ctx, object, 0, 1, &part); !errors.Is(err, ErrObjectChanged) {
		t.Fatalf("%v", err)
	}
	if _, err := f.store.Reencrypt(ctx, "old", f.addresses()); !errors.Is(err, ErrHasCopies) {
		t.Fatalf("%v", err)
	}
}

func TestAMigratedObjectOfAPublishedBucketKeepsTheOldBlobUntilPublished(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	chain := newFakeChain()
	f.putSingle(t, "a", []byte("published"))
	f.publish(t, f.store, chain)
	published := f.device(t)

	if _, err := f.store.Reencrypt(ctx, "a", f.addresses()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pull(published, chain, false); err != nil || read(t, published, "a") != "published" {
		t.Fatalf("the published object is gone: %v", err)
	}
	f.publish(t, f.store, chain)
	// The copy of each node and the manifest.
	for _, node := range f.nodes {
		if holds(node) != 2 {
			t.Fatalf("a node holds %d blobs", holds(node))
		}
	}
}

func TestAPruneDuringARepairLeavesNoUnbackedHolder(t *testing.T) {
	f := newFixture(t, 4)
	ctx := context.Background()
	f.put(t, f.store, "one", string(pattern(100)), false)
	before := f.copiesOf(t, "one")
	// One holder loses its copy and takes no new one, so the repair goes to the
	// fourth node.
	lost := f.node(before.Holders[0])
	lose(lost)
	lost.set(func() { lost.refusePuts = true })
	var fourth *fakeNode
	for _, node := range f.nodes {
		if !holdsAccount(before.Holders, node.address.Account) {
			fourth = node
		}
	}
	// A prune runs between the upload of the new copy and its record.
	fourth.set(func() {
		fourth.onPut = func() {
			if _, err := f.store.Prune(ctx); err != nil {
				t.Error(err)
			}
		}
	})
	result, err := f.store.Repair(ctx, "one", f.addresses())
	if !errors.Is(err, ErrQuorum) || len(result.Written) != 0 || len(result.Good) != 2 {
		t.Fatalf("%+v %v", result, err)
	}
	after := f.copiesOf(t, "one")
	if len(after.Holders) != Replicas || holdsAccount(after.Holders, fourth.address.Account) {
		t.Fatalf("holders %v", after.Holders)
	}
	// The copy that landed is still known, and a later prune deletes it.
	fourth.set(func() { fourth.onPut = nil })
	if pruned, err := f.store.Prune(ctx); err != nil || pruned.Cleared != 1 || fourth.count() != 0 {
		t.Fatalf("%+v %v, %d blobs", pruned, err, fourth.count())
	}
}

func TestTheNoteOfAFailedCopyStaysForPrune(t *testing.T) {
	f := newFixture(t, 3)
	f.nodes[0].set(func() { f.nodes[0].refusePuts = true })
	f.put(t, f.store, "one", "two of three", false)
	if e := f.copiesOf(t, "one"); len(e.Holders) != WriteQuorum {
		t.Fatalf("holders %v", e.Holders)
	}
	if pruned, err := f.store.Prune(context.Background()); err != nil || pruned.Cleared != 1 {
		t.Fatalf("%+v %v", pruned, err)
	}
}
