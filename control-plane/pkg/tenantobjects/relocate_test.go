package tenantobjects

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/openinfra/network/internal/storagedirectory"
)

// records is a Locator over a map: the newest record of each account.
type records map[[32]byte]struct {
	hostPort string
	signedAt uint64
}

func (r records) Locate(_ context.Context, account [32]byte) (string, uint64, error) {
	held, ok := r[account]
	if !ok {
		return "", 0, storagedirectory.ErrNoRecord
	}
	return held.hostPort, held.signedAt, nil
}

func (r records) sign(node *fakeNode, hostPort string, signedAt uint64) {
	r[node.address.Account] = struct {
		hostPort string
		signedAt uint64
	}{hostPort, signedAt}
}

// following opens the fixture's index again with a locator. private is the
// development switch: the fake nodes are on loopback.
func (f *fixture) following(t *testing.T, locator Locator, private bool) *Store {
	t.Helper()
	other := *f.store
	other.locator = locator
	dialer := &dialer{certificate: f.store.dialer.certificate, keys: f.keys, allowPrivate: private}
	other.dialer = dialer
	return &other
}

func TestARepairFollowsAMovedNodeAndCopiesNothing(t *testing.T) {
	f := newFixture(t, 4)
	ctx := context.Background()
	if _, err := f.store.Put(ctx, "a", bytes.NewReader(pattern(3000)), f.addresses()[:3], false); err != nil {
		t.Fatal(err)
	}
	moved := f.nodes[0]
	before := moved.address.String()
	moved.serve(t)
	after := moved.address.String()
	found := records{}
	found.sign(moved, moved.address.HostPort, 100)

	// Without the development switch a loopback address from a record is not
	// dialled, and the copy goes to the fourth node.
	strict := f.following(t, found, false)
	strict.indexPath = copyIndex(t, f.store.indexPath)
	result, err := strict.Repair(ctx, "a", f.addresses()[1:])
	if err != nil || len(result.Moved) != 0 || holds(f.nodes[3]) != 1 {
		t.Fatalf("a private address without the switch: %+v, %v", result, err)
	}
	lose(f.nodes[3])

	store := f.following(t, found, true)
	result, err = store.Repair(ctx, "a", f.addresses())
	if err != nil || len(result.Written) != 0 || holds(f.nodes[3]) != 0 ||
		len(result.Moved) != 1 || result.Moved[0].From != before || result.Moved[0].To != after {
		t.Fatalf("a moved node: %+v, %v", result, err)
	}
	loaded, err := store.load()
	if err != nil {
		t.Fatal(err)
	}
	if holders := loaded.Objects["a"].Holders; !slices.Contains(holders, after) || slices.Contains(holders, before) {
		t.Fatalf("holders: %v", holders)
	}
	if loaded.RecordDates[after] != 100 || loaded.Version != copiesIndexVersion {
		t.Fatalf("version %d, dates %v", loaded.Version, loaded.RecordDates)
	}

	// A record that is not newer does not replace that address.
	moved.serve(t)
	found.sign(moved, moved.address.HostPort, 100)
	result, err = store.Repair(ctx, "a", f.addresses()[1:3])
	if len(result.Moved) != 0 || !errors.Is(err, ErrQuorum) {
		t.Fatalf("a record as old: %+v, %v", result, err)
	}
	found.sign(moved, moved.address.HostPort, 101)
	if result, err = store.Repair(ctx, "a", f.addresses()[1:3]); err != nil || len(result.Moved) != 1 {
		t.Fatalf("a newer record: %+v, %v", result, err)
	}
}

func TestANewAddressIsNotTakenFromANodeWithoutTheCopy(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	if _, err := f.store.Put(ctx, "a", bytes.NewReader(pattern(3000)), f.addresses(), false); err != nil {
		t.Fatal(err)
	}
	moved := f.nodes[0]
	moved.serve(t)
	found := records{}
	found.sign(moved, moved.address.HostPort, 100)
	lose(moved)
	store := f.following(t, found, true)
	result, err := store.Repair(ctx, "a", nil)
	if !errors.Is(err, ErrQuorum) || len(result.Moved) != 0 {
		t.Fatalf("a node without the copy: %+v, %v", result, err)
	}
	// Another account's node at the address is not the holder either.
	found.sign(moved, f.nodes[1].address.HostPort, 200)
	if result, _ = store.Repair(ctx, "a", nil); len(result.Moved) != 0 {
		t.Fatalf("another node's address: %+v", result)
	}
}

func TestAHolderThatNamesAnothersAddressDoesNotHideIt(t *testing.T) {
	f := newFixture(t, 3)
	ctx := context.Background()
	f.put(t, f.store, "a", "hello", false)
	held := holderNodes(t, f, "a")
	silentOne, moved := held[0], held[1]
	silentOne.serve(t)
	moved.serve(t)
	// The first holder, in the order a repair looks, signs the address the
	// second one moved to.
	found := records{}
	found.sign(silentOne, moved.address.HostPort, 100)
	found.sign(moved, moved.address.HostPort, 100)
	result, _ := f.following(t, found, true).Repair(ctx, "a", nil)
	if len(result.Moved) != 1 || result.Moved[0].To != moved.address.String() {
		t.Fatalf("the node that did move: %+v", result)
	}
}

func TestAnAddressIsNotTriedForEveryAccountThatNamesItInOnePass(t *testing.T) {
	l := newLooks()
	now := time.Unix(1000, 0)
	at := func(n byte) look { return look{account: [32]byte{n}, target: "192.0.2.1:1"} }
	for n := byte(0); n < silentPerPass; n++ {
		if err := l.refuse(at(n), now); err != nil {
			t.Fatalf("account %d: %v", n, err)
		}
		l.failed(at(n), now)
	}
	if l.refuse(at(silentPerPass), now) == nil {
		t.Fatal("one address was tried past the bound")
	}
	if err := l.refuse(at(silentPerPass), now.Add(silentFor)); err != nil {
		t.Fatalf("an hour later, without a pass: %v", err)
	}
	l.newPass()
	if err := l.refuse(at(silentPerPass), now); err != nil {
		t.Fatalf("the next pass: %v", err)
	}
	if l.refuse(at(0), now.Add(unansweredFor-time.Second)) == nil {
		t.Fatal("an account was tried again within the day")
	}
	if err := l.refuse(at(0), now.Add(unansweredFor)); err != nil {
		t.Fatalf("after a day: %v", err)
	}
}

func TestAMoveIsNeitherSomethingToPublishNorABlockToIt(t *testing.T) {
	f := newFixture(t, 4)
	ctx := context.Background()
	chain := newFakeChain()
	f.put(t, f.store, "a", "hello", false)
	f.publish(t, f.store, chain)

	found := records{}
	store := f.following(t, found, true)
	now := time.Unix(1000, 0)
	w := &Sweeper{Store: store, Nodes: f.addresses(), Grace: time.Hour, now: func() time.Time { return now }}
	republication := &Republication{Store: store, Chain: chain, Name: "photos", Nodes: f.addresses()}
	holder := holderNodes(t, f, "a")[0]
	holder.serve(t)
	found.sign(holder, holder.address.HostPort, 100)

	if err := republication.Begin(); err != nil {
		t.Fatal(err)
	}
	report, err := w.Pass(ctx)
	if err != nil || len(report.Moved) != 1 || len(report.Short) != 0 {
		t.Fatalf("a moved node: %+v, %v", report, err)
	}
	if result, _, err := republication.End(ctx, report); result != nil || err != nil || republication.Owed() {
		t.Fatalf("a move alone: %v, %v", result, err)
	}
	if state, err := store.Status(); err != nil || state.Unpublished {
		t.Fatalf("after a move: %+v, %v", state, err)
	}

	// Moved again while a repair waits to be published: the publication is
	// still made, and another device learns the address and its date.
	other := holderNodes(t, f, "a")[1]
	lose(other)
	holder.serve(t)
	found.sign(holder, holder.address.HostPort, 101)
	if err := republication.Begin(); err != nil {
		t.Fatal(err)
	}
	if report, err = w.Pass(ctx); err != nil || len(report.Moved) != 1 || len(report.Short) != 1 {
		t.Fatalf("a move and a loss: %+v, %v", report, err)
	}
	if result, _, err := republication.End(ctx, report); result == nil || err != nil {
		t.Fatalf("the repair's publication: %v, %v", result, err)
	}
	device := f.device(t)
	if _, err := f.pull(device, chain, false); err != nil {
		t.Fatal(err)
	}
	loaded, err := device.load()
	if err != nil || loaded.RecordDates[holder.address.String()] != 101 {
		t.Fatalf("pulled dates %v, %v", loaded.RecordDates, err)
	}
}

func TestANodeIsAskedOnceForAllTheAccountsThatNameIt(t *testing.T) {
	f := newFixture(t, 2)
	ctx := context.Background()
	node := f.nodes[0]
	// Another account signs the same address with its own key: it does not take
	// the node's place.
	both := [][32]byte{f.nodes[1].address.Account, node.address.Account}
	if answer := f.store.Ask(ctx, node.address.HostPort, both); answer.Err != nil || answer.Account != node.address.Account {
		t.Fatalf("a listed tenant: %+v", answer)
	}
	node.set(func() { node.unlisted = true })
	if answer := f.store.Ask(ctx, node.address.HostPort, both); !errors.Is(answer.Err, ErrNotListed) {
		t.Fatalf("an unlisted tenant: %+v", answer)
	}
	if answer := f.store.Ask(ctx, node.address.HostPort, both[:1]); answer.Err == nil || answer.Account != [32]byte{} {
		t.Fatalf("an address its account does not serve: %+v", answer)
	}
}

func copyIndex(t *testing.T, path string) string {
	t.Helper()
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The tag covers the file's name, so the copy keeps it.
	out := filepath.Join(t.TempDir(), filepath.Base(path))
	if err := os.WriteFile(out, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}
