package keyinforce_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/openinfra/network/internal/keyinforce"
)

// fakeReader answers every read with the same reads, and counts the calls.
type fakeReader struct {
	reads []keyinforce.Read
	calls int
}

func (f *fakeReader) ReadKeysInForce(_ context.Context, accounts [][32]byte) ([]keyinforce.Read, error) {
	f.calls++
	var out []keyinforce.Read
	for _, read := range f.reads {
		for _, account := range accounts {
			if read.Account == account {
				out = append(out, read)
			}
		}
	}
	return out, nil
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func readOf(key keyinforce.Key) keyinforce.Read {
	return keyinforce.Read{Account: key.Account, Current: key.PresentKey[:], Rotations: key.Rotations, Block: key.Block}
}

func TestSyncStoresANewerRotationTheChainShows(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	next := rotated(t, account, 1, 100)
	reader := &fakeReader{reads: []keyinforce.Read{readOf(next)}}
	if err := keyinforce.NewSyncer(store, reader, quietLogger(), time.Minute).SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if got.PresentKey != next.PresentKey || got.Rotations != 1 || got.Unknown || got.CheckedAt.IsZero() {
		t.Fatalf("after the sync: %+v, want the rotated key, counter 1, read time set", got)
	}
}

// TestASmallerCounterFromAReaderIsRefusedAndTheStoredStateStays: a node behind the chain
// shows an older counter, and the stored newer state stays in force.
func TestASmallerCounterFromAReaderIsRefusedAndTheStoredStateStays(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	newer := rotated(t, account, 2, 300)
	if err := store.Apply(ctx, newer); err != nil {
		t.Fatal(err)
	}
	older := rotated(t, account, 1, 200)
	reader := &fakeReader{reads: []keyinforce.Read{readOf(older)}}
	if err := keyinforce.NewSyncer(store, reader, quietLogger(), time.Minute).SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if got.PresentKey != newer.PresentKey || got.Rotations != 2 || got.Unknown {
		t.Fatalf("a smaller counter moved the key in force: %+v", got)
	}
}

// TestARotationThatCannotBeStoredMarksTheProviderUnknown is RA39: the chain shows a newer counter at an older
// block, which the store refuses. The provider becomes unknown, and the replaced key stays out of force.
func TestARotationThatCannotBeStoredMarksTheProviderUnknown(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	first := rotated(t, account, 1, 500)
	if err := store.Apply(ctx, first); err != nil {
		t.Fatal(err)
	}
	higher := rotated(t, account, 2, 400)
	reader := &fakeReader{reads: []keyinforce.Read{readOf(higher)}}
	if err := keyinforce.NewSyncer(store, reader, quietLogger(), time.Minute).SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Unknown {
		t.Fatal("a newer rotation that cannot be stored did not mark the provider unknown")
	}
	if got.PresentKey != first.PresentKey || got.Rotations != 1 {
		t.Fatalf("the stored key moved: %+v", got)
	}
}

// TestTheSameCounterWithAnotherKeyMarksTheProviderUnknown: two different keys cannot both be the key in force.
func TestTheSameCounterWithAnotherKeyMarksTheProviderUnknown(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	if err := store.Apply(ctx, rotated(t, account, 1, 100)); err != nil {
		t.Fatal(err)
	}
	other := rotated(t, account, 1, 100)
	reader := &fakeReader{reads: []keyinforce.Read{readOf(other)}}
	if err := keyinforce.NewSyncer(store, reader, quietLogger(), time.Minute).SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Unknown {
		t.Fatal("the same counter with another key did not mark the provider unknown")
	}
}

func TestRefreshIsLimitedPerProvider(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	reader := &fakeReader{}
	syncer := keyinforce.NewSyncer(store, reader, quietLogger(), time.Minute)
	first, err := syncer.Refresh(ctx, account)
	if err != nil || !first {
		t.Fatalf("first refresh: read %v, err %v", first, err)
	}
	second, err := syncer.Refresh(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if second {
		t.Fatal("a second refresh inside the limit made another read")
	}
	if reader.calls != 1 {
		t.Fatalf("chain reads: %d, want 1", reader.calls)
	}
}
