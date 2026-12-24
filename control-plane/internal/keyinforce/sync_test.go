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

// TestAReplacedKeyIsRefusedWhenTheNewKeyIsAlreadyInTheTable is RA39: another provider already holds the new key, so the
// rotation cannot be stored. The provider is marked unknown, and its replaced key stays refused.
func TestAReplacedKeyIsRefusedWhenTheNewKeyIsAlreadyInTheTable(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	other := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	next := rotated(t, account, 1, 100)
	if _, err := pool.Exec(ctx, `UPDATE providers SET present_public_key = $1 WHERE public_key = $2`, next.PresentKey[:], other[:]); err != nil {
		t.Fatal(err)
	}
	reader := &fakeReader{reads: []keyinforce.Read{readOf(next)}}
	if err := keyinforce.NewSyncer(store, reader, quietLogger(), time.Minute).SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Unknown {
		t.Fatal("the replaced key stayed in force without a mark")
	}
}

// TestAnOlderReadDoesNotClearTheMark is RA43: a read at a smaller counter than the one the mark holds must not clear it,
// or the replaced key would be accepted again.
func TestAnOlderReadDoesNotClearTheMark(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	if err := store.MarkUnknown(ctx, account, 1, 100); err != nil {
		t.Fatal(err)
	}
	stale := readOf(keyinforce.Key{Account: account, PresentKey: account, Rotations: 0, Block: 99})
	reader := &fakeReader{reads: []keyinforce.Read{stale}}
	if err := keyinforce.NewSyncer(store, reader, quietLogger(), time.Minute).SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Unknown {
		t.Fatal("an older read cleared the unknown mark")
	}
}

// TestAFrozenHeadDoesNotMakeAKeyFresh is RA44: a read at the block already stored moves no freshness.
func TestAFrozenHeadDoesNotMakeAKeyFresh(t *testing.T) {
	ctx, open := newScratch(t)
	pool := open()
	account := insertProvider(t, ctx, pool)
	store := keyinforce.New(pool)
	key := rotated(t, account, 1, 100)
	if err := store.Apply(ctx, key); err != nil {
		t.Fatal(err)
	}
	first, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if err := store.Apply(ctx, key); err != nil {
		t.Fatal(err)
	}
	second, err := store.Current(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if !second.CheckedAt.Equal(first.CheckedAt) {
		t.Fatalf("a read at the same finalized block moved the freshness from %v to %v", first.CheckedAt, second.CheckedAt)
	}
}

// gatedReader blocks reads of one account until released, so a slow read can be held while others are made.
type gatedReader struct {
	blocked [32]byte
	release chan struct{}
}

func (g *gatedReader) ReadKeysInForce(ctx context.Context, accounts [][32]byte) ([]keyinforce.Read, error) {
	if len(accounts) == 1 && accounts[0] == g.blocked {
		select {
		case <-g.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, nil
}

// TestASlowReadDoesNotHoldUpOtherRefreshes is RA46: one slow chain read must not hold up another account's refresh,
// and a caller waiting on the slow read gives up at its own deadline.
func TestASlowReadDoesNotHoldUpOtherRefreshes(t *testing.T) {
	slow := [32]byte{1}
	other := [32]byte{2}
	reader := &gatedReader{blocked: slow, release: make(chan struct{})}
	syncer := keyinforce.NewSyncer(nil, reader, quietLogger(), 0)
	done := make(chan struct{})
	go func() {
		_, _ = syncer.Refresh(context.Background(), slow)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)

	started := time.Now()
	if _, err := syncer.Refresh(context.Background(), other); err != nil {
		t.Fatalf("another account's refresh: %v", err)
	}
	if took := time.Since(started); took > time.Second {
		t.Fatalf("another account's refresh took %v behind a slow read", took)
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := syncer.Refresh(waitCtx, slow); err == nil {
		t.Fatal("a caller waiting on the slow read did not give up at its deadline")
	}
	close(reader.release)
	<-done
}
