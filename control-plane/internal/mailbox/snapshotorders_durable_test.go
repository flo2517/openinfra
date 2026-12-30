package mailbox

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openDurableStore(t *testing.T, path string) *SnapshotOrderStore {
	t.Helper()
	store, err := NewDurableSnapshotOrderStore(DefaultMaxSnapshotLeases, path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func durableConsumer() ([32]byte, string) {
	var consumer [32]byte
	consumer[0] = 9
	return consumer, hex.EncodeToString(consumer[:])
}

func TestDurableHighestSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "highest")
	consumer, _ := durableConsumer()
	first := openDurableStore(t, path)
	for _, seq := range []uint64{5, 6} {
		if _, err := first.Put(7, consumer, seq, []byte("o"), 100); err != nil {
			t.Fatal(err)
		}
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second := openDurableStore(t, path)
	// The entries are gone after a restart, but the sequences used are not reusable.
	if _, err := second.Put(7, consumer, 5, []byte("other"), 100); !errors.Is(err, ErrOrderSequenceReused) {
		t.Fatalf("a sequence used before the restart = %v, want ErrOrderSequenceReused", err)
	}
	if _, err := second.Put(7, consumer, 7, []byte("o"), 100); err != nil {
		t.Fatalf("the next sequence = %v", err)
	}
}

func TestDurableRecordFailureTakesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "highest")
	consumer, _ := durableConsumer()
	store := openDurableStore(t, path)
	if err := store.highest.file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(7, consumer, 1, []byte("o"), 100); !errors.Is(err, ErrOrderHighestNotRecorded) {
		t.Fatalf("Put with the record unwritable = %v, want ErrOrderHighestNotRecorded", err)
	}
	if _, held := store.Get(7, 1); held {
		t.Fatal("an order was taken although its sequence was not recorded")
	}
	if _, ok := store.leases[7]; ok {
		t.Fatal("a lease record was created although its sequence was not recorded")
	}
}

func TestDurableOpenDropsAPartialLastLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "highest")
	consumer, c := durableConsumer()
	full := "7 " + c + " 6\n"
	if err := os.WriteFile(path, []byte(full+"7 "+c+" 9"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := openDurableStore(t, path)
	// The line for sequence 9 was never synced, so only 6 is the highest.
	if _, err := store.Put(7, consumer, 9, []byte("o"), 100); err != nil {
		t.Fatalf("sequence 9 after a partial line = %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := full + "7 " + c + " 9\n"; string(raw) != want {
		t.Fatalf("file after the open and a PUT = %q, want %q", raw, want)
	}
}

func TestDurableOpenRefusesAMalformedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "highest")
	if err := os.WriteFile(path, []byte("garbage line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDurableSnapshotOrderStore(DefaultMaxSnapshotLeases, path); err == nil {
		t.Fatal("a malformed complete line opened the store")
	}
}

func TestDurableDeleteLeaseRewritesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "highest")
	consumer, c := durableConsumer()
	store := openDurableStore(t, path)
	for _, id := range []uint64{7, 8} {
		if _, err := store.Put(id, consumer, 1, []byte("o"), 100); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.DeleteLease(7); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "8 " + c + " 1"; strings.TrimSpace(string(raw)) != want {
		t.Fatalf("file after deleting lease 7 = %q, want only %q", raw, want)
	}
}

func TestDurableRewriteFailureAfterTheRenameStopsRecording(t *testing.T) {
	path := filepath.Join(t.TempDir(), "highest")
	consumer, _ := durableConsumer()
	store := openDurableStore(t, path)
	for _, id := range []uint64{7, 8} {
		if _, err := store.Put(id, consumer, 1, []byte("o"), 100); err != nil {
			t.Fatal(err)
		}
	}
	saved := syncDirFor
	syncDirFor = func(string) error { return errors.New("folder sync failed") }
	t.Cleanup(func() { syncDirFor = saved })
	if err := store.DeleteLease(7); err == nil {
		t.Fatal("DeleteLease with the folder sync failing = nil, want an error")
	}
	if _, err := store.Put(9, consumer, 1, []byte("o"), 100); !errors.Is(err, ErrOrderHighestNotRecorded) {
		t.Fatalf("Put after a failed rewrite = %v, want ErrOrderHighestNotRecorded: the old handle must not take sequences", err)
	}
}
