package tenantsnapshot

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// newTestVault is a fresh vault in its own directory, for tests that only need
// Create to store a key.
func newTestVault(t *testing.T) *KeyVault {
	t.Helper()
	v, _ := newVault(t)
	return v
}

func newVault(t *testing.T) (*KeyVault, *tenantsecrets.Root) {
	t.Helper()
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	v, err := OpenKeyVault(t.TempDir(), root)
	if err != nil {
		t.Fatal(err)
	}
	return v, root
}

func TestVaultRoundTripAndNoPlaintextOnDisk(t *testing.T) {
	v, _ := newVault(t)
	id := [32]byte{1}
	dek := [32]byte{0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
		0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a}
	if err := v.Save(id, dek); err != nil {
		t.Fatal(err)
	}
	got, err := v.Load(id)
	if err != nil || got != dek {
		t.Fatalf("load: %v, equal=%v", err, got == dek)
	}
	raw, err := os.ReadFile(v.path(id))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, dek[:]) {
		t.Fatal("the DEK is stored in the clear")
	}
}

func TestEraseDestroysTheKeyAndRestoreCannotProceed(t *testing.T) {
	v, _ := newVault(t)
	id := [32]byte{2}
	dek := [32]byte{7}
	if err := v.Save(id, dek); err != nil {
		t.Fatal(err)
	}
	if err := v.Erase(id); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Load(id); !errors.Is(err, ErrKeyErased) {
		t.Fatalf("after erase: want ErrKeyErased, got %v", err)
	}
	if _, err := os.Stat(v.path(id)); !os.IsNotExist(err) {
		t.Fatal("the wrapper file is still there")
	}
	if err := v.Erase(id); err != nil {
		t.Fatalf("erase is repeatable: %v", err)
	}
}

func TestWrapperCannotBeMovedToAnotherSnapshot(t *testing.T) {
	v, _ := newVault(t)
	a, b := [32]byte{3}, [32]byte{4}
	if err := v.Save(a, [32]byte{9}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(v.path(a))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v.path(b), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Load(b); err == nil || errors.Is(err, ErrKeyErased) {
		t.Fatalf("a wrapper for snapshot A must not open for B: %v", err)
	}
}

func TestForgetErasesKeyThenRemovesObjects(t *testing.T) {
	v, _ := newVault(t)
	id := [32]byte{5}
	if err := v.Save(id, [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	removed := map[string]bool{}
	fail := PackedObjectName(id, 1) // second object fails to remove
	remove := func(_ context.Context, name string) error {
		if name == fail {
			return errors.New("node unavailable")
		}
		removed[name] = true
		return nil
	}
	// 70 chunks: two packed objects, plus manifest and signature.
	rep, err := Forget(context.Background(), v, remove, id, 70)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Load(id); !errors.Is(err, ErrKeyErased) {
		t.Fatalf("key must be erased before objects are removed: %v", err)
	}
	if !rep.KeyErased {
		t.Fatal("the report must say the key was erased")
	}
	if len(rep.ObjectsFailed) != 1 || rep.ObjectsFailed[0] != fail {
		t.Fatalf("failed = %v, want [%s]", rep.ObjectsFailed, fail)
	}
	if !removed[PackedObjectName(id, 0)] {
		t.Fatal("object 0 was not removed")
	}
	if len(rep.NotConfirmed) != len(NotConfirmed) || len(rep.NotConfirmed) == 0 {
		t.Fatal("the report must carry what could not be confirmed")
	}
}

func TestToForgetKeepsTheNewest(t *testing.T) {
	recs := []SnapshotRecord{
		{ID: [32]byte{1}, CreatedAtBlock: 10},
		{ID: [32]byte{2}, CreatedAtBlock: 30},
		{ID: [32]byte{3}, CreatedAtBlock: 20},
	}
	out := ToForget(recs, 2)
	if len(out) != 1 || out[0].ID != ([32]byte{1}) {
		t.Fatalf("keep 2 should forget the oldest, got %+v", out)
	}
	if got := ToForget(recs, 5); got != nil {
		t.Fatalf("keep more than held forgets nothing, got %+v", got)
	}
}

// A wrapper that group or others can read or write is refused, so a key file
// changed by another local user is not trusted.
func TestLoadRefusesLooseKeyFilePermissions(t *testing.T) {
	v, _ := newVault(t)
	id, dek := [32]byte{7}, [32]byte{9}
	if err := v.Save(id, dek); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o644, 0o640, 0o620, 0o602} {
		if err := os.Chmod(v.path(id), mode); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Load(id); !errors.Is(err, ErrKeyPermissions) {
			t.Fatalf("mode %o: Load = %v, want ErrKeyPermissions", mode, err)
		}
	}
	if err := os.Chmod(v.path(id), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := v.Load(id)
	if err != nil || got != dek {
		t.Fatalf("mode 0600: Load = %v, %v; want the DEK back", got, err)
	}
}

// A leftover temp file from an interrupted Save holds the same wrapper. Erase
// must destroy it too, and the restore must not open it afterwards.
func TestEraseDestroysALeftoverTempWrapper(t *testing.T) {
	v, _ := newVault(t)
	id, dek := [32]byte{5}, [32]byte{6}
	if err := v.Save(id, dek); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after the sync and before the rename: the wrapper is under
	// the temp name and the final name is gone.
	if err := os.Rename(v.path(id), v.path(id)+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := v.Erase(id); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{v.path(id), v.path(id) + ".tmp"} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s still exists after Erase (%v)", p, err)
		}
	}
	if _, err := v.Load(id); !errors.Is(err, ErrKeyErased) {
		t.Fatalf("Load after Erase = %v, want ErrKeyErased", err)
	}
}

// A secret wrapper (the secrets' label) is not a snapshot wrapper: the vault
// refuses it even under the right snapshot ID.
func TestSecretWrapperIsNotAcceptedAsASnapshotKey(t *testing.T) {
	v, root := newVault(t)
	id, dek := [32]byte{11}, [32]byte{12}
	secret, err := root.WrapDEK(id, 0, tenantsecrets.DEK(dek))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v.path(id), secret, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Load(id); err == nil {
		t.Fatal("a secret wrapper opened as a snapshot key")
	}
}

// Save refuses an ID that already has a wrapper and leaves the first one intact.
func TestSaveRefusesAnExistingSnapshotID(t *testing.T) {
	v, _ := newVault(t)
	id, first, second := [32]byte{13}, [32]byte{1}, [32]byte{2}
	if err := v.Save(id, first); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(id, second); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("second Save = %v, want ErrKeyExists", err)
	}
	got, err := v.Load(id)
	if err != nil || got != first {
		t.Fatalf("after refused Save: Load = %v, %v; want the first DEK", got, err)
	}
	if _, err := os.Stat(v.path(id) + ".tmp"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a temp wrapper was left behind (%v)", err)
	}
}

// Leftover temp wrappers from an interrupted Save are destroyed when the vault
// opens, not kept.
func TestOpenKeyVaultClearsStaleTempWrappers(t *testing.T) {
	dir := t.TempDir()
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "00ff.dek.tmp")
	if err := os.WriteFile(stale, []byte("wrapper"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenKeyVault(dir, root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stale temp wrapper still present (%v)", err)
	}
}

// Two handles save at once while a third keeps opening the vault (review U5).
// Every Save that reports success must leave a key that loads; no temp wrapper
// may be destroyed while its Save is in flight.
func TestConcurrentHandlesLoseNoKey(t *testing.T) {
	dir := t.TempDir()
	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	v1, err := OpenKeyVault(dir, root)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := OpenKeyVault(dir, root)
	if err != nil {
		t.Fatal(err)
	}
	const n = 120
	ids := make([][32]byte, 2*n)
	deks := make([][32]byte, 2*n)
	for i := range ids {
		ids[i] = [32]byte{byte(i), byte(i >> 8), 0xA5}
		deks[i] = [32]byte{byte(i), 0x5A, byte(i >> 8)}
	}
	var wg sync.WaitGroup
	failures := make(chan error, 4*n)
	save := func(v *KeyVault, from, to int) {
		defer wg.Done()
		for i := from; i < to; i++ {
			if err := v.Save(ids[i], deks[i]); err != nil {
				failures <- err
			}
		}
	}
	wg.Add(3)
	go save(v1, 0, n)
	go save(v2, n, 2*n)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			if _, err := OpenKeyVault(dir, root); err != nil {
				failures <- err
			}
		}
	}()
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Fatalf("a save or open failed under concurrency: %v", err)
	}
	for i := range ids {
		got, err := v1.Load(ids[i])
		if err != nil || got != deks[i] {
			t.Fatalf("key %d lost: load %v, equal %v", i, err, got == deks[i])
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.dek.tmp")); len(left) != 0 {
		t.Fatalf("temp wrappers left behind: %v", left)
	}
}
