package tenantsnapshot

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"testing"

	"github.com/openinfra/network/internal/tenantsecrets"
)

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
