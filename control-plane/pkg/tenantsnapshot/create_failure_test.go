package tenantsnapshot

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

// A failed upload must say what it may have stored, so that Forget can remove
// those objects and their storage deposits are not left held.
func TestFailedCreateReportsWhatItMayHaveStored(t *testing.T) {
	v, _ := newVault(t)
	dir := t.TempDir()
	// About 5 MiB of random bytes: more than one packed object.
	data := make([]byte, 5<<20)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "blob.bin"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	stream := archive(t, dir)
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	p := CreateParams{Key: key, SnapshotID: [32]byte{0x61}, DEK: [32]byte{0x62}, CommitSalt: [32]byte{0x63}, Consistency: 1}

	stored := map[string]bool{}
	puts := 0
	put := func(_ context.Context, name string, src io.Reader) error {
		puts++
		if puts == 2 {
			return errors.New("node unavailable")
		}
		if _, err := io.Copy(io.Discard, src); err != nil {
			return err
		}
		stored[name] = true
		return nil
	}
	_, err = Create(context.Background(), v, put, p, stream)

	var failed *CreateFailed
	if !errors.As(err, &failed) {
		t.Fatalf("a failed upload must report what it may have stored, got %v", err)
	}
	if failed.SnapshotID != p.SnapshotID || failed.Chunks == 0 {
		t.Fatalf("the report must name the snapshot and its chunks: %+v", failed)
	}
	if len(stored) == 0 {
		t.Fatal("the test needs at least one object stored before the failure")
	}

	removed := map[string]bool{}
	remove := func(_ context.Context, name string) error {
		removed[name] = true
		return nil
	}
	if _, err := Forget(context.Background(), v, remove, failed.SnapshotID, failed.Chunks); err != nil {
		t.Fatal(err)
	}
	for name := range stored {
		if !removed[name] {
			t.Fatalf("stored object %s was not removed", name)
		}
	}
	if _, err := v.Load(p.SnapshotID); !errors.Is(err, ErrKeyErased) {
		t.Fatalf("the key must be erased: %v", err)
	}
}
