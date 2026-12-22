package tenantsnapshot

import (
	"context"
	"errors"
	"io"
	"testing"
)

// Create saves the key first and refuses a reused snapshot ID in the vault,
// before anything is uploaded.
func TestCreateRefusesAReusedIDBeforeUploading(t *testing.T) {
	tn := makeTenant(t, 3)
	stream, _ := streamOf(t, ownEntries())
	vault := newTestVault(t)
	uploads := 0
	put := func(ctx context.Context, name string, src io.Reader) error {
		uploads++
		_, err := io.Copy(io.Discard, src)
		return err
	}
	if _, err := Create(context.Background(), vault, put, tn.params, stream); err != nil {
		t.Fatal(err)
	}
	first := uploads
	if _, err := Create(context.Background(), vault, put, tn.params, stream); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("second Create = %v, want ErrKeyExists", err)
	}
	if uploads != first {
		t.Fatalf("a refused Create uploaded %d objects", uploads-first)
	}
	got, err := vault.Load(tn.params.SnapshotID)
	if err != nil || got != tn.params.DEK {
		t.Fatalf("the key after a refused Create: %v, equal %v", err, got == tn.params.DEK)
	}
}

func TestCreateNeedsTheVault(t *testing.T) {
	tn := makeTenant(t, 4)
	stream, _ := streamOf(t, ownEntries())
	if _, err := Create(context.Background(), nil, func(context.Context, string, io.Reader) error { return nil }, tn.params, stream); err == nil {
		t.Fatal("Create without a vault must refuse")
	}
}

// Forget refuses a chunk count above the manifest maximum before it erases
// anything, so the key stays.
func TestForgetRefusesAChunkCountAboveTheMaximum(t *testing.T) {
	v, _ := newVault(t)
	id, dek := [32]byte{21}, [32]byte{22}
	if err := v.Save(id, dek); err != nil {
		t.Fatal(err)
	}
	removed := 0
	remove := func(context.Context, string) error { removed++; return nil }
	if _, err := Forget(context.Background(), v, remove, id, maxManifestChunks+1); err == nil {
		t.Fatal("Forget must refuse a chunk count above the manifest maximum")
	}
	if removed != 0 {
		t.Fatalf("a refused Forget removed %d objects", removed)
	}
	got, err := v.Load(id)
	if err != nil || got != dek {
		t.Fatalf("a refused Forget erased the key: %v", err)
	}
}
