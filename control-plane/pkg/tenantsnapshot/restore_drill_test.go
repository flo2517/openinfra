package tenantsnapshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// replicas is three local nodes with the write rule of ADR-055 §5.2 (w = 2) and
// a read that falls back to the next live node. It stands in for the storage
// client until the object client (#488) is on main. Nodes can be taken down.
type replicas struct {
	nodes [3]*localStore
	down  [3]bool
}

func newReplicas() *replicas {
	return &replicas{nodes: [3]*localStore{newLocalStore(), newLocalStore(), newLocalStore()}}
}

func (r *replicas) put(ctx context.Context, name string, src io.Reader) error {
	var data bytes.Buffer
	if _, err := data.ReadFrom(src); err != nil {
		return err
	}
	acks := 0
	for i, n := range r.nodes {
		if r.down[i] {
			continue
		}
		if err := n.put(ctx, name, bytes.NewReader(data.Bytes())); err != nil {
			return err
		}
		acks++
	}
	if acks < 2 {
		return fmt.Errorf("replicas: %d acknowledgements, need 2", acks)
	}
	return nil
}

func (r *replicas) get(ctx context.Context, name string) ([]byte, error) {
	for i, n := range r.nodes {
		if r.down[i] {
			continue
		}
		if b, err := n.get(ctx, name); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("replicas: %s not on any live node", name)
}

// fixtureTree builds the volume of the drill: modes, nested directories, an
// empty file, a relative symlink, and fixed mtimes so the archive is stable.
func fixtureTree(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(d, "etc", "app"), 0o750))
	must(os.MkdirAll(filepath.Join(d, "data", "sub"), 0o755))
	must(os.WriteFile(filepath.Join(d, "etc", "app", "config.toml"), []byte("name = \"drill\"\n"), 0o640))
	must(os.WriteFile(filepath.Join(d, "bin.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755))
	must(os.WriteFile(filepath.Join(d, "empty"), nil, 0o600))
	must(os.WriteFile(filepath.Join(d, "data", "sub", "big.bin"), bytes.Repeat([]byte{0xa7}, 3<<20+123), 0o644))
	must(os.Symlink("data/sub/big.bin", filepath.Join(d, "link")))
	when := time.Unix(1_700_000_000, 0)
	for _, p := range []string{"etc/app/config.toml", "bin.sh", "empty", "data/sub/big.bin"} {
		must(os.Chtimes(filepath.Join(d, p), when, when))
	}
	for _, p := range []string{"etc/app", "etc", "data/sub", "data", "."} {
		must(os.Chtimes(filepath.Join(d, p), when, when))
	}
	return d
}

func TestRestoreDrillBackupEraseRestore(t *testing.T) {
	bin := bridge(t)
	src := fixtureTree(t)
	original := rustArchive(t, bin, src) // what the volume is, byte for byte

	root, err := tenantsecrets.GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	vault, err := OpenKeyVault(t.TempDir(), root)
	if err != nil {
		t.Fatal(err)
	}
	rs := newReplicas()
	tn := makeTenant(t, 21)
	ctx := context.Background()

	// Back up: the key is saved before the first ciphertext is uploaded.
	if err := vault.Save(tn.params.SnapshotID, tn.params.DEK); err != nil {
		t.Fatal(err)
	}
	m, err := Create(ctx, newTestVault(t), rs.put, tn.params, original)
	if err != nil {
		t.Fatalf("backup: %v", err)
	}

	// The volume is lost; one node is down during the restore.
	if err := os.RemoveAll(src); err != nil {
		t.Fatal(err)
	}
	rs.down[0] = true

	dek, err := vault.Load(tn.params.SnapshotID)
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	anchor := tn.anchor()
	anchor.DEK = dek
	dst := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Restore(ctx, rs.get, anchor, dst); err != nil {
		t.Fatalf("restore: %v", err)
	}
	// Content, modes, owners, mtimes and symlinks: the re-archive must match.
	if again := rustArchive(t, bin, dst); !bytes.Equal(again, original) {
		t.Fatal("restored volume differs from the backed-up volume")
	}
	if len(m.Chunks) < 3 {
		t.Fatalf("the drill needs several chunks, have %d", len(m.Chunks))
	}

	// Erase: the key goes first, then the objects. Restore must then be refused.
	rep, err := Forget(ctx, vault, rs.delete, tn.params.SnapshotID, uint32(len(m.Chunks)))
	if err != nil {
		t.Fatalf("forget: %v", err)
	}
	if !rep.KeyErased || len(rep.ObjectsFailed) != 0 {
		t.Fatalf("erasure report: %+v", rep)
	}
	if _, err := vault.Load(tn.params.SnapshotID); !errors.Is(err, ErrKeyErased) {
		t.Fatalf("after erasure the key must be gone: %v", err)
	}
	if len(rep.NotConfirmed) == 0 {
		t.Fatal("erasure must say what it could not confirm")
	}
}

// delete removes an object from every live node. It is the drill's remove call.
func (r *replicas) delete(_ context.Context, name string) error {
	removed := 0
	for i, n := range r.nodes {
		if r.down[i] {
			continue
		}
		if _, ok := n.objs[name]; ok {
			delete(n.objs, name)
			removed++
		}
	}
	if removed == 0 {
		return errors.New("replicas: nothing to remove")
	}
	return nil
}
