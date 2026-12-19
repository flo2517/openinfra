package compositesig

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSeedFileCreateReadAndNeverOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.mldsa")
	if _, err := ReadSeedFile(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file = %v, want os.ErrNotExist", err)
	}
	first, err := LoadOrCreateSeedFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("seed file mode = %v, err %v, want 0600", info.Mode().Perm(), err)
	}
	second, err := LoadOrCreateSeedFile(path)
	if err != nil || string(first) != string(second) {
		t.Fatalf("second load = %x, %v; want the same seed", second, err)
	}
	// CreateSeedFile over an existing file leaves it alone.
	if err := CreateSeedFile(path, make([]byte, MLDSASeedSize)); err != nil {
		t.Fatal(err)
	}
	third, err := ReadSeedFile(path)
	if err != nil || string(first) != string(third) {
		t.Fatalf("seed changed after CreateSeedFile on an existing file")
	}
}

func TestReadSeedFileRefusesLooseModeWrongSizeAndNonRegular(t *testing.T) {
	dir := t.TempDir()
	loose := filepath.Join(dir, "loose")
	if err := os.WriteFile(loose, make([]byte, MLDSASeedSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSeedFile(loose); err == nil {
		t.Fatal("accepted a group-readable seed")
	}
	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, make([]byte, 5), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSeedFile(short); err == nil {
		t.Fatal("accepted a short seed")
	}
	if _, err := ReadSeedFile(dir); err == nil {
		t.Fatal("accepted a directory")
	}
}
