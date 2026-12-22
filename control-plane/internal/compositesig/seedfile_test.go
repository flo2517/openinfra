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

func TestCompositeSeedFileReadsTheFull64ByteSeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsi.seed")
	want := make([]byte, SeedSize)
	for i := range want {
		want[i] = byte(i + 1)
	}
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCompositeSeedFile(path)
	if err != nil {
		t.Fatalf("64-byte seed: %v", err)
	}
	if string(got) != string(want) {
		t.Fatal("composite seed read back differently")
	}
	if _, err := NewPrivateKey(Composite65, got); err != nil {
		t.Fatalf("the file's seed must derive a key: %v", err)
	}
}

func TestCompositeSeedFileRefusesWrongSizeAndLooseModes(t *testing.T) {
	dir := t.TempDir()
	short := filepath.Join(dir, "short.seed")
	if err := os.WriteFile(short, make([]byte, MLDSASeedSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCompositeSeedFile(short); err == nil {
		t.Fatal("a 32-byte file is not a composite seed and must be refused")
	}
	long := filepath.Join(dir, "long.seed")
	if err := os.WriteFile(long, make([]byte, SeedSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCompositeSeedFile(long); err == nil {
		t.Fatal("a file longer than the seed must be refused, not cut")
	}
	loose := filepath.Join(dir, "loose.seed")
	if err := os.WriteFile(loose, make([]byte, SeedSize), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCompositeSeedFile(loose); err == nil {
		t.Fatal("a group- or world-readable seed must be refused")
	}
}

func TestWipeZeroesTheSeedAndKeepsThePublicKey(t *testing.T) {
	seed := make([]byte, SeedSize)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	key, err := NewPrivateKey(Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey()
	key.Wipe()
	if s := key.Seed(); string(s) == string(seed) {
		t.Fatal("the held seed was not zeroed")
	}
	for _, b := range key.Seed() {
		if b != 0 {
			t.Fatal("the held seed still has non-zero bytes after Wipe")
		}
	}
	if len(pub) != Composite65.PublicKeySize() {
		t.Fatalf("public key taken before Wipe must keep its length, got %d", len(pub))
	}
}
