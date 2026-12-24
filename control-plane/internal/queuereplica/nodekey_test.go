package queuereplica

import (
	"encoding/hex"
	"errors"
	"os"
	"runtime"
	"testing"

	"github.com/openinfra/network/internal/queuestore"
)

// The node creates its own key file, mode 0600, and reloads the same key.
func TestNodeKeyCreatedOnceAndReloaded(t *testing.T) {
	path := NodeKeyPath(t.TempDir())
	a, err := InitNodeKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("the node key must be mode 0600, got %v", info.Mode().Perm())
		}
	}
	b, err := LoadNodeKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if a.PublicKey() != b.PublicKey() {
		t.Fatal("a restart must reload the same node key")
	}
}

// A file that is not a 32-byte seed is refused, never overwritten.
func TestNodeKeyRefusesAShortFile(t *testing.T) {
	path := NodeKeyPath(t.TempDir())
	if err := os.WriteFile(path, []byte("abcd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNodeKey(path); err == nil {
		t.Fatal("a short key file must be refused")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "abcd\n" {
		t.Fatal("the existing file must not be overwritten")
	}
}

// A durable, caught-up confirmation verifies under the node key; any other state
// is refused, so an unsigned reply never votes.
func TestSignConfirmationOnlyWhenDurableAndCaught(t *testing.T) {
	s, err := InitNodeKey(NodeKeyPath(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	genesis, hash := [32]byte{0x67, 0x01}, [32]byte{0xaa}
	pub := s.PublicKey()
	status, sig, err := s.SignConfirmation(genesis, pub, hash, 7, true, true)
	if err != nil || status != queuestore.StatusConfirmed {
		t.Fatalf("a durable, caught-up entry must be signed: %v", err)
	}
	if err := queuestore.ConfirmAppend(1, genesis, []queuestore.ReplicaRef{{Key: pub, Provider: pub}}, hash, 7, []queuestore.ReplicaReply{{Key: pub, EntryHash: hash, Sequence: 7, Status: status, Signature: sig}}); err != nil {
		t.Fatalf("the signed confirmation must count: %v", err)
	}
	for name, c := range map[string][2]bool{"in memory": {false, true}, "recovering": {true, false}} {
		if _, _, err := s.SignConfirmation(genesis, pub, hash, 7, c[0], c[1]); !errors.Is(err, ErrNotConfirmable) {
			t.Fatalf("%s must not be signed: %v", name, err)
		}
	}
}

// QG29: a key file open to others, or a link to one, is refused and left alone.
func TestNodeKeyRefusesWideModeAndLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	dir := t.TempDir()
	path := NodeKeyPath(dir)
	seed := make([]byte, 32)
	seed[0] = 1
	if err := os.WriteFile(path, []byte(hex.EncodeToString(seed)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNodeKey(path); err == nil {
		t.Fatal("a key file readable by others must be refused")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNodeKey(path); err != nil {
		t.Fatalf("the same key at mode 0600 must load: %v", err)
	}
	link := NodeKeyPath(t.TempDir())
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNodeKey(link); err == nil {
		t.Fatal("a link to a key must be refused")
	}
}

// QG31: the one-time init creates the key and refuses to replace it.
func TestInitNodeKeyRefusesAnExistingKey(t *testing.T) {
	path := NodeKeyPath(t.TempDir())
	first, err := InitNodeKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InitNodeKey(path); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("a second init must be refused: %v", err)
	}
	again, err := LoadNodeKey(path)
	if err != nil || again.PublicKey() != first.PublicKey() {
		t.Fatal("the refused init must leave the key as it was")
	}
}

// QG35: a load never creates a key; a missing key is an error and no file appears.
func TestLoadNeverCreatesAKey(t *testing.T) {
	path := NodeKeyPath(t.TempDir())
	if _, err := LoadNodeKey(path); err == nil {
		t.Fatal("a missing key must be an error, not a new key")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the load must not create the key file")
	}
}
