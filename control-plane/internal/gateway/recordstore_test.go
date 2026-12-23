package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

var testKeyA = []byte("0123456789abcdef0123456789abcdef")
var testKeyB = []byte("fedcba9876543210fedcba9876543210")

func openRecordStoreT(t *testing.T, path string) *RecordStore {
	t.Helper()
	s, err := OpenRecordStore(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAHigherSignedAtIsKeptAndAnEqualOrLowerOneIsRefused(t *testing.T) {
	s := openRecordStoreT(t, filepath.Join(t.TempDir(), "kept.json"))
	if err := s.Accept(7, 100, testKeyA); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(7, 100, testKeyA); !errors.Is(err, ErrStaleRecord) {
		t.Fatalf("equal signed_at: %v; want ErrStaleRecord", err)
	}
	if err := s.Accept(7, 99, testKeyA); !errors.Is(err, ErrStaleRecord) {
		t.Fatalf("lower signed_at: %v; want ErrStaleRecord", err)
	}
	if err := s.Accept(7, 101, testKeyA); err != nil {
		t.Fatalf("higher signed_at refused: %v", err)
	}
}

func TestTheKeptValueSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kept.json")
	if err := openRecordStoreT(t, path).Accept(7, 500, testKeyA); err != nil {
		t.Fatal(err)
	}
	s := openRecordStoreT(t, path)
	if err := s.Accept(7, 499, testKeyA); !errors.Is(err, ErrStaleRecord) {
		t.Fatalf("after restart a lower record was accepted: %v", err)
	}
	if signed, key, ok := s.Kept(7); !ok || signed != 500 || string(key) != string(testKeyA) {
		t.Fatalf("kept = %d, %x, %v", signed, key, ok)
	}
}

func TestAChangedKeyStartsTheKeptValueAgain(t *testing.T) {
	s := openRecordStoreT(t, filepath.Join(t.TempDir(), "kept.json"))
	if err := s.Accept(7, 900, testKeyA); err != nil {
		t.Fatal(err)
	}
	// A new key for the same lease may hold a lower signed_at: the old key's value does not bind it.
	if err := s.Accept(7, 10, testKeyB); err != nil {
		t.Fatalf("a new key was refused: %v", err)
	}
}

func TestLeasesAreKeptApart(t *testing.T) {
	s := openRecordStoreT(t, filepath.Join(t.TempDir(), "kept.json"))
	if err := s.Accept(7, 900, testKeyA); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(8, 10, testKeyA); err != nil {
		t.Fatalf("another lease was refused: %v", err)
	}
}

func TestForgetDropsALeaseAndTheFileHoldsNoOtherLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kept.json")
	s := openRecordStoreT(t, path)
	_ = s.Accept(7, 900, testKeyA)
	_ = s.Accept(8, 900, testKeyA)
	if err := s.Forget(7); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := openRecordStoreT(t, path).Kept(7); ok {
		t.Fatal("a forgotten lease is still kept")
	}
	if _, _, ok := openRecordStoreT(t, path).Kept(8); !ok {
		t.Fatal("another lease was dropped")
	}
}

func TestAFileThatDoesNotReadBackIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kept.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRecordStore(path); err == nil {
		t.Fatal("a corrupt file opened as an empty store")
	}
}
