package gateway

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

var testKeyA = []byte("0123456789abcdef0123456789abcdef")
var testKeyB = []byte("fedcba9876543210fedcba9876543210")

func digestOf(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func openRecordStoreT(t *testing.T, path string) *RecordStore {
	t.Helper()
	s, err := OpenRecordStore(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAHigherSignedAtIsKeptAndALowerOneIsRefused(t *testing.T) {
	s := openRecordStoreT(t, filepath.Join(t.TempDir(), "kept.json"))
	if err := s.Accept(7, 0, 100, testKeyA, 10, digestOf("a")); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(7, 0, 99, testKeyA, 10, digestOf("b")); !errors.Is(err, ErrStaleRecord) {
		t.Fatalf("lower signed_at: %v; want ErrStaleRecord", err)
	}
	if err := s.Accept(7, 0, 101, testKeyA, 10, digestOf("c")); err != nil {
		t.Fatalf("higher signed_at refused: %v", err)
	}
}

// RS2: the same record again is accepted after a restart; other bytes at the same
// signed_at are refused.
func TestTheSameRecordAgainIsAcceptedAndOtherBytesAtTheSameTimeAreRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kept.json")
	if err := openRecordStoreT(t, path).Accept(7, 0, 500, testKeyA, 10, digestOf("same")); err != nil {
		t.Fatal(err)
	}
	s := openRecordStoreT(t, path)
	if err := s.Accept(7, 0, 500, testKeyA, 10, digestOf("same")); err != nil {
		t.Fatalf("the same record after a restart was refused: %v", err)
	}
	if err := s.Accept(7, 0, 500, testKeyA, 10, digestOf("other")); !errors.Is(err, ErrStaleRecord) {
		t.Fatalf("other bytes at the same signed_at: %v; want ErrStaleRecord", err)
	}
}

// RS1: a record under an older key cannot reset the kept value.
func TestAnOlderKeyCannotResetTheKeptValue(t *testing.T) {
	s := openRecordStoreT(t, filepath.Join(t.TempDir(), "kept.json"))
	if err := s.Accept(7, 0, 900, testKeyA, 10, digestOf("a1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(7, 1, 1000, testKeyB, 20, digestOf("b1")); err != nil { // the key rotated: counter 1
		t.Fatalf("the new key at a higher block was refused: %v", err)
	}
	// Key A, read at block 5 (an older block), tries to set a new address.
	if err := s.Accept(7, 0, 1100, testKeyA, 5, digestOf("a2")); !errors.Is(err, ErrStaleRecord) {
		t.Fatalf("the old key reset the kept value: %v", err)
	}
	// A new key read at an equal block does not reset either.
	if err := s.Accept(7, 0, 10, testKeyA, 20, digestOf("a3")); !errors.Is(err, ErrStaleRecord) {
		t.Fatalf("a key at an equal block reset the value: %v", err)
	}
}

func TestTheKeptValueSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kept.json")
	if err := openRecordStoreT(t, path).Accept(7, 0, 500, testKeyA, 10, digestOf("x")); err != nil {
		t.Fatal(err)
	}
	s := openRecordStoreT(t, path)
	if err := s.Accept(7, 0, 499, testKeyA, 10, digestOf("y")); !errors.Is(err, ErrStaleRecord) {
		t.Fatalf("after restart a lower record was accepted: %v", err)
	}
	signed, key, block, ok := s.Kept(7)
	if !ok || signed != 500 || string(key) != string(testKeyA) || block != 10 {
		t.Fatalf("kept = %d, %x, %d, %v", signed, key, block, ok)
	}
}

func TestLeasesAreKeptApartAndForgetDropsOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kept.json")
	s := openRecordStoreT(t, path)
	_ = s.Accept(7, 0, 900, testKeyA, 10, digestOf("a"))
	_ = s.Accept(8, 0, 10, testKeyA, 10, digestOf("b"))
	if err := s.Forget(7); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := openRecordStoreT(t, path).Kept(7); ok {
		t.Fatal("a forgotten lease is still kept")
	}
	if _, _, _, ok := openRecordStoreT(t, path).Kept(8); !ok {
		t.Fatal("another lease was dropped")
	}
}

// RS3: a file that holds null, or values out of range, does not open.
func TestAFileThatHoldsNullOrBadValuesDoesNotOpen(t *testing.T) {
	cases := map[string]string{
		"not json":       "{not json",
		"null file":      "null",
		"null entry":     `{"7": null}`,
		"short key":      `{"7": {"signed_at": 1, "key_hex": "ab", "key_block": 1, "digest_hex": "` + hexZeros(32) + `"}}`,
		"bad lease name": `{"seven": {"signed_at": 1, "key_hex": "` + hexZeros(32) + `", "key_block": 1, "digest_hex": "` + hexZeros(32) + `"}}`,
	}
	for name, body := range cases {
		path := filepath.Join(t.TempDir(), "kept.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenRecordStore(path); err == nil {
			t.Fatalf("%s: opened", name)
		}
	}
}

func hexZeros(n int) string {
	b := make([]byte, n)
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*n)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

// RS5: a higher record of the same key, read at a lower block, does not lower the block the key
// is kept at, so an older key still cannot reset the value.
func TestTheSameKeyNeverLowersItsBlock(t *testing.T) {
	s := openRecordStoreT(t, filepath.Join(t.TempDir(), "kept.json"))
	if err := s.Accept(7, 0, 900, testKeyB, 20, digestOf("b1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(7, 0, 950, testKeyB, 12, digestOf("b2")); err != nil {
		t.Fatalf("a higher record of the same key was refused: %v", err)
	}
	if _, _, block, _ := s.Kept(7); block != 20 {
		t.Fatalf("the kept block went back to %d; want 20", block)
	}
	if err := s.Accept(7, 0, 1000, testKeyA, 15, digestOf("a1")); !errors.Is(err, ErrStaleRecord) {
		t.Fatalf("the older key reset the value after a lower block: %v", err)
	}
}
