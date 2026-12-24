package tenantsnapshot

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// returnVector is the shared return vector: a record the Rust side sealed (ADR-057 Amendment 8),
// written by provider-agent's ignored test `write_the_shared_return_vector`. This test runs in CI
// without any environment, so the Go opening is checked on every run.
type returnVector struct {
	DEK           string `json:"dek"`
	ChainGenesis  string `json:"chain_genesis"`
	LeaseID       uint64 `json:"lease_id"`
	SnapshotID    string `json:"snapshot_id"`
	OrderSequence uint64 `json:"order_sequence"`
	Bucket        uint32 `json:"bucket"`
	Sealed        string `json:"sealed"`
	Manifest      string `json:"manifest"`
}

func vectorBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("vector field is not hex: %v", err)
	}
	return b
}

func vectorArray32(t *testing.T, s string) [32]byte {
	t.Helper()
	b := vectorBytes(t, s)
	if len(b) != 32 {
		t.Fatalf("vector field has %d bytes, want 32", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func TestOpenReturnOpensTheSharedVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/return_vector.json")
	if err != nil {
		t.Fatalf("read the shared vector: %v", err)
	}
	var v returnVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode the shared vector: %v", err)
	}
	dek := vectorArray32(t, v.DEK)
	id := ReturnIdentity{
		ChainGenesis:  vectorArray32(t, v.ChainGenesis),
		LeaseID:       v.LeaseID,
		SnapshotID:    vectorArray32(t, v.SnapshotID),
		OrderSequence: v.OrderSequence,
	}
	sealed := vectorBytes(t, v.Sealed)
	want := vectorBytes(t, v.Manifest)

	got, err := OpenReturn(dek, id, v.Bucket, sha256.Sum256(sealed), sealed)
	if err != nil {
		t.Fatalf("the Rust-sealed vector does not open on the Go side: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("opened manifest differs from the vector's manifest")
	}

	// The same bytes refuse any other identity, and any altered byte.
	other := id
	other.OrderSequence++
	if _, err := OpenReturn(dek, other, v.Bucket, sha256.Sum256(sealed), sealed); err == nil {
		t.Fatal("the vector opened under another order sequence")
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 1
	if _, err := OpenReturn(dek, id, v.Bucket, sha256.Sum256(tampered), tampered); err == nil {
		t.Fatal("a vector with an altered byte opened")
	}
}
