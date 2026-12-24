package mailbox

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// returnVector is the shared vector the Rust record code writes (sdk/vectors/snapshot-return-record.json).
type returnVector struct {
	ChainGenesisHex      string `json:"chain_genesis_hex"`
	LeaseID              uint64 `json:"lease_id"`
	SnapshotIDHex        string `json:"snapshot_id_hex"`
	OrderSequence        uint64 `json:"order_sequence"`
	ProviderAccountHex   string `json:"provider_account_hex"`
	ProviderPublicKeyHex string `json:"provider_public_key_hex"`
	EntryHex             string `json:"entry_hex"`
}

func loadReturnVector(t *testing.T) returnVector {
	t.Helper()
	raw, err := os.ReadFile("../../../sdk/vectors/snapshot-return-record.json")
	if err != nil {
		t.Fatal(err)
	}
	var v returnVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func fixed32(t *testing.T, field, h string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		t.Fatalf("%s is not 32 bytes of hex", field)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

// The Rust-built vector decodes, names the vector's chain, lease and sequence, and verifies its
// Ed25519 half under the account, as the mailbox checks it.
func TestTheRustBuiltReturnVectorIsAcceptedByTheMailboxFilter(t *testing.T) {
	v := loadReturnVector(t)
	entry, err := hex.DecodeString(v.EntryHex)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := decodeSnapshotReturn(entry)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rec.genesis != fixed32(t, "chain_genesis_hex", v.ChainGenesisHex) {
		t.Fatal("the genesis differs")
	}
	if rec.lease != v.LeaseID || rec.sequence != v.OrderSequence {
		t.Fatal("the lease or sequence differs")
	}
	account := fixed32(t, "provider_account_hex", v.ProviderAccountHex)
	pub, err := hex.DecodeString(v.ProviderPublicKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	if string(pub[:32]) != string(account[:]) {
		t.Fatal("the account is not the Ed25519 half of the composite key")
	}
	if err := rec.verifyEd25519Half(account); err != nil {
		t.Fatalf("the Ed25519 half does not verify: %v", err)
	}
}

// Changed bytes of the vector are refused: a fixed field, the signature, and a key that is not the
// provider's present key.
func TestTheReturnVectorRefusesChangedBytesAndAnotherKey(t *testing.T) {
	v := loadReturnVector(t)
	entry, _ := hex.DecodeString(v.EntryHex)
	account := fixed32(t, "provider_account_hex", v.ProviderAccountHex)

	field := append([]byte(nil), entry...)
	field[34] ^= 1 // the lease id
	if rec, err := decodeSnapshotReturn(field); err == nil && rec.verifyEd25519Half(account) == nil {
		t.Fatal("a changed lease id must not verify")
	}

	sig := append([]byte(nil), entry...)
	sig[snapshotReturnFixedLen+5] ^= 1
	if rec, err := decodeSnapshotReturn(sig); err == nil && rec.verifyEd25519Half(account) == nil {
		t.Fatal("a changed signature byte must not verify")
	}

	var other [32]byte
	other[0] = 1
	if rec, err := decodeSnapshotReturn(entry); err == nil && rec.verifyEd25519Half(other) == nil {
		t.Fatal("another key must not verify")
	}
}
