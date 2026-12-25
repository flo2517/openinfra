package providerkey

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

// v2Fixture returns a composite key and the chain state it is in force at.
func v2Fixture(t *testing.T, rotations uint64) (*compositesig.PrivateKey, [32]byte, [32]byte, ChainKey) {
	t.Helper()
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	var genesis, account [32]byte
	genesis[0], account[0] = 7, 9
	pub := key.PublicKey()
	var ed [32]byte
	copy(ed[:], pub[:32])
	return key, genesis, account, ChainKey{Present: ed, Rotations: rotations}
}

func TestV2StatementRoundTripsAndVerifies(t *testing.T) {
	key, genesis, account, chain := v2Fixture(t, 3)
	s, err := SignV2(key, genesis, account, chain.Rotations)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeV2(s)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := VerifyV2(decoded, chain, genesis, account)
	if err != nil {
		t.Fatalf("a current statement must verify: %v", err)
	}
	want := key.PublicKey()
	if string(pub) != string(want) {
		t.Fatal("verify returned another composite key")
	}
}

func TestV2IsExactlyFortyFourBytesLongerThanV1(t *testing.T) {
	key, genesis, account, chain := v2Fixture(t, 0)
	v1, err := Sign(key, genesis)
	if err != nil {
		t.Fatal(err)
	}
	v1Raw, err := Encode(v1)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := SignV2(key, genesis, account, chain.Rotations)
	if err != nil {
		t.Fatal(err)
	}
	v2Raw, err := EncodeV2(v2)
	if err != nil {
		t.Fatal(err)
	}
	if len(v2Raw) != len(v1Raw)+44 {
		t.Fatalf("v2 length %d, want v1 %d + 44", len(v2Raw), len(v1Raw))
	}
}

func TestV2RefusesVersionOneWithTheUpdateMessage(t *testing.T) {
	key, genesis, _, _ := v2Fixture(t, 0)
	v1, err := Sign(key, genesis)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Encode(v1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeV2(raw); !errors.Is(err, ErrVersion) {
		t.Fatalf("a version 1 statement: err = %v, want ErrVersion", err)
	}
}

func TestV2RefusesAnyOtherVersionWord(t *testing.T) {
	key, genesis, account, chain := v2Fixture(t, 1)
	s, err := SignV2(key, genesis, account, chain.Rotations)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeV2(s)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(raw[:4], 3)
	if _, err := DecodeV2(raw); !errors.Is(err, ErrVersion) {
		t.Fatalf("version 3: err = %v, want ErrVersion", err)
	}
}

func TestV2RefusesAnotherAccountOrGenesis(t *testing.T) {
	key, genesis, account, chain := v2Fixture(t, 2)
	s, err := SignV2(key, genesis, account, chain.Rotations)
	if err != nil {
		t.Fatal(err)
	}
	var other [32]byte
	other[0] = 0xEE
	if _, err := VerifyV2(s, chain, genesis, other); !errors.Is(err, ErrAccount) {
		t.Fatalf("another account: err = %v, want ErrAccount", err)
	}
	if _, err := VerifyV2(s, chain, other, account); !errors.Is(err, ErrGenesis) {
		t.Fatalf("another genesis: err = %v, want ErrGenesis", err)
	}
}

func TestV2RefusesTheCounterInEitherDirection(t *testing.T) {
	key, genesis, account, chain := v2Fixture(t, 2)
	s, err := SignV2(key, genesis, account, 2)
	if err != nil {
		t.Fatal(err)
	}
	lower := ChainKey{Present: chain.Present, Rotations: 3}
	higher := ChainKey{Present: chain.Present, Rotations: 1}
	if _, err := VerifyV2(s, lower, genesis, account); !errors.Is(err, ErrCounter) {
		t.Fatalf("the chain's counter is higher: err = %v, want ErrCounter", err)
	}
	if _, err := VerifyV2(s, higher, genesis, account); !errors.Is(err, ErrCounter) {
		t.Fatalf("the chain's counter is lower: err = %v, want ErrCounter", err)
	}
}

func TestV2RefusesAReplacedKey(t *testing.T) {
	key, genesis, account, chain := v2Fixture(t, 0)
	s, err := SignV2(key, genesis, account, 0)
	if err != nil {
		t.Fatal(err)
	}
	chain.Present[0] ^= 0xFF
	if _, err := VerifyV2(s, chain, genesis, account); !errors.Is(err, ErrNotChainKey) {
		t.Fatalf("a key the chain no longer shows: err = %v, want ErrNotChainKey", err)
	}
}

func TestV2SignsTheCounterSoItCannotBeEditedInPlace(t *testing.T) {
	key, genesis, account, chain := v2Fixture(t, 4)
	s, err := SignV2(key, genesis, account, chain.Rotations)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeV2(s)
	if err != nil {
		t.Fatal(err)
	}
	// Edit the counter bytes in place, and tell the chain the edited counter: the signature must still fail.
	binary.BigEndian.PutUint64(raw[4+32+32:4+32+32+8], 5)
	edited, err := DecodeV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyV2(edited, ChainKey{Present: chain.Present, Rotations: 5}, genesis, account); !errors.Is(err, ErrSignature) {
		t.Fatalf("an edited counter: err = %v, want ErrSignature", err)
	}
}

// The statement made by the Rust provider side must verify here, with its own fields. The vector is written by the Rust
// test write_rust_v2_vector (OPENINFRA_REGENERATE_RUST_STATEMENT_V2_VECTOR=1 cargo test -p agent-core) and committed. The
// key in it is a test key. This is the cross-language check: a Go-made file would prove nothing about the Rust layout.
func TestRustStatementV2VectorVerifiesInGo(t *testing.T) {
	const path = "testdata/statement_v2_rust.json"
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var vector struct {
		GenesisHex   string `json:"genesis_hex"`
		AccountHex   string `json:"account_hex"`
		Rotations    uint64 `json:"rotations"`
		Ed25519Hex   string `json:"ed25519_hex"`
		StatementHex string `json:"statement_hex"`
	}
	if err := json.Unmarshal(blob, &vector); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	raw, err := hex.DecodeString(vector.StatementHex)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := DecodeV2(raw)
	if err != nil {
		t.Fatalf("decode the Rust statement: %v", err)
	}
	var genesis, account, ed [32]byte
	gb, _ := hex.DecodeString(vector.GenesisHex)
	ab, _ := hex.DecodeString(vector.AccountHex)
	eb, _ := hex.DecodeString(vector.Ed25519Hex)
	copy(genesis[:], gb)
	copy(account[:], ab)
	copy(ed[:], eb)
	if _, err := VerifyV2(statement, ChainKey{Present: ed, Rotations: vector.Rotations}, genesis, account); err != nil {
		t.Fatalf("the Rust statement does not verify in Go: %v", err)
	}
}

// writeStatementV2Vector writes the Go side's vector, read by the Rust test the_go_made_v2_vector_verifies_in_rust.
// It runs only with OPENINFRA_REGENERATE_STATEMENT_V2_VECTOR=1.
func TestWriteGoStatementV2Vector(t *testing.T) {
	if os.Getenv("OPENINFRA_REGENERATE_STATEMENT_V2_VECTOR") != "1" {
		t.Skip("set OPENINFRA_REGENERATE_STATEMENT_V2_VECTOR=1 to write the Go side's vector")
	}
	writeStatementV2Vector(t, "testdata/statement_v2_go.json")
}

func writeStatementV2Vector(t *testing.T, path string) {
	t.Helper()
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	var genesis, account [32]byte
	for i := range genesis {
		genesis[i] = byte(i + 1)
		account[i] = byte(0xA0 + i)
	}
	const rotations = 2
	s, err := SignV2(key, genesis, account, rotations)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeV2(s)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.MarshalIndent(map[string]any{
		"genesis_hex":   hex.EncodeToString(genesis[:]),
		"account_hex":   hex.EncodeToString(account[:]),
		"rotations":     rotations,
		"ed25519_hex":   hex.EncodeToString(s.Ed25519[:]),
		"statement_hex": hex.EncodeToString(raw),
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
