package providerkey

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The statement written by the Rust provider side (agent-core, provider_key_statement)
// must verify here: this is the cross-language check. The key is a test key.
func TestRustStatementVerifiesInGo(t *testing.T) {
	blob, err := os.ReadFile("testdata/statement_v1.json")
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var vector struct {
		GenesisHex   string `json:"genesis_hex"`
		Ed25519Hex   string `json:"ed25519_hex"`
		StatementHex string `json:"statement_hex"`
	}
	if err := json.Unmarshal(blob, &vector); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	raw, err := hex.DecodeString(vector.StatementHex)
	if err != nil {
		t.Fatalf("statement hex: %v", err)
	}
	statement, err := Decode(raw)
	if err != nil {
		t.Fatalf("decode the Rust statement: %v", err)
	}
	var genesis, ed [32]byte
	gb, _ := hex.DecodeString(vector.GenesisHex)
	eb, _ := hex.DecodeString(vector.Ed25519Hex)
	copy(genesis[:], gb)
	copy(ed[:], eb)
	if _, err := Verify(statement, ed, genesis); err != nil {
		t.Fatalf("the Rust statement does not verify in Go: %v", err)
	}
}
