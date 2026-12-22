package hybridkem

// Interop with the TypeScript SDK (sdk/typescript/src/experimental/hpke.ts): the envelopes in
// sdk/vectors/hpke-interop-typescript.json must open here to the plaintexts TypeScript sealed. The reverse
// direction is checked by sdk/typescript/test/hpke.test.ts on sdk/vectors/hpke-interop-go.json.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenTypeScriptHPKEEnvelopes(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "sdk", "vectors", "hpke-interop-typescript.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var rows []struct {
		Name      string `json:"name"`
		Producer  string `json:"producer"`
		Seed      string `json:"seed"`
		Info      string `json:"info"`
		Plaintext string `json:"plaintext"`
		Envelope  string `json:"envelope"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(rows) == 0 {
		t.Fatal("the TypeScript HPKE interop file has no rows")
	}
	for _, row := range rows {
		if row.Producer != "typescript" {
			t.Fatalf("%s: producer %q, expected typescript", row.Name, row.Producer)
		}
		seed, _ := hex.DecodeString(row.Seed)
		info, _ := hex.DecodeString(row.Info)
		envelope, _ := hex.DecodeString(row.Envelope)
		want, _ := hex.DecodeString(row.Plaintext)
		sk, err := NewPrivateKey(seed)
		if err != nil {
			t.Fatalf("%s: seed: %v", row.Name, err)
		}
		got, err := Open(sk, info, envelope)
		if err != nil {
			t.Fatalf("%s: Go could not open the TypeScript envelope: %v", row.Name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: Go opened the TypeScript envelope to different plaintext", row.Name)
		}
	}
}
