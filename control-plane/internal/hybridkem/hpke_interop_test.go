package hybridkem

// Interop with the Python SDK (sdk/python/tenant_sdk/hpke_seal.py): the envelopes in
// sdk/vectors/hpke-interop-python.json must open here to the plaintexts Python sealed. The reverse
// direction (Go envelopes opened in Python) is checked by sdk/python/tests/test_hpke_interop.py
// on sdk/vectors/hpke-interop-go.json.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type hpkeInteropRow struct {
	Name      string `json:"name"`
	Producer  string `json:"producer"`
	Seed      string `json:"seed"`
	Info      string `json:"info"`
	Plaintext string `json:"plaintext"`
	Envelope  string `json:"envelope"`
}

func TestOpenPythonHPKEEnvelopes(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "sdk", "vectors", "hpke-interop-python.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var rows []hpkeInteropRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(rows) == 0 {
		t.Fatal("the Python HPKE interop file has no rows")
	}
	for _, row := range rows {
		if row.Producer != "python" {
			t.Fatalf("%s: producer %q, expected python", row.Name, row.Producer)
		}
		seed, _ := hex.DecodeString(row.Seed)
		info, _ := hex.DecodeString(row.Info)
		envelope, _ := hex.DecodeString(row.Envelope)
		wantPlaintext, _ := hex.DecodeString(row.Plaintext)
		sk, err := NewPrivateKey(seed)
		if err != nil {
			t.Fatalf("%s: seed: %v", row.Name, err)
		}
		got, err := Open(sk, info, envelope)
		if err != nil {
			t.Fatalf("%s: Go could not open the Python envelope: %v", row.Name, err)
		}
		if !bytes.Equal(got, wantPlaintext) {
			t.Fatalf("%s: Go opened the Python envelope to different plaintext", row.Name)
		}
	}
}
