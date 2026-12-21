package hybridkem

// Interop with the Python SDK (sdk/python/tenant_sdk/xwing.py): the Python encapsulations in
// sdk/vectors/xwing-interop-python.json must decapsulate here to the shared secrets Python
// computed, and the public keys must match. The reverse direction (Go encapsulations opened
// in Python) is checked by sdk/python/tests/test_xwing_interop.py on sdk/vectors/xwing-interop-go.json.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type xwingInteropRow struct {
	Name     string `json:"name"`
	Producer string `json:"producer"`
	Seed     string `json:"seed"`
	PK       string `json:"pk"`
	CT       string `json:"ct"`
	SS       string `json:"ss"`
}

func TestXWingOpensPythonEncapsulations(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "sdk", "vectors", "xwing-interop-python.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var rows []xwingInteropRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(rows) == 0 {
		t.Fatal("the Python interop file has no rows")
	}
	for _, row := range rows {
		if row.Producer != "python" {
			t.Fatalf("%s: producer %q, expected python", row.Name, row.Producer)
		}
		seed, _ := hex.DecodeString(row.Seed)
		ct, _ := hex.DecodeString(row.CT)
		wantSS, _ := hex.DecodeString(row.SS)
		wantPK, _ := hex.DecodeString(row.PK)
		sk, err := NewPrivateKey(seed)
		if err != nil {
			t.Fatalf("%s: seed: %v", row.Name, err)
		}
		if got := sk.PublicKey().Bytes(); string(got) != string(wantPK) {
			t.Fatalf("%s: the public key from the seed differs from Python's", row.Name)
		}
		ss, err := Decapsulate(ct, sk)
		if err != nil {
			t.Fatalf("%s: decapsulate: %v", row.Name, err)
		}
		if hex.EncodeToString(ss[:]) != hex.EncodeToString(wantSS) {
			t.Fatalf("%s: Go opened the Python ciphertext to a different shared secret", row.Name)
		}
	}
}
