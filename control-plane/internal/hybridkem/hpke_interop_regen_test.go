package hybridkem

// Regenerates sdk/vectors/hpke-interop-go.json: HPKE envelopes sealed by this package, opened in Python
// (sdk/python/tests/test_hpke_interop.py) and TypeScript (sdk/typescript/test/hpke.test.ts). Skipped unless
// OPENINFRA_REGENERATE_HPKE_INTEROP=1, because the envelopes are randomized: a regenerated file must be
// committed together with the Python and TypeScript tests passing against it.
//
//	OPENINFRA_REGENERATE_HPKE_INTEROP=1 go test ./internal/hybridkem/ -run TestRegenerateGoHPKEInterop

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRegenerateGoHPKEInterop(t *testing.T) {
	if os.Getenv("OPENINFRA_REGENERATE_HPKE_INTEROP") == "" {
		t.Skip("set OPENINFRA_REGENERATE_HPKE_INTEROP=1 to rewrite sdk/vectors/hpke-interop-go.json")
	}
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "sdk", "vectors", "hpke-interop-go.json")
	type row struct {
		Name      string `json:"name"`
		Producer  string `json:"producer"`
		Seed      string `json:"seed"`
		Info      string `json:"info"`
		Plaintext string `json:"plaintext"`
		Envelope  string `json:"envelope"`
	}
	var rows []row
	for i := 0; i < 4; i++ {
		label := string(rune('a' + i))
		digest := sha256.Sum256([]byte("hpke-interop-go-" + label))
		sk, err := NewPrivateKey(digest[:])
		if err != nil {
			t.Fatal(err)
		}
		info := []byte("openinfra-spec-envelope-v2\x00go-interop-" + label)
		plaintext := []byte("spec payload number " + string(rune('0'+i)))
		envelope, err := Seal(sk.PublicKey(), info, plaintext)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Open(sk, info, envelope); err != nil || string(got) != string(plaintext) {
			t.Fatalf("Go does not open its own envelope: %v", err)
		}
		rows = append(rows, row{
			Name: "go-seal-" + label, Producer: "go",
			Seed: hex.EncodeToString(digest[:]), Info: hex.EncodeToString(info),
			Plaintext: hex.EncodeToString(plaintext), Envelope: hex.EncodeToString(envelope),
		})
	}
	b, err := json.MarshalIndent(rows, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %d rows to %s", len(rows), path)
}
