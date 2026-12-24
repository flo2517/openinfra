package queuereplica

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// The file the agent-cli writes parses back to the certificate, and verifies under the
// provider's key. The fixture is the shared vector's first case, in the file's format.
func TestCertificateFileParsesAndVerifies(t *testing.T) {
	raw, err := os.ReadFile("testdata/replica-cert-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Cases []struct {
			Genesis, Provider, NodeKey, ProviderPub, SignatureHex string
			IssuedAt, NotAfter                                    uint64
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	v := vec.Cases[0]
	file, _ := json.Marshal(map[string]any{
		"genesis": v.Genesis, "provider": v.Provider, "node_key": v.NodeKey,
		"purpose": Purpose, "issued_at": v.IssuedAt, "not_after": v.NotAfter, "signature": v.SignatureHex,
	})
	c, err := ParseCertificate(file)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := hex.DecodeString(v.ProviderPub)
	var key [32]byte
	copy(key[:], pub)
	if err := Verify(c, c.Genesis, c.Provider, key, time.Unix(int64(v.IssuedAt), 0).Add(time.Hour)); err != nil {
		t.Fatalf("the file must verify: %v", err)
	}
}

// A short field is refused, and a certificate file open to others is refused.
func TestCertificateFileRefusals(t *testing.T) {
	if _, err := ParseCertificate([]byte(`{"genesis":"ab"}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a short field must be refused: %v", err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	path := filepath.Join(t.TempDir(), "cert.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertificate(path); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a certificate open to others must be refused: %v", err)
	}
}
