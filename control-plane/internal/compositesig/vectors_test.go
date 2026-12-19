package compositesig

// Cross-language known-answer vectors (ADR-050 test 2). The committed fixture
// provider-agent/crates/agent-core/testdata/composite-signature-crosslang.json
// carries, per row, a signature produced by this package
// (signature_go, deterministic ML-DSA) and one produced by the Agent's Rust
// mirror over aws-lc-rs (signature_rust). This test reproduces signature_go
// byte-for-byte and verifies both; the Rust suite does the same.
//
// Regenerate the Go half with COMPOSITESIG_REGENERATE=1 go test ./internal/compositesig
// (it keeps the existing signature_rust values); regenerate the Rust half with
// the ignored test in agent-core (see its doc comment).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type vectorRow struct {
	Name          string `json:"name"`
	ParamSet      int    `json:"param_set"`
	Seed          string `json:"seed"`
	Context       string `json:"context"`
	MessageHex    string `json:"message_hex"`
	PublicKey     string `json:"public_key"`
	ShortID       string `json:"short_id"`
	SignatureGo   string `json:"signature_go"`
	SignatureRust string `json:"signature_rust"`
}

type vectorFile struct {
	Comment string      `json:"comment"`
	Rows    []vectorRow `json:"rows"`
}

func vectorPath(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Join(filepath.Dir(thisFile), "..", "..", "..")
	return filepath.Join(repoRoot, "provider-agent", "crates", "agent-core", "testdata", "composite-signature-crosslang.json")
}

func seedOf(fill byte) []byte {
	s := make([]byte, SeedSize)
	for i := range s {
		s[i] = fill + byte(i)
	}
	return s
}

func regenerate(t *testing.T, path string) {
	t.Helper()
	prev := vectorFile{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &prev)
	}
	rust := map[string]string{}
	for _, r := range prev.Rows {
		rust[r.Name] = r.SignatureRust
	}
	specs := []struct {
		name string
		ps   ParamSet
		fill byte
		ctx  string
		msg  []byte
	}{
		{"composite65-short-message", Composite65, 0x10, "openinfra/vector/v1", []byte("openinfra composite signature vector")},
		{"composite65-empty-message", Composite65, 0x40, "openinfra/vector/v1", nil},
		{"composite87-binary-message", Composite87, 0x70, "openinfra/vector-87/v1", []byte{0x00, 0xff, 0x01, 0xfe, 0x02, 0xfd}},
		// The Agent join challenge (ADR-050 stage 1): the exact context
		// literal and signed bytes the Agent and the Control Plane share.
		{"metering-evidence", Composite65, 0xc0, "openinfra/metering/v1", append([]byte("openinfra-metering-v1\x00"), bytes.Repeat([]byte{0x33}, 40)...)},
		{"join-challenge", Composite65, 0xa0, "openinfra/join/v1", append([]byte("openinfra-join-v1\x00"), bytes.Repeat([]byte{0x5a}, 32)...)},
	}
	out := vectorFile{Comment: "ADR-050 stage 1 cross-language composite signature vectors; see compositesig vectors_test.go and agent-core composite.rs"}
	for _, s := range specs {
		k, err := NewPrivateKey(s.ps, seedOf(s.fill))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := k.sign(s.ctx, s.msg, true)
		if err != nil {
			t.Fatal(err)
		}
		id := k.ShortID()
		out.Rows = append(out.Rows, vectorRow{
			Name: s.name, ParamSet: int(s.ps), Seed: hex.EncodeToString(seedOf(s.fill)),
			Context: s.ctx, MessageHex: hex.EncodeToString(s.msg),
			PublicKey: hex.EncodeToString(k.PublicKey()), ShortID: hex.EncodeToString(id[:]),
			SignatureGo: hex.EncodeToString(sig), SignatureRust: rust[s.name],
		})
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCrossLanguageVectors(t *testing.T) {
	path := vectorPath(t)
	if os.Getenv("COMPOSITESIG_REGENERATE") == "1" {
		regenerate(t, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Rows) < 5 {
		t.Fatalf("expected at least 5 vector rows, got %d", len(f.Rows))
	}
	for _, r := range f.Rows {
		t.Run(r.Name, func(t *testing.T) {
			seed, _ := hex.DecodeString(r.Seed)
			msg, _ := hex.DecodeString(r.MessageHex)
			k, err := NewPrivateKey(ParamSet(r.ParamSet), seed)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(k.PublicKey()); got != r.PublicKey {
				t.Errorf("public key differs from vector")
			}
			id := k.ShortID()
			if got := hex.EncodeToString(id[:]); got != r.ShortID {
				t.Errorf("short id = %s, want %s", got, r.ShortID)
			}
			goSig, err := k.sign(r.Context, msg, true)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(goSig); got != r.SignatureGo {
				t.Errorf("deterministic Go signature differs from vector")
			}
			pub, _ := hex.DecodeString(r.PublicKey)
			for name, sigHex := range map[string]string{"go": r.SignatureGo, "rust": r.SignatureRust} {
				if sigHex == "" {
					t.Errorf("%s signature missing from the committed vector file", name)
					continue
				}
				sig, _ := hex.DecodeString(sigHex)
				if err := Verify(pub, r.Context, msg, sig); err != nil {
					t.Errorf("%s-produced signature rejected: %v", name, err)
				}
				// Never valid with a flipped message bit.
				bad := append(bytes.Clone(msg), 0)
				if err := Verify(pub, r.Context, bad, sig); err == nil {
					t.Errorf("%s-produced signature accepted a different message", name)
				}
			}
		})
	}
}
