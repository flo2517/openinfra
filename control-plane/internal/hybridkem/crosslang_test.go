package hybridkem

// Cross-language known-answer vectors (ADR-045 §3 / ADR-050 §2 stage 0,
// issue #229 slice 2): the committed fixture file
// provider-agent/crates/agent-chain/testdata/spec-envelope-crosslang.json
// carries envelopes sealed by BOTH stacks -- `envelope_go` by this package
// (the Go standard library's crypto/hpke MLKEM768X25519) and `envelope_rust`
// by the Agent's hybridkem module (the hpke 0.15.2 crate over RustCrypto's
// ml-kem/x-wing/x25519-dalek). This test is the Go half of the pin: it opens
// the RUST-sealed envelopes with this package's Open, reproduces the Go-sealed
// ones, and pins the shared info composition and the seed->public-key
// derivation. A drift in either stack's KEM, key schedule, AEAD, or layout
// fails one of the two suites' committed-vector tests first.
//
// The file is located relative to this source file (the same repo-root
// convention the version drift tests use via runtime.Caller), never via a
// working-directory assumption.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// EnvelopeInfo / EnvelopeInfoDomain (the composition the vector file's info
// column is checked against) live in envelope_info.go -- production code the
// tenant client shares, not test-only definitions.

type crosslangRow struct {
	Name         string `json:"name"`
	Seed         string `json:"seed"`
	Genesis      string `json:"genesis"`
	LeaseID      uint64 `json:"lease_id"`
	Info         string `json:"info"`
	PlaintextHex string `json:"plaintext_hex"`
	PublicKey    string `json:"public_key"`
	EnvelopeGo   string `json:"envelope_go"`
	EnvelopeRust string `json:"envelope_rust"`
}

type crosslangFile struct {
	Rows []crosslangRow `json:"rows"`
}

// crosslangFilePath locates the committed vector file from this source file's
// own location (repo_root/provider-agent/crates/agent-chain/testdata/...),
// the same repo-root convention the blockchainbridge drift tests use.
func crosslangFilePath(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Join(filepath.Dir(thisFile), "..", "..", "..")
	return filepath.Join(repoRoot, "provider-agent", "crates", "agent-chain", "testdata", "spec-envelope-crosslang.json")
}

func loadCrosslang(t *testing.T) crosslangFile {
	t.Helper()
	raw, err := os.ReadFile(crosslangFilePath(t))
	if err != nil {
		t.Fatalf("read the cross-language vector file: %v", err)
	}
	var doc crosslangFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse the cross-language vector file: %v", err)
	}
	if len(doc.Rows) == 0 {
		t.Fatal("the cross-language vector file carries no rows")
	}
	return doc
}

// TestCrosslangRustSealedEnvelopesOpen is the inverse direction of the pin:
// the Agent's Rust stack sealed `envelope_rust`; this package must open every
// one with the row's seed and info, reproducing the committed plaintext.
func TestCrosslangRustSealedEnvelopesOpen(t *testing.T) {
	doc := loadCrosslang(t)
	for _, row := range doc.Rows {
		t.Run(row.Name, func(t *testing.T) {
			seed := mustHex(t, row.Seed)
			sk, err := NewPrivateKey(seed)
			if err != nil {
				t.Fatalf("NewPrivateKey: %v", err)
			}
			info := mustHex(t, row.Info)
			envelope := mustHex(t, row.EnvelopeRust)
			plaintext, err := Open(sk, info, envelope)
			if err != nil {
				t.Fatalf("Open of the Rust-sealed envelope: %v", err)
			}
			want := mustHex(t, row.PlaintextHex)
			if string(plaintext) != string(want) {
				t.Errorf("plaintext mismatch:\ngot  %x\nwant %x", plaintext, want)
			}
		})
	}
}

// TestCrosslangGoSealedEnvelopesRoundTrip re-opens this package's own column
// (a regeneration must never break it) and pins the shared facts on every
// row: the info composition, the seed->public-key derivation, and the
// envelope layout size.
func TestCrosslangGoSealedEnvelopesRoundTrip(t *testing.T) {
	doc := loadCrosslang(t)
	for _, row := range doc.Rows {
		t.Run(row.Name, func(t *testing.T) {
			seed := mustHex(t, row.Seed)
			sk, err := NewPrivateKey(seed)
			if err != nil {
				t.Fatalf("NewPrivateKey: %v", err)
			}
			// Key-derivation parity with the committed public key (the Rust
			// suite asserts the same equality against its own derivation).
			if got := hex.EncodeToString(sk.PublicKey().Bytes()); got != row.PublicKey {
				t.Errorf("public key derivation drift:\ngot  %s\nwant %s", got, row.PublicKey)
			}
			// Info composition parity: the row's info IS EnvelopeInfo of the
			// row's (genesis, lease_id).
			var genesis [32]byte
			gb := mustHex(t, row.Genesis)
			copy(genesis[:], gb)
			wantInfo := EnvelopeInfo(genesis, row.LeaseID)
			if got := mustHex(t, row.Info); !equalBytes(got, wantInfo) {
				t.Errorf("info composition drift:\ngot  %x\nwant %x", got, wantInfo)
			}
			// The Go column still opens (regeneration guard).
			info := mustHex(t, row.Info)
			envelope := mustHex(t, row.EnvelopeGo)
			plaintext, err := Open(sk, info, envelope)
			if err != nil {
				t.Fatalf("Open of the Go-sealed envelope: %v", err)
			}
			want := mustHex(t, row.PlaintextHex)
			if string(plaintext) != string(want) {
				t.Errorf("plaintext mismatch:\ngot  %x\nwant %x", plaintext, want)
			}
			// Layout: enc(1120) || plaintext || tag(16).
			if wantLen := EncapsulationSize + len(want) + TagSize; len(envelope) != wantLen {
				t.Errorf("envelope length %d, want %d (enc %d + plaintext %d + tag %d)",
					len(envelope), wantLen, EncapsulationSize, len(want), TagSize)
			}
		})
	}
}

// TestEnvelopeInfoIsThePinnedComposition pins the composition's bytes
// directly (domain ‖ genesis ‖ lease LE), so a change to EnvelopeInfoDomain
// or the lease encoding cannot slip through unnoticed.
func TestEnvelopeInfoIsThePinnedComposition(t *testing.T) {
	if !strings.HasPrefix(EnvelopeInfoDomain, "openinfra-spec-envelope-v2") {
		t.Errorf("domain drifted: %q", EnvelopeInfoDomain)
	}
	if len(EnvelopeInfoDomain) != len("openinfra-spec-envelope-v2")+1 || EnvelopeInfoDomain[len(EnvelopeInfoDomain)-1] != 0 {
		t.Errorf("domain must be the 26-byte string plus a NUL: %q", EnvelopeInfoDomain)
	}
	var genesis [32]byte
	genesis[0] = 0xab
	info := EnvelopeInfo(genesis, 0x0102030405060708)
	if len(info) != len(EnvelopeInfoDomain)+40 {
		t.Fatalf("info length %d, want %d", len(info), len(EnvelopeInfoDomain)+40)
	}
	if string(info[:len(EnvelopeInfoDomain)]) != EnvelopeInfoDomain {
		t.Error("domain prefix mismatch")
	}
	if !equalBytes(info[len(EnvelopeInfoDomain):len(EnvelopeInfoDomain)+32], genesis[:]) {
		t.Error("genesis mismatch")
	}
	wantID := []byte{0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01}
	if !equalBytes(info[len(EnvelopeInfoDomain)+32:], wantID) {
		t.Errorf("lease id is not the fixed 8-byte LE u64: %x", info[len(EnvelopeInfoDomain)+32:])
	}
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
