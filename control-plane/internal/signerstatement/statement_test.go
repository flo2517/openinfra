package signerstatement

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

var (
	genesis = [32]byte{7}
	account = [32]byte{9}
)

func key(t *testing.T) *compositesig.PrivateKey {
	t.Helper()
	k, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func statement(issued, expires uint64) Statement {
	return Statement{Genesis: genesis, Account: account, PolicyVersion: PolicyVersion, Issued: issued, Expires: expires, Enforces: true}
}

func TestFreshStatementVerifies(t *testing.T) {
	k := key(t)
	wire, err := Encode(k, statement(1000, 2000))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(k.PublicKey()[:32], genesis, account, 1500, wire)
	if err != nil || !got.Enforces {
		t.Fatalf("want a verified enforcing statement, got %+v, %v", got, err)
	}
}

func TestRefusals(t *testing.T) {
	k := key(t)
	wire, _ := Encode(k, statement(1000, 2000))
	if _, err := Verify(k.PublicKey()[:32], genesis, account, 2000, wire); err != ErrExpired {
		t.Fatalf("expired: %v", err)
	}
	if _, err := Verify(k.PublicKey()[:32], [32]byte{8}, account, 1500, wire); err != ErrBinding {
		t.Fatalf("genesis: %v", err)
	}
	if _, err := Verify(k.PublicKey()[:32], genesis, [32]byte{8}, 1500, wire); err != ErrBinding {
		t.Fatalf("account: %v", err)
	}
	if _, err := Verify(key(t).PublicKey()[:32], genesis, account, 1500, wire); err != ErrKey {
		t.Fatalf("other key: %v", err)
	}
	if _, err := Verify(k.PublicKey()[:32], genesis, account, 1500, wire[:len(wire)-1]); err != ErrLength {
		t.Fatalf("short: %v", err)
	}
	tampered := append([]byte(nil), wire...)
	tampered[bodyLen-1] = 0
	if _, err := Verify(k.PublicKey()[:32], genesis, account, 1500, tampered); err != ErrSig {
		t.Fatalf("tampered flag: %v", err)
	}
	if _, err := Encode(k, statement(1000, 1000+MaxLifetimeSecs+1)); err != ErrLifetime {
		t.Fatalf("lifetime over an hour: %v", err)
	}
}

// TestRustSignedStatementVerifies checks a statement the Agent (Rust) signed with a fixed seed: the layout and
// the composite signature agree across the two languages.
func TestRustSignedStatementVerifies(t *testing.T) {
	wire := mustHex(t, "testdata/rust_statement.hex")
	ed := mustHex(t, "testdata/rust_ed25519.hex")
	got, err := Verify(ed, filled(7), filled(9), 1500, wire)
	if err != nil {
		t.Fatalf("the Rust statement must verify in Go: %v", err)
	}
	if got.Issued != 1000 || got.Expires != 2000 || !got.Enforces {
		t.Fatalf("fields differ from what Rust signed: %+v", got)
	}
}

func mustHex(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func filled(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}
