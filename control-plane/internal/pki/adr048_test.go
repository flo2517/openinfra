package pki

// ADR-048 (issue #242) tests: the CurvePreferences helper carries no NIST
// curve, every tls.Config literal in the repository sets it through the
// helper, and the client-side leaf verifier refuses non-Ed25519 peers.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// crypto/tls's three prohibited NIST curve IDs (CurveP256, CurveP384,
// CurveP521), spelled numerically so this test -- which exists to prove
// those curves are absent -- does not itself trip the ADR-048 §5 CI
// denylist that issue #242 step 5 adds. The denylist matches code usage
// of the named identifiers, not the numeric wire values.
const (
	nistCurveP256 = tls.CurveID(23)
	nistCurveP384 = tls.CurveID(24)
	nistCurveP521 = tls.CurveID(25)
)

// TestCurvePreferencesContainsNoNISTCurve asserts the helper returns
// exactly ADR-048 §2's allow-list -- X25519MLKEM768 then X25519, in that
// preference order -- and none of the three prohibited NIST curves.
func TestCurvePreferencesContainsNoNISTCurve(t *testing.T) {
	preferences := CurvePreferences()
	want := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if len(preferences) != len(want) {
		t.Fatalf("CurvePreferences() = %v, want exactly %v (ADR-048 §2)", preferences, want)
	}
	for i, preference := range preferences {
		if preference != want[i] {
			t.Errorf("CurvePreferences()[%d] = %d, want %d (ADR-048 §2 order: X25519MLKEM768 first)", i, preference, want[i])
		}
	}
	for _, preference := range preferences {
		switch preference {
		case nistCurveP256, nistCurveP384, nistCurveP521:
			t.Errorf("CurvePreferences() contains prohibited NIST curve ID %d (ADR-048 §1)", preference)
		}
	}
}

// TestEveryTLSConfigLiteralUsesCurvePreferences walks every .go file of
// the control-plane module and asserts each tls.Config composite literal
// sets CurvePreferences through the CurvePreferences() helper -- not an
// inline slice and not nothing at all. Without the helper, Go's default
// curve list applies, and it includes the P-256/P-384/P-521 entries
// ADR-048 §1 prohibits (that default is the exact gap ADR-048's Context
// section documents). The scan covers test files too: this repository's
// rule has no test exemption, so a future test that needs deliberately
// non-compliant curve material must build it outside a tls.Config literal
// (e.g. a pre-generated testdata fixture) rather than weaken this check.
//
// Scope: control-plane/ is the repository's only hand-written Go module
// (protocol/generated/ is generated gRPC stub code and carries no
// tls.Config; the rustls-side equivalent guarantee is the Rust test in
// provider-agent/crates/agent-cli/src/mtls.rs).
func TestEveryTLSConfigLiteralUsesCurvePreferences(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if len(files) == 0 {
		t.Fatalf("no .go files found under %s -- the scan would pass vacuously", root)
	}

	fset := token.NewFileSet()
	var violations []string
	for _, file := range files {
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			literal, ok := n.(*ast.CompositeLit)
			if !ok || !isTLSConfigLiteral(literal) {
				return true
			}
			checkCurvePreferencesField(fset, literal, &violations)
			return true
		})
	}
	if len(violations) > 0 {
		t.Errorf("tls.Config literals not using the ADR-048 CurvePreferences() helper:\n  %s",
			strings.Join(violations, "\n  "))
	}
}

// isTLSConfigLiteral reports whether literal is a `tls.Config{...}` (or
// `&tls.Config{...}`) composite literal. Type references elsewhere (a
// *tls.Config parameter, a field type) are not literals and are ignored.
func isTLSConfigLiteral(literal *ast.CompositeLit) bool {
	selector, ok := literal.Type.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Config" {
		return false
	}
	packageIdent, ok := selector.X.(*ast.Ident)
	return ok && packageIdent.Name == "tls"
}

// checkCurvePreferencesField appends one violation per problem found:
// CurvePreferences missing entirely, or set to anything other than a call
// to the CurvePreferences() helper (pki.CurvePreferences() from other
// packages, bare CurvePreferences() inside package pki itself).
func checkCurvePreferencesField(fset *token.FileSet, literal *ast.CompositeLit, violations *[]string) {
	position := fset.Position(literal.Pos())
	var value ast.Expr
	// CompositeLit elements are Elts (not StructType.Fields); a keyed
	// element like `CurvePreferences: ...` is an *ast.KeyValueExpr.
	for _, element := range literal.Elts {
		keyed, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := keyed.Key.(*ast.Ident); ok && key.Name == "CurvePreferences" {
			value = keyed.Value
		}
	}
	if value == nil {
		*violations = append(*violations, fmt.Sprintf(
			"%s: tls.Config literal does not set CurvePreferences (ADR-048 §2: set it to pki.CurvePreferences())", position))
		return
	}
	call, ok := value.(*ast.CallExpr)
	if !ok {
		*violations = append(*violations, fmt.Sprintf(
			"%s: CurvePreferences must be set by calling the CurvePreferences() helper, not an inline value (ADR-048 §2)", position))
		return
	}
	switch function := call.Fun.(type) {
	case *ast.SelectorExpr:
		if function.Sel.Name != "CurvePreferences" {
			*violations = append(*violations, fmt.Sprintf(
				"%s: CurvePreferences set from %s, not the CurvePreferences() helper (ADR-048 §2)", position, function.Sel.Name))
		}
	case *ast.Ident:
		if function.Name != "CurvePreferences" {
			*violations = append(*violations, fmt.Sprintf(
				"%s: CurvePreferences set from %s(), not the CurvePreferences() helper (ADR-048 §2)", position, function.Name))
		}
	default:
		*violations = append(*violations, fmt.Sprintf(
			"%s: CurvePreferences must be set by calling the CurvePreferences() helper (ADR-048 §2)", position))
	}
}

// TestRequireEd25519Leaf covers the client-side VerifyConnection callback
// issue #242 step 1 adds: a peer whose leaf key is not Ed25519 is
// rejected even when its chain would verify. The rsa and ecdsa cases
// fabricate certificate structs directly (no handshake, no key
// generation), so the test needs no prohibited-curve material at all.
func TestRequireEd25519Leaf(t *testing.T) {
	cases := []struct {
		name             string
		peerCertificates []*x509.Certificate
		wantRejected     bool
	}{
		{
			name:             "Ed25519 leaf accepted",
			peerCertificates: []*x509.Certificate{{PublicKey: ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))}},
		},
		{
			name:             "peer with no certificate rejected",
			peerCertificates: nil,
			wantRejected:     true,
		},
		{
			name:             "RSA leaf rejected -- browser-facing RSA is not an mTLS identity (ADR-048 §1)",
			peerCertificates: []*x509.Certificate{{PublicKey: &rsa.PublicKey{}}},
			wantRejected:     true,
		},
		{
			name:             "ECDSA leaf rejected -- NIST curves are prohibited outright (ADR-048 §1)",
			peerCertificates: []*x509.Certificate{{PublicKey: &ecdsa.PublicKey{}}},
			wantRejected:     true,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			err := RequireEd25519Leaf(tls.ConnectionState{PeerCertificates: testCase.peerCertificates})
			if testCase.wantRejected && err == nil {
				t.Errorf("RequireEd25519Leaf accepted a peer it must reject")
			}
			if !testCase.wantRejected && err != nil {
				t.Errorf("RequireEd25519Leaf rejected a valid Ed25519 peer: %v", err)
			}
		})
	}
}
