package pki

// ADR-048 (issue #242, widened by issue #260 item 1) tests: the
// CurvePreferences helper carries no NIST curve, every tls.Config literal
// in the repository sets it through the helper, the VerifyConnection
// callback refuses a peer whose presented chain carries any non-Ed25519
// key (leaf OR intermediate -- whole-chain, not leaf-only), and every
// production server-side literal that requests client certificates
// enforces the Ed25519 leaf on its clients.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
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
// rejected even when its chain would verify. Issue #260 item 1 (review
// #258 follow-up) widened the check from the leaf to EVERY certificate the
// peer presents: a P-256 intermediate signing an Ed25519 leaf must be
// refused too (the intermediate's own key is the P-256 material), so the
// table below carries whole-chain cases as well as leaf cases. The rsa and
// ecdsa cases fabricate certificate structs directly (no handshake, no key
// generation), so the test needs no prohibited-curve material at all; the
// real-fixture counterpart is
// TestRequireEd25519LeafRejectsP256IntermediateUnderEd25519Leaf.
func TestRequireEd25519Leaf(t *testing.T) {
	ed25519Leaf := &x509.Certificate{PublicKey: ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))}
	cases := []struct {
		name             string
		peerCertificates []*x509.Certificate
		wantRejected     bool
	}{
		{
			name:             "Ed25519 leaf accepted",
			peerCertificates: []*x509.Certificate{ed25519Leaf},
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
		{
			name:             "whole Ed25519 chain accepted -- Ed25519 leaf under an Ed25519 intermediate (issue #260 item 1 non-regression)",
			peerCertificates: []*x509.Certificate{ed25519Leaf, {PublicKey: ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))}},
		},
		{
			name:             "ECDSA intermediate under an Ed25519 leaf rejected -- the chain walk, not a leaf-only check (issue #260 item 1)",
			peerCertificates: []*x509.Certificate{ed25519Leaf, {PublicKey: &ecdsa.PublicKey{}}},
			wantRejected:     true,
		},
		{
			name:             "RSA intermediate under an Ed25519 leaf rejected -- ADR-048 §1's RSA allowance is browser-facing certificates only",
			peerCertificates: []*x509.Certificate{ed25519Leaf, {PublicKey: &rsa.PublicKey{}}},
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

// parseCertificatePEM decodes one PEM certificate block.
func parseCertificatePEM(t *testing.T, pemData []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(pemData)
	if block == nil {
		t.Fatal("certificate PEM did not decode")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// TestRequireEd25519LeafRejectsP256IntermediateUnderEd25519Leaf is the
// real-material counterpart of the fabricated "ECDSA intermediate" table
// case: issue #260 item 1 (review #258 follow-up) -- a P-256 INTERMEDIATE
// CA signing an Ed25519 leaf must be refused, because ADR-048 §1 prohibits
// NIST curves in every certificate an OpenInfra component "accepts or
// verifies", not only in the leaf. The fixture chain is generated with
// openssl and committed to testdata/ (never built in code: the ADR-048 §5
// denylist and TestEveryTLSConfigLiteralUsesCurvePreferences' comment both
// route prohibited-curve material to testdata/) -- intermediate-p256.crt
// is a self-signed P-256 CA, leaf-under-p256-intermediate.crt is an
// Ed25519 leaf signed by it (ecdsa-with-SHA256). The test first asserts
// the fixture still IS that chain -- leaf key Ed25519, intermediate key
// ECDSA, intermediate cryptographically signs the leaf -- so the rejection
// below can only be the chain walk, never a silently broken fixture.
func TestRequireEd25519LeafRejectsP256IntermediateUnderEd25519Leaf(t *testing.T) {
	leaf, err := os.ReadFile(filepath.Join("testdata", "leaf-under-p256-intermediate.crt"))
	if err != nil {
		t.Fatalf("read leaf fixture: %v", err)
	}
	intermediatePEM, err := os.ReadFile(filepath.Join("testdata", "intermediate-p256.crt"))
	if err != nil {
		t.Fatalf("read intermediate fixture: %v", err)
	}
	leafCert := parseCertificatePEM(t, leaf)
	intermediate := parseCertificatePEM(t, intermediatePEM)

	if _, ok := leafCert.PublicKey.(ed25519.PublicKey); !ok {
		t.Fatalf("fixture leaf key is %T, want Ed25519 -- the fixture stopped being the chain it must prove", leafCert.PublicKey)
	}
	if _, ok := intermediate.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("fixture intermediate key is %T, want ECDSA (the P-256 fixture material) -- the fixture stopped being the chain it must prove", intermediate.PublicKey)
	}
	if err := leafCert.CheckSignatureFrom(intermediate); err != nil {
		t.Fatalf("fixture leaf is no longer signed by the fixture intermediate (%v) -- the fixture stopped being the chain it must prove", err)
	}

	if err := RequireEd25519Leaf(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leafCert, intermediate}}); err == nil {
		t.Fatal("RequireEd25519Leaf accepted a P-256 intermediate signing an Ed25519 leaf (ADR-048 §1/§2, issue #260 item 1: verify the whole chain, not just the leaf)")
	}
}

// TestRequireEd25519LeafAcceptsWholeEd25519Chain is the non-regression
// counterpart: a complete Ed25519 chain -- the test CA's self-signed root
// over an IssueLeaf-issued leaf, the shape the bootstrap and CA-chained
// handshake tests exercise end-to-end -- passes the whole-chain walk. The
// root is included in the presented chain deliberately: the walk must
// accept every Ed25519 link at any depth, not just leaf+one.
func TestRequireEd25519LeafAcceptsWholeEd25519Chain(t *testing.T) {
	fixture := newTestCA(t)
	leafTLS, _ := leafClientCert(t, fixture.ca, "provider-a")
	leaf, err := x509.ParseCertificate(leafTLS.Certificate[0])
	if err != nil {
		t.Fatalf("parse issued leaf: %v", err)
	}
	caCert := parseCertificatePEM(t, fixture.certPEM)

	if err := RequireEd25519Leaf(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, caCert}}); err != nil {
		t.Fatalf("RequireEd25519Leaf rejected a whole-Ed25519 chain (CA root over an IssueLeaf-issued leaf): %v", err)
	}
}

// TestEveryClientAuthTLSConfigEnforcesEd25519Leaf extends the AST scan (the
// PR #258 owner review requested it to lock the server side in for the
// future) to ADR-048's other direction: every production tls.Config literal
// that requests client certificates (ClientAuth at or above
// RequestClientCert) must also set VerifyConnection to the
// pki.RequireEd25519Leaf callback. Chain verification alone does not check
// the client leaf's key type, so without it a joining client's P-256
// certificate can complete the handshake -- the exact gap both Control
// Plane server configs had before the owner-review fix (ServerTLSConfig's
// IsSelfSigned bootstrap branch admitted any well-formed self-signed
// certificate; the cmd/controlplane fallback's RequireAndVerifyClientCert +
// ClientCAs checked the chain but nothing else).
//
// Test files are exempt, deliberately: this repository's harnesses simulate
// peers on purpose -- networkvalidator's fake Agent server runs
// `ClientAuth: tls.RequireAnyClientCert` without enforcing an Ed25519
// client leaf because the rule under test there is the ChallengeClient's,
// not the harness's -- and a harness that must admit a non-Ed25519 client
// cannot add the callback without breaking its own scenario. The production
// (non-test) literals that ship are what this rule locks down; the
// CurvePreferences rule above still covers test files, because curve
// preferences have no legitimate test-only exception.
func TestEveryClientAuthTLSConfigEnforcesEd25519Leaf(t *testing.T) {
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
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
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
			checkClientAuthEnforcesEd25519Leaf(fset, literal, &violations)
			return true
		})
	}
	if len(violations) > 0 {
		t.Errorf("tls.Config literals requesting client certificates without VerifyConnection: pki.RequireEd25519Leaf (ADR-048 §1/§2):\n  %s",
			strings.Join(violations, "\n  "))
	}
}

// checkClientAuthEnforcesEd25519Leaf appends one violation when a
// tls.Config literal requests client certificates but does not set
// VerifyConnection to the RequireEd25519Leaf leaf verifier.
func checkClientAuthEnforcesEd25519Leaf(fset *token.FileSet, literal *ast.CompositeLit, violations *[]string) {
	var clientAuth, verifyConnection ast.Expr
	// CompositeLit elements are Elts (not StructType.Fields); a keyed
	// element like `ClientAuth: ...` is an *ast.KeyValueExpr.
	for _, element := range literal.Elts {
		keyed, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := keyed.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "ClientAuth":
			clientAuth = keyed.Value
		case "VerifyConnection":
			verifyConnection = keyed.Value
		}
	}
	if !requestsClientCertificates(clientAuth) {
		return
	}
	if isRequireEd25519Leaf(verifyConnection) {
		return
	}
	*violations = append(*violations, fmt.Sprintf(
		"%s: tls.Config literal requests client certificates but VerifyConnection is not pki.RequireEd25519Leaf (ADR-048 §1/§2: chain verification does not check the client leaf key type)", fset.Position(literal.Pos())))
}

// requestsClientCertificates reports whether a ClientAuth field value asks
// for client certificates: one of the four tls.ClientAuthType constants at
// or above RequestClientCert -- spelled by selector (tls.RequireAnyClientCert
// and friends), by bare identifier under an import alias, or as a raw
// ordinal ≥ 1 (RequestClientCert's value). A value the scan cannot resolve
// (a variable) is not flagged: the rule proves compliance for literal
// constants only, and no repository code sets ClientAuth from a variable.
func requestsClientCertificates(value ast.Expr) bool {
	switch typed := value.(type) {
	case *ast.SelectorExpr:
		return isClientAuthConstantAtLeastRequest(typed.Sel.Name)
	case *ast.Ident:
		return isClientAuthConstantAtLeastRequest(typed.Name)
	case *ast.BasicLit:
		if typed.Kind == token.INT {
			ordinal, err := strconv.Atoi(typed.Value)
			return err == nil && ordinal >= 1
		}
	}
	return false
}

func isClientAuthConstantAtLeastRequest(name string) bool {
	switch name {
	case "RequestClientCert", "RequireAnyClientCert", "VerifyClientCertIfGiven", "RequireAndVerifyClientCert":
		return true
	}
	return false
}

// isRequireEd25519Leaf reports whether a VerifyConnection field value is
// the RequireEd25519Leaf callback (bare identifier inside package pki,
// qualified selector elsewhere). Matching the name -- rather than merely
// "any non-nil callback" -- is the point: an arbitrary verifier proves
// nothing about the leaf key type, and a future server config that needs a
// different verifier must update this rule deliberately, not slip past it.
func isRequireEd25519Leaf(value ast.Expr) bool {
	switch typed := value.(type) {
	case *ast.Ident:
		return typed.Name == "RequireEd25519Leaf"
	case *ast.SelectorExpr:
		return typed.Sel.Name == "RequireEd25519Leaf"
	}
	return false
}
