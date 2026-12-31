package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/gateway"
)

func signedDeclaration(t *testing.T) (gateway.IngressDeclaration, string) {
	t.Helper()
	ck, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	d, err := gateway.Sign(ck, gateway.IngressDeclaration{
		Label: "shop", Lease: 7, Port: 8080, Genesis: [32]byte{0x6e}, Gateway: [32]byte{0x67},
		Revision: 1, Expiry: 5000,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := encodeIngressFile(d)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "decl.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return d, path
}

func TestASignedDeclarationRoundTripsThroughItsFileAndVerifies(t *testing.T) {
	d, path := signedDeclaration(t)
	got, err := readIngressFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := gateway.VerifyDeclaration(got); err != nil {
		t.Fatalf("the file's declaration does not verify: %v", err)
	}
	if got.Label != d.Label || got.Lease != d.Lease || got.Port != d.Port || got.Revision != d.Revision || got.Expiry != d.Expiry {
		t.Fatalf("fields changed through the file: %+v", got)
	}
}

func TestAChangedDeclarationFileIsRefused(t *testing.T) {
	_, path := signedDeclaration(t)
	raw, _ := os.ReadFile(path)
	changed := strings.Replace(string(raw), `"port": 8080`, `"port": 9090`, 1)
	if changed == string(raw) {
		t.Fatal("the test did not change the port")
	}
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readIngressFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := gateway.VerifyDeclaration(got); err == nil {
		t.Fatal("a declaration with a changed port verified")
	}
}

func TestTheIntakeAnswersAreReadAsDocumented(t *testing.T) {
	cases := map[int]string{
		http.StatusNoContent:          "accepted and open",
		http.StatusAccepted:           "not open",
		http.StatusConflict:           "refused",
		http.StatusServiceUnavailable: "retry",
	}
	for status, want := range cases {
		if got := meaningOf(status, ""); !strings.Contains(got, want) {
			t.Fatalf("status %d reads as %q, want it to mention %q", status, got, want)
		}
	}
}

func TestTheIntakeIsReachedOnlyOverLoopbackHTTPOrHTTPS(t *testing.T) {
	if _, _, err := postIngress("http://203.0.113.9:8090", []byte("{}")); err == nil {
		t.Fatal("a non-loopback plain-http intake was used")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ingress" || r.Method != http.MethodPost {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	status, _, err := postIngress(srv.URL, []byte("{}"))
	if err != nil || status != http.StatusAccepted {
		t.Fatalf("status %d err %v", status, err)
	}
}

func TestIngressShowChecksADeclarationFileOfflineAndPrintsIt(t *testing.T) {
	d, path := signedDeclaration(t)
	stdout, _, err := capture(t, func() error { return runIngress([]string{"show", "--file", path}) })
	if err != nil {
		t.Fatalf("show refused a declaration that verifies: %v", err)
	}
	for _, want := range []string{"label:    " + d.Label, fmt.Sprintf("lease:    %d", d.Lease)} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("show did not print %q: %q", want, stdout)
		}
	}
}

func TestIngressShowRefusesAChangedDeclarationFile(t *testing.T) {
	_, path := signedDeclaration(t)
	raw, _ := os.ReadFile(path)
	changed := strings.Replace(string(raw), `"port": 8080`, `"port": 9090`, 1)
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := capture(t, func() error { return runIngress([]string{"show", "--file", path}) })
	if err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("show accepted a changed declaration: %v", err)
	}
}
