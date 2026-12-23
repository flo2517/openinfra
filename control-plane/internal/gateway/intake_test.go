package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func wireOf(d IngressDeclaration) []byte {
	j := declarationJSON{
		Label: d.Label, Suffix: hex.EncodeToString(d.Suffix[:]), Lease: d.Lease, Port: d.Port,
		Genesis: hex.EncodeToString(d.Genesis[:]), Account: hex.EncodeToString(d.Account[:]),
		Gateway: hex.EncodeToString(d.Gateway[:]), Revision: d.Revision, Expiry: d.Expiry,
		CompositeKey: hex.EncodeToString(d.CompositeKey), Signature: hex.EncodeToString(d.Signature),
	}
	b, _ := json.Marshal(j)
	return b
}

func post(t *testing.T, in *Intake, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/ingress", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	in.Handler().ServeHTTP(rec, req)
	return rec
}

func intakeFor(t *testing.T, c *IngressCaller, d *Declared, head uint64, err error) *Intake {
	t.Helper()
	in, e := NewIntake("127.0.0.1:0", c, d, func(context.Context) (uint64, error) { return head, err })
	if e != nil {
		t.Fatal(e)
	}
	return in
}

func TestAnAuthenticDeclarationIsAcceptedAndOpens(t *testing.T) {
	c, _, decl, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	in := intakeFor(t, c, joined, 100, nil)
	rec := post(t, in, wireOf(decl))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d; want 204", rec.Code)
	}
	if r := joined.routes[decl.Lease]; !r.open {
		t.Fatal("an accepted declaration did not open its route")
	}
}

func TestAForgedDeclarationIsRefusedAndOpensNothing(t *testing.T) {
	c, _, decl, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	forged := decl
	forged.Revision++ // the signature no longer covers it
	rec := post(t, intakeFor(t, c, joined, 100, nil), wireOf(forged))
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d; want 409", rec.Code)
	}
	if len(joined.routes) != 0 {
		t.Fatal("a forged declaration changed the join")
	}
}

func TestAnUnreadableHeadFailsClosed(t *testing.T) {
	c, _, decl, _, _ := callerFixture(t, activeFacts())
	joined := NewDeclared()
	rec := post(t, intakeFor(t, c, joined, 0, errors.New("node down")), wireOf(decl))
	if rec.Code != http.StatusServiceUnavailable || len(joined.routes) != 0 {
		t.Fatalf("status = %d, routes = %d; want 503 and nothing opened", rec.Code, len(joined.routes))
	}
}

func TestMalformedBodiesAreRefused(t *testing.T) {
	c, _, decl, _, _ := callerFixture(t, activeFacts())
	in := intakeFor(t, c, NewDeclared(), 100, nil)
	for name, body := range map[string][]byte{
		"not json":      []byte("{"),
		"unknown field": []byte(strings.Replace(string(wireOf(decl)), "{", `{"extra":1,`, 1)),
		"short suffix":  []byte(strings.Replace(string(wireOf(decl)), hex.EncodeToString(decl.Suffix[:]), "ab", 1)),
	} {
		if rec := post(t, in, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d; want 400", name, rec.Code)
		}
	}
}

func TestAnOversizedBodyIsRefused(t *testing.T) {
	c, _, _, _, _ := callerFixture(t, activeFacts())
	in := intakeFor(t, c, NewDeclared(), 100, nil)
	big := []byte(`{"label":"` + strings.Repeat("a", maxIntakeBody) + `"}`)
	if rec := post(t, in, big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d; want 413", rec.Code)
	}
}

func TestTheIntakeListensOnLoopbackOnly(t *testing.T) {
	c, _, _, _, _ := callerFixture(t, activeFacts())
	for _, addr := range []string{"0.0.0.0:8080", "192.0.2.10:8080", ":8080"} {
		_, err := NewIntake(addr, c, NewDeclared(), func(context.Context) (uint64, error) { return 1, nil })
		if err != ErrIntakeNotLoopback {
			t.Fatalf("%s: err = %v; want ErrIntakeNotLoopback", addr, err)
		}
	}
}
