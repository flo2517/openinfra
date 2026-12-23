package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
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
	in, e := NewIntake(c, d, func(context.Context) (string, uint64, error) { return "0xabc", head, err })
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
	in, err := NewIntake(c, NewDeclared(), func(context.Context) (string, uint64, error) { return "0x1", 1, nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"0.0.0.0:0", "192.0.2.10:0", ":0", "[2001:db8::1]:0"} {
		if _, err := in.Listen(addr); err != ErrIntakeNotLoopback {
			t.Fatalf("%s: err = %v; want ErrIntakeNotLoopback", addr, err)
		}
	}
	ln, err := in.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
}

// A listener whose own address is not loopback is refused even when the text it
// was given looked fine: Serve checks the address the listener has.
type fakeListener struct{ addr net.Addr }

func (f fakeListener) Accept() (net.Conn, error) { return nil, errors.New("unused") }
func (f fakeListener) Close() error              { return nil }
func (f fakeListener) Addr() net.Addr            { return f.addr }

func TestServeRefusesAListenerThatIsNotLoopback(t *testing.T) {
	c, _, _, _, _ := callerFixture(t, activeFacts())
	in, _ := NewIntake(c, NewDeclared(), func(context.Context) (string, uint64, error) { return "0x1", 1, nil })
	err := in.Serve(context.Background(), fakeListener{addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 8080}})
	if err != ErrIntakeNotLoopback {
		t.Fatalf("err = %v; want ErrIntakeNotLoopback", err)
	}
}

// The chain is read once per request, and the lease read sees the same head.
func TestTheLeaseReadUsesTheRequestsHead(t *testing.T) {
	c, leases, decl, _, _ := callerFixture(t, activeFacts())
	in, _ := NewIntake(c, NewDeclared(), func(context.Context) (string, uint64, error) { return "0xfeed", 100, nil })
	_ = post(t, in, wireOf(decl))
	if got := leases.lastHead(); got != "0xfeed" {
		t.Fatalf("lease read at %q; want the request's head 0xfeed", got)
	}
}

// A full intake answers 503 at once instead of reading the chain more.
func TestAFullIntakeAnswers503AtOnce(t *testing.T) {
	c, _, decl, _, _ := callerFixture(t, activeFacts())
	release := make(chan struct{})
	entered := make(chan struct{}, maxIntakeInFlight)
	in, _ := NewIntake(c, NewDeclared(), func(context.Context) (string, uint64, error) {
		entered <- struct{}{}
		<-release
		return "0x1", 100, nil
	})
	done := make(chan struct{}, maxIntakeInFlight)
	for i := 0; i < maxIntakeInFlight; i++ {
		go func() {
			_ = post(t, in, wireOf(decl))
			done <- struct{}{}
		}()
	}
	for i := 0; i < maxIntakeInFlight; i++ {
		<-entered
	}
	if rec := post(t, in, wireOf(decl)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d with the intake full; want 503", rec.Code)
	}
	close(release)
	for i := 0; i < maxIntakeInFlight; i++ {
		<-done
	}
}

func TestTheServerHasTimeouts(t *testing.T) {
	if intakeReadTimeout <= 0 || intakeReqTimeout <= 0 || intakeIdleTimeout <= 0 {
		t.Fatal("the intake has no timeouts")
	}
}

func TestDataAfterTheDeclarationIsRefused(t *testing.T) {
	c, _, decl, _, _ := callerFixture(t, activeFacts())
	in := intakeFor(t, c, NewDeclared(), 100, nil)
	if rec := post(t, in, append(wireOf(decl), []byte(" {}")...)); rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d; want 400", rec.Code)
	}
}

// GI4: a chain error in the lease read answers 503, not 409.
func TestAChainErrorInTheLeaseReadAnswers503(t *testing.T) {
	c, leases, decl, _, _ := callerFixture(t, activeFacts())
	leases.err = errors.New("lease read failed")
	in := intakeFor(t, c, NewDeclared(), 100, nil)
	if rec := post(t, in, wireOf(decl)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d for a failed chain read; want 503", rec.Code)
	}
}

// GI4: a declaration that is refused still answers 409.
func TestARefusedDeclarationStillAnswers409(t *testing.T) {
	c, _, decl, _, _ := callerFixture(t, activeFacts())
	forged := decl
	forged.Revision++
	in := intakeFor(t, c, NewDeclared(), 100, nil)
	if rec := post(t, in, wireOf(forged)); rec.Code != http.StatusConflict {
		t.Fatalf("status = %d for a forged declaration; want 409", rec.Code)
	}
}

// GC3c: the intake never decides at a head below one it has already used.
func TestTheIntakeNeverGoesBackToAnOlderHead(t *testing.T) {
	c, _, decl, _, _ := callerFixture(t, activeFacts())
	heads := []uint64{100, 99}
	i := 0
	in, _ := NewIntake(c, NewDeclared(), func(context.Context) (string, uint64, error) {
		n := heads[i]
		i++
		return "0x1", n, nil
	})
	if rec := post(t, in, wireOf(decl)); rec.Code == http.StatusServiceUnavailable {
		t.Fatal("the first request was refused")
	}
	if rec := post(t, in, wireOf(decl)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a lower head was used: status %d", rec.Code)
	}
}
