package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/ownname"
)

// pairFile is the version 1 file as the tenant tool writes it.
type pairFile struct {
	Label        string `json:"label"`
	Suffix       string `json:"suffix"`
	Lease        uint64 `json:"lease"`
	Port         uint16 `json:"port"`
	Genesis      string `json:"genesis"`
	Account      string `json:"account"`
	Gateway      string `json:"gateway"`
	Revision     uint64 `json:"revision"`
	Expiry       uint64 `json:"expiry"`
	CompositeKey string `json:"composite_key"`
	Signature    string `json:"signature"`
}

// pairPost sends one pair the way the tenant tool does: the signed version 1 file, and the sealed
// version 2 declaration of the same name, framed together. It returns the gateway's answer.
func (f *ownFixture) pairPost(t *testing.T, name string, revision, expiry uint64) int {
	t.Helper()
	d1, err := gateway.Sign(f.tenant, gateway.IngressDeclaration{
		Label: "own-pair", Lease: 7, Port: 443, Genesis: f.genesis, Gateway: f.gwAcct, Revision: revision, Expiry: expiry,
	})
	if err != nil {
		t.Fatal(err)
	}
	f1, err := json.Marshal(pairFile{
		Label: d1.Label, Suffix: hex.EncodeToString(d1.Suffix[:]), Lease: d1.Lease, Port: d1.Port,
		Genesis: hex.EncodeToString(d1.Genesis[:]), Account: hex.EncodeToString(d1.Account[:]),
		Gateway: hex.EncodeToString(d1.Gateway[:]), Revision: d1.Revision, Expiry: d1.Expiry,
		CompositeKey: hex.EncodeToString(d1.CompositeKey), Signature: hex.EncodeToString(d1.Signature),
	})
	if err != nil {
		t.Fatal(err)
	}
	d2 := ownname.Declaration{
		FullName: name, Lease: 7, Port: 443, Genesis: f.genesis, Key: f.tenant.PublicKey(),
		Gateway: f.gwAcct, Revision: revision, Expiry: expiry,
	}
	for i := range d2.Salt {
		d2.Salt[i] = 0x9
	}
	msg, err := d2.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	d2.Signature, err = f.tenant.Sign(ownname.DeclarationContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := d2.Encode()
	if err != nil {
		t.Fatal(err)
	}
	body, err := gateway.EncodeOwnPair(f1, sealed)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	f.app.own.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v2/pair", bytes.NewReader(body)))
	return rec.Code
}

// The pair route is off unless --own-pair is given: a pair is answered 404.
func TestPairRouteIsOffUnlessTheCommandTurnsItOn(t *testing.T) {
	f := newOwnFixture(t)
	if code := f.pairPost(t, "shop.example.com", 1, 1500); code != http.StatusNotFound {
		t.Fatalf("pair with the route off answered %d, want 404", code)
	}
}

// Through the gateway's own wiring (wire, as the command calls it), a pair is answered 202 while the
// gateway has not seen the record, and 204 once it has: the tenant tool's sequence, end to end.
func TestPairRouteIsWiredThroughTheGatewayCommand(t *testing.T) {
	unseen := &atomic.Bool{}
	unseen.Store(true)
	f := newOwnFixtureOpts(t, "127.0.0.1:443", false, ownOpts{pair: true, unseen: unseen})
	if code := f.pairPost(t, "shop.example.com", 1, 1500); code != http.StatusAccepted {
		t.Fatalf("pair before the record is seen answered %d, want 202", code)
	}
	unseen.Store(false)
	if code := f.pairPost(t, "shop.example.com", 1, 1500); code != http.StatusNoContent {
		t.Fatalf("pair after the record is seen answered %d, want 204", code)
	}
}
