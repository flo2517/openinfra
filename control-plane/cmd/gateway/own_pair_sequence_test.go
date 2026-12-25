package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/ownname"
)

// pairV1Bytes signs one version 1 declaration and returns it as the tenant tool stores it. The tool
// sends these same bytes on every call while the version 1 is held.
func (f *ownFixture) pairV1Bytes(t *testing.T, revision, expiry uint64) []byte {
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
	return f1
}

// pairSend sends a pair: the held version 1 bytes, and a version 2 at the given revision.
func (f *ownFixture) pairSend(t *testing.T, f1 []byte, name string, rev, expiry uint64) int {
	t.Helper()
	return f.pairAnswer(t, f1, name, rev, expiry).Code
}

// pairAnswer is pairSend with the whole answer.
func (f *ownFixture) pairAnswer(t *testing.T, f1 []byte, name string, rev, expiry uint64) *httptest.ResponseRecorder {
	t.Helper()
	d2 := ownname.Declaration{
		FullName: name, Lease: 7, Port: 443, Genesis: f.genesis, Key: f.tenant.PublicKey(),
		Gateway: f.gwAcct, Revision: rev, Expiry: expiry,
	}
	for i := range d2.Salt {
		d2.Salt[i] = 0x9
	}
	msg, err := d2.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	if d2.Signature, err = f.tenant.Sign(ownname.DeclarationContext, msg); err != nil {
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
	t.Logf("pair v2 revision %d answered %d %q", rev, rec.Code, rec.Body.String())
	return rec
}

// The suite's sequence on one held version 1: a 202 (the record is not seen), the record is published,
// the same bytes again with a later revision, and the answer must be 204, not 409.
func TestPairSequenceOnHeldVersionOneIsNotRefusedAfterAccept(t *testing.T) {
	unseen := &atomic.Bool{}
	unseen.Store(true)
	f := newOwnFixtureOpts(t, "127.0.0.1:443", false, ownOpts{pair: true, unseen: unseen})
	f1 := f.pairV1Bytes(t, 1, 1500)
	const name = "shop.example.com"
	if code := f.pairSend(t, f1, name, 1, 1500); code != http.StatusAccepted {
		t.Fatalf("call 1 answered %d, want 202", code)
	}
	if code := f.pairSend(t, f1, name, 2, 1500); code != http.StatusAccepted {
		t.Fatalf("call 2 answered %d, want 202", code)
	}
	unseen.Store(false)
	if code := f.pairSend(t, f1, name, 3, 1500); code != http.StatusNoContent {
		t.Fatalf("call 3 answered %d, want 204", code)
	}
}

// ownSuffixOf is the gateway's own suffix for a fixture.
func ownSuffixOf(o ownOpts) string {
	if o.suffix != "" {
		return o.suffix
	}
	return "gateway.test"
}

// The same sequence with the gateway's own suffix set to the customer's domain, as the suite sets
// --own-suffix to its zone and names the customer shop.<zone>: the name table refuses the write
// (ErrGatewayName) once the record is seen, so call 3 is refused, not accepted.
func TestPairSequenceWithTheNameUnderTheGatewaysSuffixIsRefusedOnTheAcceptedCall(t *testing.T) {
	unseen := &atomic.Bool{}
	unseen.Store(true)
	f := newOwnFixtureOpts(t, "127.0.0.1:443", false, ownOpts{pair: true, unseen: unseen, suffix: "example.com"})
	f1 := f.pairV1Bytes(t, 1, 1500)
	const name = "shop.example.com"
	if code := f.pairSend(t, f1, name, 1, 1500); code != http.StatusAccepted {
		t.Fatalf("call 1 answered %d, want 202", code)
	}
	if code := f.pairSend(t, f1, name, 2, 1500); code != http.StatusAccepted {
		t.Fatalf("call 2 answered %d, want 202", code)
	}
	unseen.Store(false)
	if code := f.pairSend(t, f1, name, 3, 1500); code != http.StatusConflict {
		t.Fatalf("call 3 answered %d, want the 409 that the name table's suffix rule gives", code)
	}
}

// pairSendOn is pairSend for another lease: the version 1 and the version 2 name that lease.
func (f *ownFixture) pairSendOn(t *testing.T, lease uint64, name string, rev, expiry uint64) int {
	t.Helper()
	d1, err := gateway.Sign(f.tenant, gateway.IngressDeclaration{
		Label: "own-pair", Lease: lease, Port: 443, Genesis: f.genesis, Gateway: f.gwAcct, Revision: rev, Expiry: expiry,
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
		FullName: name, Lease: lease, Port: 443, Genesis: f.genesis, Key: f.tenant.PublicKey(),
		Gateway: f.gwAcct, Revision: rev, Expiry: expiry,
	}
	for i := range d2.Salt {
		d2.Salt[i] = 0x9
	}
	msg, err := d2.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	if d2.Signature, err = f.tenant.Sign(ownname.DeclarationContext, msg); err != nil {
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
	t.Logf("lease %d pair revision %d answered %d %q", lease, rev, rec.Code, rec.Body.String())
	return rec.Code
}

// The suite's row 5: lease 7 is accepted, then a second lease of the same name, with the record seen.
func TestASecondLeaseOfTheSameNameIsAcceptedOnceTheRecordIsSeen(t *testing.T) {
	unseen := &atomic.Bool{}
	unseen.Store(false)
	f := newOwnFixtureOpts(t, "127.0.0.1:443", false, ownOpts{pair: true, unseen: unseen})
	const name = "shop.example.com"
	if code := f.pairSendOn(t, 7, name, 1, 1500); code != http.StatusNoContent {
		t.Fatalf("lease 7 answered %d, want 204", code)
	}
	if code := f.pairSendOn(t, 8, name, 1, 1500); code != http.StatusNoContent {
		t.Fatalf("lease 8 answered %d, want 204", code)
	}
}

// The pair route answers with the reason of the wait, as the single route does.
func TestAPairThatWaitsSaysWhatItWaitsFor(t *testing.T) {
	unseen := &atomic.Bool{}
	unseen.Store(true)
	f := newOwnFixtureOpts(t, "127.0.0.1:443", false, ownOpts{pair: true, unseen: unseen})
	rec := f.pairAnswer(t, f.pairV1Bytes(t, 1, 1500), "shop.example.com", 1, 1500)
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), "record is not on the resolvers yet") {
		t.Fatalf("answered %d %q, want 202 with the reason", rec.Code, rec.Body.String())
	}
}
