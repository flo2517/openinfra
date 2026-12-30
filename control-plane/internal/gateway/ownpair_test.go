package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
)

// pairOf builds the pair of one customer's version 1 declaration and version 2 declaration of the
// same lease: the version 1 one is signed with the customer's key, the version 2 one by the fixture.
func pairOf(t *testing.T, f *ownFixture, name string, rev1, exp1, rev2, exp2 uint64) []byte {
	t.Helper()
	return pairFrom(t, f, name, signedV1(t, f, rev1, exp1), rev2, exp2)
}

// signedV1 signs one version 1 declaration of the fixture's customer, once: the signature is
// randomised, so the digest of a declaration is only the same for the one that was signed.
func signedV1(t *testing.T, f *ownFixture, rev, exp uint64) IngressDeclaration {
	t.Helper()
	d1, err := Sign(f.priv, IngressDeclaration{Label: "shop", Lease: 7, Port: 8443, Genesis: f.genesis,
		Gateway: f.gateway, Revision: rev, Expiry: exp})
	if err != nil {
		t.Fatal(err)
	}
	return d1
}

func pairFrom(t *testing.T, f *ownFixture, name string, d1 IngressDeclaration, rev2, exp2 uint64) []byte {
	t.Helper()
	v2 := f.declarationExpiring(t, name, 7, rev2, exp2)
	body, err := EncodeOwnPair(wireOf(d1), v2)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func postTo(t *testing.T, h http.Handler, path string, body []byte) int {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
	return rec.Code
}

func TestAPairIsFramedStrictly(t *testing.T) {
	b, err := EncodeOwnPair([]byte("one"), []byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	v1, v2, err := DecodeOwnPair(b)
	if err != nil || string(v1) != "one" || string(v2) != "two" {
		t.Fatalf("round trip: %q %q %v", v1, v2, err)
	}
	for name, bad := range map[string][]byte{
		"short":           b[:5],
		"trailing":        append(append([]byte{}, b...), 0),
		"no second part":  b[:4+3],
		"huge first part": {0xff, 0xff, 0xff, 0xff},
	} {
		if _, _, err := DecodeOwnPair(bad); err == nil {
			t.Fatalf("%s pair was accepted", name)
		}
	}
}

// With the feature off the pair route does not exist, and a name opens by its version 2 alone as
// it always did.
func TestThePairRouteIsAbsentWhileThePairFeatureIsOff(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	body := pairOf(t, f, "shop.example.com", 1, 5000, 1, 5000)
	if code := postTo(t, in.Handler(), "/v2/pair", body); code != http.StatusNotFound {
		t.Fatalf("pair with the feature off: want 404, got %d", code)
	}
}

// With the feature on, a name opens with the digest of its version 1 declaration, and ends with
// the earlier of its two expiries.
func TestAPairOpensTheNameWithItsVersionOneDigest(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	name := "shop.example.com"
	d1 := signedV1(t, f, 1, 4000)
	want, err := DeclarationDigest(d1)
	if err != nil {
		t.Fatal(err)
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairFrom(t, f, name, d1, 1, 5000)); code != http.StatusNoContent {
		t.Fatalf("pair: want 204, got %d", code)
	}
	digest, _, expiry, ok := in.OwnDeclaration(name, 7)
	if !ok {
		t.Fatal("the name is not open after its pair")
	}
	if digest != want {
		t.Fatal("the name opened with another digest than its version 1 declaration")
	}
	if expiry != 4000 {
		t.Fatalf("the name ends at %d, want the earlier expiry 4000", expiry)
	}
}

// A version 2 declaration alone does not open a name while a version 1 is not held for its lease.
func TestAVersionTwoAloneWaitsForAVersionOne(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	name := "shop.example.com"
	if code := ownPost(t, in.Handler(), f.declaration(t, name, 7, 1)); code != http.StatusAccepted {
		t.Fatalf("v2 alone with no version 1: want 202, got %d", code)
	}
	if _, _, _, ok := in.OwnDeclaration(name, 7); ok {
		t.Fatal("a name opened without a version 1 declaration")
	}
}

// A withdrawal of the version 1 declaration closes the lease's names and keeps the revision
// floor: an older version 1 is refused afterwards.
func TestAVersionOneWithdrawalClosesTheNamesAndKeepsTheFloor(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	name := "shop.example.com"
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 2, 4000, 2, 5000)); code != http.StatusNoContent {
		t.Fatalf("pair: want 204, got %d", code)
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 3, 100, 3, 5000)); code != http.StatusAccepted {
		t.Fatalf("withdrawal: want 202, got %d", code)
	}
	if _, _, _, ok := in.OwnDeclaration(name, 7); ok {
		t.Fatal("the name is still open after the withdrawal of its version 1 declaration")
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 1, 4000, 1, 5000)); code != http.StatusConflict {
		t.Fatalf("an older version 1 after the withdrawal: want 409, got %d", code)
	}
}

// The same withdrawal sent again (a rerun of the tool after it settled) is answered 202,
// and the names stay closed; a different withdrawal at the same revision is still refused.
func TestTheSameVersionOneWithdrawalTwiceIsSettled(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	name := "shop.example.com"
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 2, 4000, 2, 5000)); code != http.StatusNoContent {
		t.Fatalf("pair: want 204, got %d", code)
	}
	// A rerun of the tool sends the stored bytes again, so the same body is posted twice.
	withdrawal := pairOf(t, f, name, 3, 100, 3, 5000)
	for i := 0; i < 2; i++ {
		if code := postTo(t, in.Handler(), "/v2/pair", withdrawal); code != http.StatusAccepted {
			t.Fatalf("withdrawal %d: want 202, got %d", i+1, code)
		}
	}
	if _, _, _, ok := in.OwnDeclaration(name, 7); ok {
		t.Fatal("the name is open after the repeated withdrawal")
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 3, 200, 3, 5000)); code != http.StatusConflict {
		t.Fatalf("another withdrawal at the same revision: want 409, got %d", code)
	}
}

// A renewal with a newer digest keeps the one it replaces, and both survive a restart: a renewal
// that lands during a restart still finds the digest the Agent may hold.
func TestBothVersionOneDigestsSurviveARestart(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	f.statePath = t.TempDir() + "/own-state.json"
	in := f.intake(t, true)
	name := "shop.example.com"
	old := signedV1(t, f, 1, 4000)
	oldDigest, err := DeclarationDigest(old)
	if err != nil {
		t.Fatal(err)
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairFrom(t, f, name, old, 1, 5000)); code != http.StatusNoContent {
		t.Fatalf("first pair: want 204, got %d", code)
	}
	renewed := signedV1(t, f, 2, 9000)
	newDigest, err := DeclarationDigest(renewed)
	if err != nil {
		t.Fatal(err)
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairFrom(t, f, name, renewed, 2, 9000)); code != http.StatusNoContent {
		t.Fatalf("renewal: want 204, got %d", code)
	}
	back := f.intake(t, true)
	rec, ok := back.v1[7]
	if !ok {
		t.Fatal("the version 1 declaration did not survive the restart")
	}
	if rec.Digest != hexOf(newDigest) || rec.Prev != hexOf(oldDigest) || rec.PrevExpiry != 4000 {
		t.Fatalf("after restart: digest %s prev %s (%d), want the renewed digest and the old one until 4000",
			rec.Digest, rec.Prev, rec.PrevExpiry)
	}
}

func hexOf(b [32]byte) string { return hex.EncodeToString(b[:]) }

// A withdrawal closes the lease's names without calling LeaseOver: the group's floors are not
// touched by a version 1 withdrawal.
func TestAVersionOneWithdrawalDoesNotEndTheLease(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	name := "shop.example.com"
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 2, 4000, 2, 5000)); code != http.StatusNoContent {
		t.Fatalf("pair: want 204, got %d", code)
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 3, 100, 3, 5000)); code != http.StatusAccepted {
		t.Fatalf("withdrawal: want 202, got %d", code)
	}
	if len(f.overHooks) != 0 {
		t.Fatalf("a version 1 withdrawal called LeaseOver for %v", f.overHooks)
	}
}

// After the version 1 declaration is withdrawn, a version 2 declaration alone waits: nothing in
// force answers for the lease (202), and the name stays closed.
func TestAVersionTwoAfterAWithdrawalWaits(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	name := "shop.example.com"
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 2, 4000, 2, 5000)); code != http.StatusNoContent {
		t.Fatalf("pair: want 204, got %d", code)
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 3, 100, 3, 5000)); code != http.StatusAccepted {
		t.Fatalf("withdrawal: want 202, got %d", code)
	}
	if code := ownPost(t, in.Handler(), f.declaration(t, name, 7, 4)); code != http.StatusAccepted {
		t.Fatalf("v2 after the withdrawal: want 202, got %d", code)
	}
	if _, _, _, ok := in.OwnDeclaration(name, 7); ok {
		t.Fatal("a name opened after the version 1 declaration was withdrawn")
	}
}

// The version 1 record of an ended lease is freed, so it does not count against the limits.
func TestAnEndedLeaseFreesItsVersionOneRecord(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, "shop.example.com", 1, 4000, 1, 5000)); code != http.StatusNoContent {
		t.Fatalf("pair: want 204, got %d", code)
	}
	in.LeaseEnded(7)
	in.mu.Lock()
	_, held := in.v1[7]
	in.mu.Unlock()
	if held {
		t.Fatal("the version 1 record of an ended lease is still held")
	}
}

// A signature that does not verify is refused before the head is read.
func TestAnUnsignedPairIsRefusedFirst(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	d1 := signedV1(t, f, 1, 4000)
	d1.Signature = append([]byte{}, d1.Signature...)
	d1.Signature[0] ^= 0xff
	body, err := EncodeOwnPair(wireOf(d1), f.declarationExpiring(t, "shop.example.com", 7, 1, 5000))
	if err != nil {
		t.Fatal(err)
	}
	if code := postTo(t, in.Handler(), "/v2/pair", body); code != http.StatusUnauthorized {
		t.Fatalf("unsigned version 1: want 401, got %d", code)
	}
}

// The pair feature needs the group's account: without it the intake does not start.
func TestThePairFeatureNeedsTheGroupAccount(t *testing.T) {
	f := newOwnFixture(t)
	_, err := NewOwnIntake(OwnIntakeConfig{Enabled: true, Gateway: f.gateway, OwnGenesis: f.genesis,
		Leases: f.leases, Head: func(context.Context) (string, uint64, error) { return "0x", 100, nil },
		Table: f.table, PairEnabled: true})
	if err == nil {
		t.Fatal("the pair feature started without the group's account")
	}
}

// A renewal keeps the digest it replaced, with its expiry, for the listener's one more dial; a
// first declaration has none to keep.
func TestARenewalKeepsThePreviousDigest(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	name := "shop.example.com"
	if _, _, ok := in.PreviousDigest(name, 7); ok {
		t.Fatal("a previous digest before any declaration")
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 1, 4000, 1, 5000)); code != http.StatusNoContent {
		t.Fatalf("first pair: want 204, got %d", code)
	}
	in.mu.Lock()
	first := in.v1[7].Digest
	in.mu.Unlock()
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 2, 4500, 2, 5000)); code != http.StatusNoContent {
		t.Fatalf("renewal: want 204, got %d", code)
	}
	prev, expiry, ok := in.PreviousDigest(name, 7)
	if !ok {
		t.Fatal("the renewal kept no previous digest")
	}
	if hex.EncodeToString(prev[:]) != first || expiry != 4000 {
		t.Fatalf("previous digest %x expiry %d: want %s expiry 4000", prev, expiry, first)
	}
}

// A refused pair writes one log line for its lease a minute, not one per request.
func TestARefusedPairLogsOnceAMinutePerLease(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	in.logPairRefusal(7, "refused")
	in.logPairRefusal(7, "refused")
	in.logPairRefusal(8, "refused")
	if n := strings.Count(buf.String(), "\n"); n != 2 {
		t.Fatalf("want one line per lease, got %d lines:\n%s", n, buf.String())
	}
}

// A pair read from the shared head cache is never answered below the highest head the intake has
// seen: a renewal one block later is answered, not refused with a 503.
func TestAPairAfterTheHeadMovedIsNotAnsweredFromACacheBehindIt(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	f.headNum.Store(100)
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, "shop.example.com", 1, 4000, 1, 5000)); code != http.StatusNoContent {
		t.Fatalf("first pair at head 100: want 204, got %d", code)
	}
	f.headNum.Store(101)
	// An ordinary request reads the head itself and raises the highest head to 101; the pair's
	// cache still holds 100.
	_ = ownPost(t, in.Handler(), f.declaration(t, "other.example.com", 7, 1))
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, "shop.example.com", 2, 4500, 2, 5000)); code != http.StatusNoContent {
		t.Fatalf("renewal at head 101 inside the cache window: want 204, got %d", code)
	}
}

// The refusal log is bounded: a stream of lease numbers writes at most a minute's lines, and the
// map of leases does not grow past its cap.
func TestTheRefusalLogIsBounded(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	for lease := uint64(1); lease <= 5000; lease++ {
		in.logPairRefusal(lease, "refused")
	}
	if n := strings.Count(buf.String(), "\n"); n > pairLogPerMinute {
		t.Fatalf("%d refusal lines in one minute; the cap is %d", n, pairLogPerMinute)
	}
	in.mu.Lock()
	tracked := len(in.pairLogSeen)
	in.mu.Unlock()
	if tracked > pairLogMaxLeases {
		t.Fatalf("%d leases tracked; the cap is %d", tracked, pairLogMaxLeases)
	}
}

// The own intake's server stops when its context ends, so a stopped gateway lets go of the port.
func TestTheOwnIntakeStopsWithItsContext(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- in.Serve(ctx, ln) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve after cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the own intake did not stop when its context ended")
	}
}

// A version 1 withdrawal with an expiry of 1 is a withdrawal at any head, so a gateway whose
// head is behind the tool's does not read it as an opening. The answer names the act, and a repeat of it
// answers the same way.
func TestAWithdrawalWithAnExpiryOfOneIsWithdrawnAtAnyHead(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	name := "shop.example.com"
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 2, 4000, 2, 5000)); code != http.StatusNoContent {
		t.Fatalf("pair: want 204, got %d", code)
	}
	withdrawal := pairOf(t, f, name, 3, 1, 3, 5000)
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		in.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v2/pair", bytes.NewReader(withdrawal)))
		if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), "withdrawn") {
			t.Fatalf("withdrawal %d: want 202 naming the withdrawal, got %d %q", i+1, w.Code, w.Body.String())
		}
	}
	if _, _, _, ok := in.OwnDeclaration(name, 7); ok {
		t.Fatal("the name is open after the withdrawal with an expiry of 1")
	}
}

// After the customer changed its key, a pair of the new key opens from its first revisions, whatever the
// replaced key left; a pair of the replaced key is refused.
func TestAPairFollowsTheKeyInForce(t *testing.T) {
	f := newOwnFixture(t)
	f.pairOn = true
	in := f.intake(t, true)
	name := "shop.example.com"
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, math.MaxUint64, 4000, math.MaxUint64, 5000)); code != http.StatusNoContent {
		t.Fatalf("pair before the change: want 204, got %d", code)
	}
	old := pairOf(t, f, name, math.MaxUint64, 4000, math.MaxUint64, 5000)
	next, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	f.priv = next
	copy(f.presentKey[:], next.PublicKey()[:32])
	if code := postTo(t, in.Handler(), "/v2/pair", old); code != http.StatusBadRequest {
		t.Fatalf("a pair of the replaced key: want 400, got %d", code)
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 1, 4000, 1, 5000)); code != http.StatusNoContent {
		t.Fatalf("a pair of the key in force: want 204, got %d", code)
	}
	// Its own floor holds from there.
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 3, 100, 3, 5000)); code != http.StatusAccepted {
		t.Fatalf("withdrawal: want 202, got %d", code)
	}
	if code := postTo(t, in.Handler(), "/v2/pair", pairOf(t, f, name, 2, 4000, 4, 5000)); code != http.StatusConflict {
		t.Fatalf("below the new key's floor: want 409, got %d", code)
	}
}
