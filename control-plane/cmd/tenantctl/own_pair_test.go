package main

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/gateway"
)

// The span is refused past the cap, and one at the cap is signed.
func TestPairSpanRefusesADeclarationPastTheCap(t *testing.T) {
	if _, err := pairSpanBlocks(1000, 1000); err == nil {
		t.Fatal("a declaration ending at the head was accepted")
	}
	if span, err := pairSpanBlocks(1000+pairMaxSpanBlocks, 1000); err != nil || span != pairMaxSpanBlocks {
		t.Fatalf("the cap: span %d, err %v", span, err)
	}
	_, err := pairSpanBlocks(1000+pairMaxSpanBlocks+1, 1000)
	if err == nil || !strings.Contains(err.Error(), "at most 24000 blocks") {
		t.Fatalf("a declaration past the cap: want the reason, got %v", err)
	}
}

// The frame lasts the span at three seconds, plus a tenth for missed slots, plus ten minutes.
func TestPairFrameEndHasTheMargin(t *testing.T) {
	got, err := pairValidFor(pairMaxSpanBlocks)
	if err != nil {
		t.Fatal(err)
	}
	want := 79800 * time.Second // 24000 * 3 s * 1.10 = 79200 s, plus 600 s
	if got != want {
		t.Fatalf("frame: want %s, got %s", want, got)
	}
	if got > ingressMaxValidFor {
		t.Fatalf("the frame %s runs past the mailbox's %s", got, ingressMaxValidFor)
	}
}

// A span too long for the mailbox is refused by the frame rule as well.
func TestPairFrameRefusesOverTheMailboxMaximum(t *testing.T) {
	if _, err := pairValidFor(30000); err == nil {
		t.Fatal("a frame past the mailbox's maximum was accepted")
	}
}

// The date printed is the expiry block at the slot time, which the frame's margin keeps later.
func TestPairEarliestIsTheBlockEstimate(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	validFor, err := pairValidFor(24000)
	if err != nil {
		t.Fatal(err)
	}
	got := pairEarliest(now, 24000, validFor)
	if want := now.Add(24000 * 3 * time.Second); !got.Equal(want) {
		t.Fatalf("earliest: want %s, got %s", want, got)
	}
}

// A stored version 1 that covers the expiry is reused; a shorter or withdrawn one is not.
func TestPairReusesAHeldVersionOneThatCoversTheExpiry(t *testing.T) {
	gw := "00000000000000000000000000000000000000000000000000000000000000aa"
	d := gateway.IngressDeclaration{Expiry: 5000, Gateway: [32]byte{0xaa}}
	st := ingressState{Slots: map[string]ingressSlotRecord{
		"0": {Gateway: gw, Declaration: ingressFileOf(d)},
	}}
	if _, ok := pairV1Held(st, gw, 4000, 1000); !ok {
		t.Fatal("a version 1 that covers the expiry was not reused")
	}
	if _, ok := pairV1Held(st, gw, 6000, 1000); ok {
		t.Fatal("a version 1 that ends before the expiry was reused")
	}
	st.Slots["0"] = ingressSlotRecord{Gateway: gw, Withdrawn: true, Declaration: ingressFileOf(d)}
	if _, ok := pairV1Held(st, gw, 4000, 1000); ok {
		t.Fatal("a withdrawn version 1 was reused")
	}
	// A renewal is a version 1 in force at the head. Withdrawn, pending and expired ones are not,
	// so the next declaration is a first one and writes the slot first.
	if pairHasV1(st, gw, 1000) {
		t.Fatal("a withdrawn version 1 counted as a renewal")
	}
	st.Slots["0"] = ingressSlotRecord{Gateway: gw, Pending: true, Declaration: ingressFileOf(d)}
	if pairHasV1(st, gw, 1000) {
		t.Fatal("a pending version 1 counted as a renewal")
	}
	st.Slots["0"] = ingressSlotRecord{Gateway: gw, Declaration: ingressFileOf(d)}
	if !pairHasV1(st, gw, 1000) {
		t.Fatal("a version 1 in force did not count as a renewal")
	}
	if pairHasV1(st, gw, 5000) {
		t.Fatal("an expired version 1 counted as a renewal")
	}
}

// The pair request frames the version 1 file and the sealed version 2 declaration, and nothing else.
func TestPairBodyFramesBothParts(t *testing.T) {
	v1 := []byte(`{"label":"own-pair"}`)
	v2 := []byte("sealed-version-2")
	body, err := gateway.EncodeOwnPair(v1, v2)
	if err != nil {
		t.Fatal(err)
	}
	g1, g2, err := gateway.DecodeOwnPair(body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(g1, v1) || !bytes.Equal(g2, v2) {
		t.Fatalf("the pair does not round-trip: %q %q", g1, g2)
	}
}

// The real intake takes a pair from the tool's bytes in three steps, each at 204: a renewal, the
// same version 1 again with a fresh version 2 revision (the finish), then a new expiry. The gateway
// counts the version 1 revision in milliseconds and the version 2 revision in seconds, so the two
// are not tied to each other.
func TestAFinishedRenewalThenANewExpiryGetsTheRealIntakeAt204(t *testing.T) {
	r := newOwnTestRigWith(t, true)
	const name = "tenant.example.org"
	// A version 1 is signed once and then sent as the same bytes, as the tool does for a saved renewal.
	signV1 := func(v1rev, expiry uint64) []byte {
		t.Helper()
		d1, err := gateway.Sign(r.wallet, gateway.IngressDeclaration{
			Label: pairLabel, Lease: 7, Port: 8080, Genesis: r.genesis, Gateway: r.gateway, Revision: v1rev, Expiry: expiry,
		})
		if err != nil {
			t.Fatal(err)
		}
		f1, err := encodeIngressFile(d1)
		if err != nil {
			t.Fatal(err)
		}
		return f1
	}
	send := func(step string, f1 []byte, v2rev, expiry uint64) {
		t.Helper()
		sealed, _, err := ownDeclaration(r.wallet, name, [32]byte{0x5a}, 7, 8080, r.gateway, r.genesis, v2rev, expiry)
		if err != nil {
			t.Fatal(err)
		}
		body, err := gateway.EncodeOwnPair(f1, sealed)
		if err != nil {
			t.Fatal(err)
		}
		status, reply, err := postOwnPair(r.intake.URL, body)
		if err != nil || status != http.StatusNoContent {
			t.Fatalf("%s: intake answered %d %q, %v; want 204", step, status, reply, err)
		}
	}
	ms := uint64(time.Now().UnixMilli())
	sec := uint64(time.Now().Unix())
	renewal := signV1(ms, 1100)
	send("renewal", renewal, sec, 1100)
	send("finish the saved renewal", renewal, sec+1, 1100)
	send("new expiry", signV1(ms+1, 1200), sec+2, 1200)
}
