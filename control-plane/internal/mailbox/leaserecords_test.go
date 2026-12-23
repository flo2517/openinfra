package mailbox

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/gateway"
)

// fakeLeaseHead is one finalized head of a test chain.
type fakeLeaseHead struct {
	finalized uint64
	facts     LeaseFacts
	exists    bool
	present   [32]byte
	err       error
	gateways  map[[32]byte][32]byte
}

func (h *fakeLeaseHead) GatewayTransportKey(_ context.Context, account [32]byte) ([32]byte, bool, error) {
	if h.err != nil {
		return [32]byte{}, false, h.err
	}
	key, ok := h.gateways[account]
	return key, ok, nil
}

func (h *fakeLeaseHead) FinalizedBlock() uint64 { return h.finalized }

func (h *fakeLeaseHead) Lease(context.Context, uint64) (LeaseFacts, bool, error) {
	return h.facts, h.exists, h.err
}

func (h *fakeLeaseHead) Membership(context.Context, uint64) (Membership, bool, error) {
	return Membership{}, false, nil
}

func (h *fakeLeaseHead) PresentKey(context.Context, [32]byte) ([32]byte, error) {
	return h.present, h.err
}

type fakeLeaseMesh struct{ head *fakeLeaseHead }

func (m *fakeLeaseMesh) AtHead(context.Context) (MeshHead, error) { return m.head, nil }

type leaseRecordRig struct {
	server  *Server
	store   *LeaseEndpointStore
	head    *fakeLeaseHead
	genesis [32]byte
	account [32]byte
	signer  ed25519.PrivateKey
	present [32]byte
}

func newLeaseRecordRig(t *testing.T, maxPerProvider, maxRecords int) *leaseRecordRig {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rig := &leaseRecordRig{
		genesis: [32]byte{0x51},
		account: [32]byte{0xA1},
		signer:  priv,
	}
	copy(rig.present[:], priv.Public().(ed25519.PublicKey))
	rig.head = &fakeLeaseHead{
		finalized: 150,
		facts:     LeaseFacts{State: LeaseStateActive, Provider: rig.account, End: 200},
		exists:    true,
		present:   rig.present,
		gateways:  map[[32]byte][32]byte{},
	}
	rig.server = NewServer(NewStore(8), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rig.store = rig.server.EnableLeaseEndpointRecords(&fakeLeaseMesh{head: rig.head}, rig.genesis, maxPerProvider, maxRecords)
	return rig
}

// wire signs a record for lease, dated at signedAt, with signer.
func (rig *leaseRecordRig) wire(t *testing.T, lease, signedAt uint64, signer ed25519.PrivateKey) []byte {
	t.Helper()
	wire, err := gateway.SignLeaseRecord(signer, gateway.LeaseRecord{
		Genesis:        rig.genesis,
		LeaseID:        lease,
		Provider:       rig.account,
		Port:           8443,
		KeyFingerprint: [32]byte{0x0F},
		SignedAt:       signedAt,
		Lifetime:       3600,
		HostPort:       "203.0.113.7:8443",
	})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func (rig *leaseRecordRig) put(t *testing.T, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	rig.server.Handler().ServeHTTP(rr, req)
	return rr
}

func now() uint64 { return uint64(time.Now().Unix()) }

func TestAVerifiedRecordOfAnActiveLeaseIsStored(t *testing.T) {
	rig := newLeaseRecordRig(t, 8, 8)
	rr := rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, now(), rig.signer))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status %d, want 204: %s", rr.Code, rr.Body.String())
	}
	if rig.store.Len() != 1 {
		t.Fatalf("store holds %d records, want 1", rig.store.Len())
	}
}

func TestTheSameBytesAgainAreAcceptedAndAnOlderRecordIsRefused(t *testing.T) {
	rig := newLeaseRecordRig(t, 8, 8)
	base := now() - 100
	newer := rig.wire(t, 7, base+50, rig.signer)
	older := rig.wire(t, 7, base, rig.signer)
	if rr := rig.put(t, "/lease-endpoint-records/7", newer); rr.Code != http.StatusNoContent {
		t.Fatalf("first PUT %d", rr.Code)
	}
	if rr := rig.put(t, "/lease-endpoint-records/7", newer); rr.Code != http.StatusNoContent {
		t.Fatalf("identical PUT %d, want 204", rr.Code)
	}
	if rr := rig.put(t, "/lease-endpoint-records/7", older); rr.Code != http.StatusConflict {
		t.Fatalf("older PUT %d, want 409", rr.Code)
	}
	got, ok := rig.store.get(7)
	if !ok || string(got) != string(newer) {
		t.Fatal("the held record is not the newest one")
	}
}

func TestARecordSignedByAnotherKeyIsRefused(t *testing.T) {
	rig := newLeaseRecordRig(t, 8, 8)
	_, other, _ := ed25519.GenerateKey(nil)
	rr := rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, now(), other))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rr.Code)
	}
}

func TestARecordForAnotherLeaseIsRefused(t *testing.T) {
	rig := newLeaseRecordRig(t, 8, 8)
	rr := rig.put(t, "/lease-endpoint-records/8", rig.wire(t, 7, now(), rig.signer))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rr.Code)
	}
}

func TestOnlyAnActiveLeaseBeforeItsEndTakesARecord(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(h *fakeLeaseHead)
		want   int
	}{
		{"created", func(h *fakeLeaseHead) { h.facts.State = LeaseStateCreated }, http.StatusForbidden},
		{"disputed", func(h *fakeLeaseHead) { h.facts.State = LeaseStateDisputed }, http.StatusForbidden},
		{"completed", func(h *fakeLeaseHead) { h.facts.State = LeaseStateCompleted }, http.StatusGone},
		{"expired", func(h *fakeLeaseHead) { h.facts.State = LeaseStateExpired }, http.StatusGone},
		{"at its end", func(h *fakeLeaseHead) { h.finalized = 200 }, http.StatusForbidden},
		{"unknown", func(h *fakeLeaseHead) { h.exists = false }, http.StatusNotFound},
		{"chain read fails", func(h *fakeLeaseHead) { h.err = ErrChainUnavailable }, http.StatusServiceUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rig := newLeaseRecordRig(t, 8, 8)
			c.mutate(rig.head)
			rr := rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, now(), rig.signer))
			if rr.Code != c.want {
				t.Fatalf("status %d, want %d", rr.Code, c.want)
			}
		})
	}
}

func TestAPresentKeyChangeDropsTheOldRecordAndStartsAgain(t *testing.T) {
	rig := newLeaseRecordRig(t, 8, 8)
	base := now() - 100
	if rr := rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, base+50, rig.signer)); rr.Code != http.StatusNoContent {
		t.Fatalf("first PUT %d", rr.Code)
	}
	_, next, _ := ed25519.GenerateKey(nil)
	copy(rig.head.present[:], next.Public().(ed25519.PublicKey))
	// A lower signed_at under the new key is accepted: the old key's record is gone.
	rr := rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, base, next))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("PUT under the new key %d, want 204", rr.Code)
	}
	if rig.store.Len() != 1 {
		t.Fatalf("store holds %d records, want 1", rig.store.Len())
	}
	// The old key no longer verifies.
	if rr := rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, base+60, rig.signer)); rr.Code != http.StatusForbidden {
		t.Fatalf("PUT under the retired key %d, want 403", rr.Code)
	}
}

func TestThePerProviderLimitAnswers507(t *testing.T) {
	rig := newLeaseRecordRig(t, 1, 8)
	if rr := rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, now(), rig.signer)); rr.Code != http.StatusNoContent {
		t.Fatalf("first PUT %d", rr.Code)
	}
	rig.head.facts.Provider = rig.account
	rr := rig.put(t, "/lease-endpoint-records/8", rig.wire(t, 8, now(), rig.signer))
	if rr.Code != http.StatusInsufficientStorage {
		t.Fatalf("second lease of the provider: status %d, want 507", rr.Code)
	}
}

func TestARecordIsDroppedWhenItsLeaseEnds(t *testing.T) {
	rig := newLeaseRecordRig(t, 8, 8)
	if rr := rig.put(t, "/lease-endpoint-records/7", rig.wire(t, 7, now(), rig.signer)); rr.Code != http.StatusNoContent {
		t.Fatalf("PUT %d", rr.Code)
	}
	// Another PUT, after lease 7 has ended at the finalized head, sweeps it.
	rig.head.finalized = 200
	rig.head.facts.End = 300
	if rr := rig.put(t, "/lease-endpoint-records/8", rig.wire(t, 8, now(), rig.signer)); rr.Code != http.StatusNoContent {
		t.Fatalf("PUT of lease 8 %d", rr.Code)
	}
	if _, ok := rig.store.get(7); ok {
		t.Fatal("the record of the ended lease 7 is still held")
	}
	if rig.store.Len() != 1 {
		t.Fatalf("store holds %d records, want 1 (lease 8)", rig.store.Len())
	}
}

func TestTheRouteIsOffByDefaultAndTakesPutOnly(t *testing.T) {
	server := NewServer(NewStore(8), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	req := httptest.NewRequest(http.MethodPut, "/lease-endpoint-records/7", strings.NewReader("x"))
	rr := httptest.NewRecorder()
	server.Handler().ServeHTTP(rr, req)
	if rr.Code == http.StatusNoContent || rr.Code == http.StatusForbidden {
		t.Fatalf("the route answered %d while off", rr.Code)
	}

	rig := newLeaseRecordRig(t, 8, 8)
	get := httptest.NewRequest(http.MethodGet, "/lease-endpoint-records/7", nil)
	grr := httptest.NewRecorder()
	rig.server.Handler().ServeHTTP(grr, get)
	if grr.Code != http.StatusForbidden {
		t.Fatalf("plain-http GET: status %d, want 403 (GT1: https is required for a signed read)", grr.Code)
	}
}

func TestAnOversizedBodyIsRefused(t *testing.T) {
	rig := newLeaseRecordRig(t, 8, 8)
	rr := rig.put(t, "/lease-endpoint-records/7", make([]byte, maxLeaseEndpointRecordBytes+1))
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d, want 413", rr.Code)
	}
}

// The lease value's end block sits at bytes 100..104 (the runtime's Lease
// fixture ends at block 200). Pinned here so a layout change fails this test.
func TestTheLeaseFixtureEndBlockIsAt100To104(t *testing.T) {
	fixture, err := os.ReadFile(fixturePath(t, "lease.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(fixture[leaseEndStart:leaseEndEnd]); got != 200 {
		t.Fatalf("the fixture's end block is %d, want 200", got)
	}
}
