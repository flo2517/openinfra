package main

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/gateway"
)

// fakeChain is the finalized chain the command reads: one group with lease 7, Active,
// provided by an account whose present key is pub.
type fakeChain struct {
	head     string
	number   uint64
	provider [32]byte
	pub      ed25519.PublicKey
}

func (f *fakeChain) ReadHead(context.Context) (string, error) { return f.head, nil }
func (f *fakeChain) HeaderNumberAt(context.Context, string) (uint64, error) {
	return f.number, nil
}
func (f *fakeChain) ReplicaLeasesAt(context.Context, string, [32]byte, [32]byte) ([]uint64, bool, error) {
	return []uint64{7}, true, nil
}
func (f *fakeChain) FinalizedLeaseFactsAt(context.Context, string, uint64) (blockchainbridge.LeaseFacts, bool, error) {
	return blockchainbridge.LeaseFacts{Provider: f.provider, Active: true, End: 2000}, true, nil
}
func (f *fakeChain) PresentKeyAt(context.Context, string, [32]byte) ([32]byte, error) {
	var k [32]byte
	copy(k[:], f.pub)
	return k, nil
}

// acceptAll is the probe that answers every challenge (the Agent's side is not under test).
type acceptAll struct{}

func (acceptAll) Probe(context.Context, string, []byte, gateway.Challenge) error { return nil }

// TestWithEverySettingNothingRoutesWithoutADeclaration starts wire() with the settings the
// command takes, against a fake chain and a fake mailbox, and runs one refresh. The lease's
// signed record is read and verified, but a route opens only on a tenant's declaration
// (Joined), and no declaration is posted here, so the route must stay closed. The positive
// path (a declaration opens the route) is NOT covered: the intake refuses every declaration
// because LeaseFacts.Published is never set (see the PR's notes).
func TestWithEverySettingNothingRoutesWithoutADeclaration(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var provider, genesis, gwAccount [32]byte
	provider[0], genesis[0], gwAccount[0] = 0x40, 0x6e, 0x0a
	const port = 9000
	now := time.Now()
	signed, err := gateway.SignLeaseRecord(priv, gateway.LeaseRecord{
		Genesis: genesis, LeaseID: 7, Provider: provider, Port: port,
		KeyFingerprint: [32]byte{0x0f}, SignedAt: uint64(now.Unix()) - 10, Lifetime: 3600,
		HostPort: "127.0.0.1:9000",
	})
	if err != nil {
		t.Fatal(err)
	}
	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/lease-endpoint-records/7") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(signed)
	}))
	defer mailbox.Close()

	chain := &fakeChain{head: "0x" + strings.Repeat("01", 32), number: 1000, provider: provider, pub: pub}
	a, err := wire(settings{
		account:       gwAccount,
		consumer:      [32]byte{0x06},
		commitment:    [32]byte{0x05},
		genesis:       genesis,
		transportKey:  priv,
		mailboxes:     []string{mailbox.URL},
		dev:           true,
		intakeAddr:    "127.0.0.1:0",
		routeAddr:     "127.0.0.1:0",
		revisionsFile: t.TempDir() + "/revisions.log",
	}, chain, func(*gateway.Gateway) (gateway.EndpointProber, error) { return acceptAll{}, nil }, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer a.revisions.Close()
	defer a.intakeLn.Close()

	if err := a.builder.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if routed := a.builder.Routed(); len(routed) != 0 {
		t.Fatalf("routed %v with no declaration, want none", routed)
	}
}
