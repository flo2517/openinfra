package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/gateway"
)

// fakeChain is the finalized chain the command reads: one group with lease 7, Active,
// provided by an account whose present key is pub, and consumed by the tenant consumer.
type fakeChain struct {
	head     string
	number   uint64
	provider [32]byte
	pub      ed25519.PublicKey
	consumer [32]byte
	// tenantPub is the consumer's Ed25519 present key; ended makes lease 7 over at the head.
	tenantPub ed25519.PublicKey
	ended     bool
	// noGroup makes the served group empty: its only lease is an own-domain one.
	noGroup bool
}

func (f *fakeChain) ReadHead(context.Context) (string, error)                      { return f.head, nil }
func (f *fakeChain) RotationsAt(context.Context, string, [32]byte) (uint64, error) { return 0, nil }
func (f *fakeChain) HeaderNumberAt(context.Context, string) (uint64, error) {
	return f.number, nil
}

// ChainTimeAt is the chain's clock for these tests: a fixed instant, so a view is not stale by the clock.
func (f *fakeChain) ChainTimeAt(context.Context, string) (time.Time, error) {
	return time.Now(), nil
}
func (f *fakeChain) ReplicaLeasesAt(context.Context, string, [32]byte, [32]byte) ([]uint64, bool, error) {
	if f.noGroup {
		return nil, false, nil
	}
	return []uint64{7}, true, nil
}
func (f *fakeChain) FinalizedLeaseFactsAt(context.Context, string, uint64) (blockchainbridge.LeaseFacts, bool, error) {
	return blockchainbridge.LeaseFacts{Provider: f.provider, Consumer: f.consumer, Active: !f.ended, End: 2000, Over: f.ended}, true, nil
}
func (f *fakeChain) PresentKeyAt(_ context.Context, _ string, account [32]byte) ([32]byte, error) {
	var k [32]byte
	if account == f.consumer && f.tenantPub != nil {
		copy(k[:], f.tenantPub)
		return k, nil
	}
	if account == f.consumer {
		return account, nil // the consumer never changed its key
	}
	copy(k[:], f.pub)
	return k, nil
}

// acceptAll is the probe that answers every challenge (the Agent's side is not under test).
type acceptAll struct{}

func (acceptAll) Probe(context.Context, string, []byte, gateway.Challenge) error { return nil }

// fixture is one command wired with every setting, against a fake chain and a fake mailbox
// that serves lease 7's signed record on port 443.
type fixture struct {
	app      *app
	chain    *fakeChain
	tenant   *compositesig.PrivateKey
	genesis  [32]byte
	gwAcct   [32]byte
	recorded []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var provider, genesis, gwAccount [32]byte
	provider[0], genesis[0], gwAccount[0] = 0x40, 0x6e, 0x0a
	now := time.Now()
	signed, err := gateway.SignLeaseRecord(priv, gateway.LeaseRecord{
		Genesis: genesis, LeaseID: 7, Provider: provider, Port: 443, ContainerPort: 443,
		KeyFingerprint: [32]byte{0x0f}, SignedAt: uint64(now.Unix()) - 10, Lifetime: 3600,
		HostPort: "127.0.0.1:443",
	})
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(0x21 + i)
	}
	tenant, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	var consumer [32]byte
	copy(consumer[:], tenant.PublicKey()[:32])
	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/lease-endpoint-records/7") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(signed)
	}))
	t.Cleanup(mailbox.Close)

	chain := &fakeChain{head: "0x" + strings.Repeat("01", 32), number: 1000, provider: provider, pub: pub, consumer: consumer}
	a, err := wire(settings{
		account:       gwAccount,
		consumer:      consumer, // the tenant that placed the group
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
	t.Cleanup(func() { a.revisions.Close(); a.intakeLn.Close() })
	return &fixture{app: a, chain: chain, tenant: tenant, genesis: genesis, gwAcct: gwAccount, recorded: signed}
}

// post sends one declaration to the intake, the way a tenant does.
func (f *fixture) post(t *testing.T, d gateway.IngressDeclaration) int {
	t.Helper()
	signed, err := gateway.Sign(f.tenant, d)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"label": signed.Label, "suffix": hex.EncodeToString(signed.Suffix[:]), "lease": signed.Lease,
		"port": signed.Port, "genesis": hex.EncodeToString(signed.Genesis[:]),
		"account": hex.EncodeToString(signed.Account[:]), "gateway": hex.EncodeToString(signed.Gateway[:]),
		"revision": signed.Revision, "expiry": signed.Expiry,
		"composite_key": hex.EncodeToString(signed.CompositeKey), "signature": hex.EncodeToString(signed.Signature),
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/ingress", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	f.app.intake.Handler().ServeHTTP(rec, req)
	return rec.Code
}

// TestWithEverySettingNothingRoutesWithoutADeclaration: the lease's signed record is read
// and verified, but a route opens only on a tenant's declaration, so none is routed here.
func TestWithEverySettingNothingRoutesWithoutADeclaration(t *testing.T) {
	f := newFixture(t)
	if err := f.app.builder.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if routed := f.app.builder.Routed(); len(routed) != 0 {
		t.Fatalf("routed %v with no declaration, want none", routed)
	}
}

// TestWithEverySettingADeclarationOpensTheRoute: the positive path. A declaration for lease
// 7 on the record's port is accepted (204) at the intake, and the next refresh routes lease 7.
func TestWithEverySettingADeclarationOpensTheRoute(t *testing.T) {
	f := newFixture(t)
	code := f.post(t, gateway.IngressDeclaration{
		Label: "shop", Lease: 7, Port: 443, Genesis: f.genesis, Account: [32]byte{0x06},
		Gateway: f.gwAcct, Revision: 1, Expiry: 1500,
	})
	if code != http.StatusNoContent {
		t.Fatalf("declaration answered %d, want 204", code)
	}
	if err := f.app.builder.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if routed := f.app.builder.Routed(); len(routed) != 1 || routed[0] != 7 {
		t.Fatalf("routed %v, want [7]", routed)
	}
}

// TestADeclarationFollowsTheKeyInForce: with the command's own readers, the consumer's new key opens the
// route after a key change and the replaced key is refused.
func TestADeclarationFollowsTheKeyInForce(t *testing.T) {
	f := newFixture(t)
	next, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	f.chain.tenantPub = next.PublicKey()[:32]
	d := gateway.IngressDeclaration{Label: "shop", Lease: 7, Port: 443, Genesis: f.genesis,
		Gateway: f.gwAcct, Revision: 1, Expiry: 1500}
	if code := f.post(t, d); code == http.StatusNoContent {
		t.Fatal("a declaration of the replaced key was accepted")
	}
	f.tenant = next
	if code := f.post(t, d); code != http.StatusNoContent {
		t.Fatalf("a declaration of the key in force answered %d, want 204", code)
	}
}
