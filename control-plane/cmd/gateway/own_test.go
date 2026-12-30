package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/ownname"
)

// ownFixture starts the command the way its main does, with the own-domain switch on. The
// chain and the mailbox are the local fakes of wire_test.go; the DNS checks are local fakes
// that answer every name as present, with no CNAME, since the real resolvers are not built.
type ownFixture struct {
	app     *app
	chain   *fakeChain
	tenant  *compositesig.PrivateKey
	genesis [32]byte
	gwAcct  [32]byte
}

func newOwnFixture(t *testing.T) *ownFixture {
	t.Helper()
	return newOwnFixtureAt(t, "127.0.0.1:443", false)
}

// newOwnFixtureAt is newOwnFixture with the lease record's host address, and with the group
// empty when noGroup is set, so the lease reaches the gateway only as an own-domain lease.
func newOwnFixtureAt(t *testing.T, hostPort string, noGroup bool) *ownFixture {
	t.Helper()
	return newOwnFixtureOpts(t, hostPort, noGroup, ownOpts{})
}

// ownOpts are the fixture's switches: pair turns on the pair request with a group account, and
// unseen (when set) makes the record check see nothing yet, so the gateway answers 202.
type ownOpts struct {
	pair   bool
	unseen *atomic.Bool
	// suffix is the gateway's own suffix; empty means "gateway.test", a suffix no test name is under.
	suffix string
}

func newOwnFixtureOpts(t *testing.T, hostPort string, noGroup bool, o ownOpts) *ownFixture {
	t.Helper()
	var group [32]byte
	if o.pair {
		group = [32]byte{0x99}
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var provider, genesis, gwAccount [32]byte
	provider[0], genesis[0], gwAccount[0] = 0x40, 0x6e, 0x0a
	now := time.Now()
	_, portText, err := net.SplitHostPort(hostPort)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := gateway.SignLeaseRecord(priv, gateway.LeaseRecord{
		Genesis: genesis, LeaseID: 7, Provider: provider, Port: uint16(port), ContainerPort: uint16(port),
		KeyFingerprint: [32]byte{0x0f}, SignedAt: uint64(now.Unix()) - 10, Lifetime: 3600,
		HostPort: hostPort,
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
	signed8, err := gateway.SignLeaseRecord(priv, gateway.LeaseRecord{
		Genesis: genesis, LeaseID: 8, Provider: provider, Port: uint16(port), ContainerPort: uint16(port),
		KeyFingerprint: [32]byte{0x0f}, SignedAt: uint64(now.Unix()) - 10, Lifetime: 3600,
		HostPort: hostPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	mailbox := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/lease-endpoint-records/8") {
			_, _ = w.Write(signed8)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/lease-endpoint-records/7") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(signed)
	}))
	t.Cleanup(mailbox.Close)

	chain := &fakeChain{head: "0x" + strings.Repeat("01", 32), number: 1000, provider: provider, pub: pub,
		consumer: consumer, tenantPub: tenant.PublicKey()[:32], noGroup: noGroup}
	a, err := wire(settings{
		account:          gwAccount,
		consumer:         consumer,
		commitment:       [32]byte{0x05},
		genesis:          genesis,
		transportKey:     priv,
		mailboxes:        []string{mailbox.URL},
		dev:              true,
		intakeAddr:       "127.0.0.1:0",
		routeAddr:        "127.0.0.1:0",
		revisionsFile:    t.TempDir() + "/revisions.log",
		ownDomain:        true,
		ownAddr:          "127.0.0.1:0",
		sniAddr:          "127.0.0.1:0",
		ownSuffix:        ownSuffixOf(o),
		ownPair:          o.pair,
		ownGroupConsumer: group,
		ownStateFile:     t.TempDir() + "/own.json",
		ownRecordCheck: func(_ context.Context, _ string, wants [][32]byte) []ownname.Outcome {
			out := make([]ownname.Outcome, len(wants))
			for i := range out {
				out[i] = ownname.AgreedPresent
				if o.unseen != nil && o.unseen.Load() {
					out[i] = ownname.Unknown
				}
			}
			return out
		},
		ownCNAMECheck: func(context.Context, string) (bool, bool) { return false, true },
	}, chain, func(*gateway.Gateway) (gateway.EndpointProber, error) { return acceptAll{}, nil }, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.revisions.Close(); a.intakeLn.Close(); a.ownLn.Close() })
	return &ownFixture{app: a, chain: chain, tenant: tenant, genesis: genesis, gwAcct: gwAccount}
}

// post sends one signed version 2 declaration to the own-domain intake, as a tenant does.
func (f *ownFixture) post(t *testing.T, name string, port uint16, revision, expiry uint64) int {
	t.Helper()
	d := ownname.Declaration{
		FullName: name, Lease: 7, Port: port, Genesis: f.genesis, Key: f.tenant.PublicKey(),
		Gateway: f.gwAcct, Revision: revision, Expiry: expiry,
	}
	for i := range d.Salt {
		d.Salt[i] = 0x9
	}
	msg, err := d.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	d.Signature, err = f.tenant.Sign(ownname.DeclarationContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v2/ingress", bytes.NewReader(sealed))
	rec := httptest.NewRecorder()
	f.app.own.Handler().ServeHTTP(rec, req)
	return rec.Code
}

// TestOwnDomainNameOpensFromDeclarationAndClosesWhenTheLeaseEnds: a name goes from the tenant's
// declaration, through the intake, the lease record's port and the DNS checks, to open; when the
// finalized chain says the lease is over, the next sweep closes it.
func TestOwnDomainNameOpensFromDeclarationAndClosesWhenTheLeaseEnds(t *testing.T) {
	f := newOwnFixture(t)
	if code := f.post(t, "shop.example.com", 443, 1, 1500); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d, want 204", code)
	}
	if _, _, ok := f.app.ownTable.Holder("shop.example.com"); !ok {
		t.Fatal("the declared name is not open")
	}
	src := ownSNISource{table: f.app.ownTable, intake: f.app.own, src: f.app.ownRoute.src}
	if got, ok := src.OwnAccount("shop.example.com", 7); !ok || !bytes.Equal(got[:], f.tenant.PublicKey()[:32]) {
		t.Fatalf("the name's customer reads %x, %v; want the lease's customer", got, ok)
	}
	f.chain.ended = true
	f.app.own.Sweep(context.Background())
	if _, _, ok := f.app.ownTable.Holder("shop.example.com"); ok {
		t.Fatal("the name is still open after the lease ended")
	}
}

// TestOwnDomainPortMustMatchTheLeaseRecord: a declared port other than the record's container
// port opens nothing.
func TestOwnDomainPortMustMatchTheLeaseRecord(t *testing.T) {
	f := newOwnFixture(t)
	if code := f.post(t, "shop.example.com", 8443, 1, 1500); code != http.StatusUnprocessableEntity {
		t.Fatalf("a different port answered %d, want 422", code)
	}
	if _, _, ok := f.app.ownTable.Holder("shop.example.com"); ok {
		t.Fatal("a refused port opened the name")
	}
}

// TestOwnDomainSwitchIsOffByDefault: without the switch the program builds no own-domain intake.
func TestOwnDomainSwitchIsOffByDefault(t *testing.T) {
	f := newFixture(t)
	if f.app.own != nil || f.app.ownLn != nil {
		t.Fatal("the own-domain intake exists without its switch")
	}
}

// DN43: a listen address that is not loopback is refused at start, for every listener.
func TestEveryListenerIsLoopbackOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", "192.0.2.10:443", "[::]:0", "example.com:80"} {
		if err := loopbackOnly(addr); err == nil {
			t.Fatalf("%s was accepted as a listen address", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0", "127.5.6.7:8090"} {
		if err := loopbackOnly(addr); err != nil {
			t.Fatalf("%s was refused: %v", addr, err)
		}
	}
}
