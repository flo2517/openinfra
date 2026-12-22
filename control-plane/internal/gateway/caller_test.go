package gateway

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

type fakeLeases struct {
	facts LeaseFacts
	found bool
	err   error
}

func (f *fakeLeases) LeaseFacts(context.Context, uint64) (LeaseFacts, bool, error) {
	return f.facts, f.found, f.err
}

// callerFixture: a tenant key whose account is the lease's consumer, a declaration
// listing gateway [9] at revision 1, and a store in a temp directory.
func callerFixture(t *testing.T, facts LeaseFacts) (*IngressCaller, *fakeLeases, IngressDeclaration, *RevisionStore, *compositesig.PrivateKey) {
	t.Helper()
	key := ingressKey(t)
	d, err := Sign(key, ingressDraft())
	if err != nil {
		t.Fatal(err)
	}
	if facts.Consumer == ([32]byte{}) {
		facts.Consumer = d.Account
	}
	if facts.Published == "" {
		facts.Published = "127.0.0.1:443"
	}
	if !facts.Active && facts == (LeaseFacts{}) {
		facts.Active = true
	}
	reader := &fakeLeases{facts: facts, found: true}
	store, err := OpenRevisionStore(filepath.Join(t.TempDir(), "rev.json"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewIngressCaller([32]byte{9}, reader, store)
	if err != nil {
		t.Fatal(err)
	}
	return c, reader, d, store, key
}

func activeFacts() LeaseFacts {
	return LeaseFacts{Active: true, Published: "127.0.0.1:443"}
}

func TestAnAuthenticListedDeclarationOpensTheRoute(t *testing.T) {
	f := activeFacts()
	c, _, d, store, _ := callerFixture(t, f)
	dec, err := c.Decide(context.Background(), d, 100)
	if err != nil || !dec.Open || dec.Endpoint != "127.0.0.1:443" {
		t.Fatalf("decision = %+v, %v; want open at the published endpoint", dec, err)
	}
	if last, ok := store.Last(7); !ok || last != 3 {
		t.Fatal("the revision was not recorded")
	}
}

// A key that is not the lease's consumer is refused before anything is recorded.
func TestAKeyThatIsNotTheConsumerChangesNothing(t *testing.T) {
	c, _, d, store, _ := callerFixture(t, LeaseFacts{Active: true, Published: "127.0.0.1:443", Consumer: [32]byte{0xAA}})
	if _, err := c.Decide(context.Background(), d, 100); !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("want refusal, got %v", err)
	}
	if _, ok := store.Last(7); ok {
		t.Fatal("a declaration not bound to the consumer was recorded")
	}
}

// A declaration with a bad signature is refused and not recorded.
func TestAForgedDeclarationChangesNothing(t *testing.T) {
	c, _, d, store, _ := callerFixture(t, activeFacts())
	d.Signature[0] ^= 1
	if _, err := c.Decide(context.Background(), d, 100); err == nil {
		t.Fatal("a forged declaration was accepted")
	}
	if _, ok := store.Last(7); ok {
		t.Fatal("a forged declaration was recorded")
	}
}

// GR6: a newer revision that does not list this gateway is recorded, and the
// route closes. The older declaration can no longer reopen it.
func TestAnUnlistedNewerRevisionClosesAndIsRecorded(t *testing.T) {
	f := activeFacts()
	c, _, d, store, key := callerFixture(t, f)
	ctx := context.Background()
	if dec, _ := c.Decide(ctx, d, 100); !dec.Open {
		t.Fatal("setup: first declaration should open")
	}
	newer := ingressDraft()
	newer.Gateways = [][32]byte{{5}}
	newer.Revision = 4
	signed, err := Sign(key, newer)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := c.Decide(ctx, signed, 100)
	if err != nil || dec.Open {
		t.Fatalf("an unlisted newer revision did not close the route: %+v, %v", dec, err)
	}
	if last, _ := store.Last(7); last != 4 {
		t.Fatalf("the newer revision was not recorded: %d", last)
	}
	if dec, err := c.Decide(ctx, d, 100); err == nil || dec.Open {
		t.Fatal("an older declaration reopened the route")
	}
}

func TestAnOlderRevisionIsRefused(t *testing.T) {
	c, _, d, _, key := callerFixture(t, activeFacts())
	ctx := context.Background()
	newer := ingressDraft()
	newer.Revision = 5
	signed, _ := Sign(key, newer)
	if _, err := c.Decide(ctx, signed, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Decide(ctx, d, 100); err == nil {
		t.Fatal("an older revision was accepted after a newer one")
	}
}

func TestAnInactiveLeaseClosesTheRoute(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, LeaseFacts{Active: false, Published: "127.0.0.1:443"})
	if dec, err := c.Decide(context.Background(), d, 100); err != nil || dec.Open {
		t.Fatalf("an inactive lease opened: %+v, %v", dec, err)
	}
}

func TestAnExpiredDeclarationClosesTheRoute(t *testing.T) {
	c, _, d, _, _ := callerFixture(t, activeFacts())
	if dec, err := c.Decide(context.Background(), d, d.Expiry); err != nil || dec.Open {
		t.Fatalf("an expired declaration opened: %+v, %v", dec, err)
	}
}

// Expiry is at most one day ahead (GR6, one day, renewed by the tenant's tool).
func TestAnExpiryFurtherThanOneDayIsRefused(t *testing.T) {
	key := ingressKey(t)
	draft := ingressDraft()
	draft.Expiry = 100 + MaxIngressExpiryBlocks + 1
	d, _ := Sign(key, draft)
	c, _, _, _, _ := callerFixture(t, activeFacts())
	if _, err := c.Decide(context.Background(), d, 100); !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("an expiry beyond one day was accepted: %v", err)
	}
}

// GR1: a declared port that is not the published port is refused.
func TestAPortThatIsNotThePublishedOneIsRefused(t *testing.T) {
	f := LeaseFacts{Active: true, Published: "127.0.0.1:8443"}
	c, _, d, _, _ := callerFixture(t, f)
	if _, err := c.Decide(context.Background(), d, 100); !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("a port other than the published one was accepted: %v", err)
	}
}

func TestAChainReadFailureOpensNothing(t *testing.T) {
	c, reader, d, store, _ := callerFixture(t, activeFacts())
	reader.err = errors.New("node unreachable")
	if _, err := c.Decide(context.Background(), d, 100); !errors.Is(err, ErrIngressDecision) {
		t.Fatalf("want ErrIngressDecision, got %v", err)
	}
	if _, ok := store.Last(7); ok {
		t.Fatal("a declaration was recorded without a finalized read")
	}
}
