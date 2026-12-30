package gateway

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
)

type fakeLeases struct {
	facts    LeaseFacts
	found    bool
	err      error
	mu       sync.Mutex
	seenHead string // the head pinned to the context of the last read
}

func (f *fakeLeases) LeaseFacts(ctx context.Context, _ uint64) (LeaseFacts, bool, error) {
	f.mu.Lock()
	f.seenHead, _ = PinnedHead(ctx)
	f.mu.Unlock()
	return f.facts, f.found, f.err
}

func (f *fakeLeases) lastHead() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seenHead
}

var callerGateway = [32]byte{9}

// signsForItself is the key reader of a chain on which no account changed its key.
func signsForItself(_ context.Context, account [32]byte) ([32]byte, error) { return account, nil }

// callerFixture: a tenant key whose account is the lease's consumer, a declaration
// for callerGateway at revision 3, and a store in a temp directory.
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
	reader := &fakeLeases{facts: facts, found: true}
	clk := &storeClock{t: time.Unix(1, 0)}
	store, err := OpenRevisionStore(filepath.Join(t.TempDir(), "rev.log"), clk.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	store.minInterval = 0
	c, err := NewIngressCaller(callerGateway, ingressDraft().Genesis, reader, store, signsForItself)
	if err != nil {
		t.Fatal(err)
	}
	c.SetServedConsumer(facts.Consumer)
	return c, reader, d, store, key
}

func activeFacts() LeaseFacts {
	return LeaseFacts{Active: true}
}

func TestAnAuthenticDeclarationOpensTheRoute(t *testing.T) {
	c, _, d, store, _ := callerFixture(t, activeFacts())
	dec, err := c.Decide(context.Background(), d, 100)
	if err != nil || !dec.Open || dec.Port != 443 {
		t.Fatalf("decision = %+v, %v; want open on the declared port", dec, err)
	}
	if last, ok := store.Last(7, callerGateway); !ok || last != 3 {
		t.Fatal("the revision was not recorded for this pair")
	}
}

// A key that is not the lease's consumer is refused before anything is recorded.
func TestAKeyThatIsNotTheConsumerChangesNothing(t *testing.T) {
	c, _, d, store, _ := callerFixture(t, LeaseFacts{Active: true, Consumer: [32]byte{0xAA}})
	if _, err := c.Decide(context.Background(), d, 100); !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("want refusal, got %v", err)
	}
	if _, ok := store.Last(7, callerGateway); ok {
		t.Fatal("a declaration not bound to the consumer was recorded")
	}
}

// A forged declaration is refused and recorded nowhere.
func TestAForgedDeclarationChangesNothing(t *testing.T) {
	c, _, d, store, _ := callerFixture(t, activeFacts())
	d.Signature[0] ^= 1
	if _, err := c.Decide(context.Background(), d, 100); err == nil {
		t.Fatal("a forged declaration was accepted")
	}
	if _, ok := store.Last(7, callerGateway); ok {
		t.Fatal("a forged declaration was recorded")
	}
}

// A declaration for another gateway is not ours and is not recorded here.
func TestADeclarationForAnotherGatewayIsNotRecordedHere(t *testing.T) {
	key := ingressKey(t)
	other := ingressDraft()
	other.Gateway = [32]byte{7}
	d, _ := Sign(key, other)
	c, _, _, store, _ := callerFixture(t, activeFacts())
	if _, err := c.Decide(context.Background(), d, 100); !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("a declaration for another gateway was accepted: %v", err)
	}
	if _, ok := store.Last(7, callerGateway); ok {
		t.Fatal("a declaration for another gateway was recorded here")
	}
}

// Withdrawal: a newer revision for this gateway whose expiry has passed closes the
// route, and is recorded so the older declaration cannot reopen it (GR6).
func TestANewerWithdrawalClosesAndIsRecorded(t *testing.T) {
	c, _, d, store, key := callerFixture(t, activeFacts())
	ctx := context.Background()
	if dec, _ := c.Decide(ctx, d, 100); !dec.Open {
		t.Fatal("setup: the first declaration should open")
	}
	withdrawn := ingressDraft()
	withdrawn.Revision = 4
	withdrawn.Expiry = 50
	signed, err := Sign(key, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := c.Decide(ctx, signed, 100)
	if err != nil || dec.Open {
		t.Fatalf("a withdrawal did not close the route: %+v, %v", dec, err)
	}
	if last, _ := store.Last(7, callerGateway); last != 4 {
		t.Fatalf("the withdrawal was not recorded: %d", last)
	}
	if dec, err := c.Decide(ctx, d, 100); err == nil || dec.Open {
		t.Fatal("the older declaration reopened the route")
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
	c, _, d, _, _ := callerFixture(t, LeaseFacts{Active: false})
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

// Expiry is at most one day ahead; the tenant's tool renews it.
func TestAnExpiryFurtherThanOneDayIsRefused(t *testing.T) {
	draft := ingressDraft()
	draft.Expiry = 100 + MaxIngressExpiryBlocks + 1
	d, _ := Sign(ingressKey(t), draft)
	c, _, _, _, _ := callerFixture(t, activeFacts())
	if _, err := c.Decide(context.Background(), d, 100); !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("an expiry beyond one day was accepted: %v", err)
	}
}

func TestAChainReadFailureOpensNothing(t *testing.T) {
	c, reader, d, store, _ := callerFixture(t, activeFacts())
	reader.err = errors.New("node unreachable")
	if _, err := c.Decide(context.Background(), d, 100); !errors.Is(err, ErrIngressDecision) {
		t.Fatalf("want ErrIngressDecision, got %v", err)
	}
	if _, ok := store.Last(7, callerGateway); ok {
		t.Fatal("a declaration was recorded without a finalized read")
	}
}

// GR8: a declaration signed for another chain opens nothing and records nothing.
func TestADeclarationForAnotherChainOpensAndRecordsNothing(t *testing.T) {
	draft := ingressDraft()
	draft.Genesis = [32]byte{0xEE}
	d, err := Sign(ingressKey(t), draft)
	if err != nil {
		t.Fatal(err)
	}
	c, _, _, store, _ := callerFixture(t, activeFacts())
	dec, err := c.Decide(context.Background(), d, 100)
	if err == nil || dec.Open || dec.Recorded {
		t.Fatalf("another chain's declaration: %+v, %v", dec, err)
	}
	if _, ok := store.Last(7, callerGateway); ok {
		t.Fatal("another chain's declaration was recorded")
	}
}

// A newer revision that is then refused still reports Recorded, so the old route
// closes (GR6): here the newer expiry is more than a day ahead.
func TestARecordedRevisionClosesTheOldRouteEvenWhenRefused(t *testing.T) {
	c, _, d, _, key := callerFixture(t, activeFacts())
	ctx := context.Background()
	if dec, _ := c.Decide(ctx, d, 100); !dec.Open {
		t.Fatal("setup: the first declaration should open")
	}
	newer := ingressDraft()
	newer.Revision = 4
	newer.Expiry = 100 + MaxIngressExpiryBlocks + 10
	signed, _ := Sign(key, newer)
	dec, err := c.Decide(ctx, signed, 100)
	if err == nil || dec.Open || !dec.Recorded {
		t.Fatalf("refused newer revision: %+v, %v; want closed and Recorded", dec, err)
	}
}

// After the consumer changed its key, the new key declares from its own first revision, whatever the
// replaced key left, and the replaced key is refused without a record. A failed read decides nothing.
func TestTheKeyInForceDeclaresAndTheReplacedOneIsRefused(t *testing.T) {
	c, _, _, store, key := callerFixture(t, activeFacts())
	highest := ingressDraft()
	highest.Revision = math.MaxUint64
	old, err := Sign(key, highest)
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := c.Decide(context.Background(), old, 100); err != nil || !dec.Open {
		t.Fatalf("before the change: %+v, %v", dec, err)
	}

	next, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	account := old.Account
	c.present = func(_ context.Context, asked [32]byte) ([32]byte, error) {
		if asked != account {
			t.Errorf("the key of %x was read, want the lease's consumer", asked[:4])
		}
		return [32]byte(next.PublicKey()[:32]), nil
	}
	if _, err := c.Decide(context.Background(), old, 100); !errors.Is(err, ErrIngressRefused) {
		t.Fatalf("the replaced key: %v, want a refusal", err)
	}
	draft := ingressDraft()
	draft.Revision = 1
	declared, err := Sign(next, draft)
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := c.Decide(context.Background(), declared, 100); err != nil || !dec.Open || !dec.Recorded {
		t.Fatalf("the key in force: %+v, %v; want open and recorded", dec, err)
	}
	if rev, _ := store.Last(old.Lease, callerGateway); rev != math.MaxUint64 {
		t.Fatalf("the floor of the account's own key moved to %d", rev)
	}
	c.present = func(context.Context, [32]byte) ([32]byte, error) { return [32]byte{}, errors.New("node down") }
	if _, err := c.Decide(context.Background(), declared, 100); !errors.Is(err, ErrIngressDecision) {
		t.Fatalf("a failed key read: %v, want no decision", err)
	}
}
