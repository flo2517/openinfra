package gateway

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func headOne(context.Context) (string, uint64, error) { return "0x1", 1, nil }

// sharedOne is the latest block all intakes of a test read, once per request.
func sharedOne(t *testing.T) *SharedHead {
	t.Helper()
	h, err := NewSharedHead(headOne)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// oneShare is a read share large enough for a test's customers.
func oneShare(t *testing.T) *ReadShare {
	t.Helper()
	s, err := NewReadShare(8, 4)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Two customers have two joins and two callers. Each caller serves only its own consumer, and retiring
// one leaves the other's entries.
func TestTwoCustomersHaveSeparateJoinsAndServeOnlyTheirOwn(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	_, leases, _, store, _ := callerFixture(t, activeFacts())
	shared, err := NewReadShare(8, 4)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := NewCustomerIntake(a, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, sharedOne(t), shared)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := NewCustomerIntake(b, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, sharedOne(t), shared)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Declared == cb.Declared || ca.Caller == cb.Caller || ca.Intake == cb.Intake {
		t.Fatal("two customers share a join, a caller or an intake")
	}
	if !ca.Caller.serves(a) || ca.Caller.serves(b) || !cb.Caller.serves(b) || cb.Caller.serves(a) {
		t.Fatal("a customer's caller serves another customer's consumer")
	}
	ca.Declared.routes[10] = declaredRoute{revision: 1, open: true, consumer: a, port: 443}
	cb.Declared.routes[11] = declaredRoute{revision: 1, open: true, consumer: b, port: 443}
	names, entries, err := RetireCustomer(ca, startSNI(t, SNIConfig{}), func([32]byte) int { return 0 })
	if err != nil || names != 0 || entries != 1 {
		t.Fatalf("retired %d names and %d entries, want no name and one entry", names, entries)
	}
	if !cb.Declared.routes[11].open {
		t.Fatal("retiring one customer closed another customer's entry")
	}
	if ca.Caller.serves(a) {
		t.Fatal("a retired customer is still served")
	}
}

// Retiring a customer closes its intake in the same step: a dial to its address is refused after it.
func TestRetiringACustomerClosesItsIntake(t *testing.T) {
	a := [32]byte{1}
	_, leases, _, store, _ := callerFixture(t, activeFacts())
	c, err := NewCustomerIntake(a, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, sharedOne(t), oneShare(t))
	if err != nil {
		t.Fatal(err)
	}
	addr, err := c.Start(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := net.Dial("tcp", addr.String()); err != nil {
		t.Fatalf("the intake does not listen: %v", err)
	} else {
		_ = conn.Close()
	}
	RetireCustomer(c, startSNI(t, SNIConfig{}), func([32]byte) int { return 0 })
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr.String(), 100*time.Millisecond)
		if err != nil {
			break
		}
		_ = conn.Close()
		if time.Now().After(deadline) {
			t.Fatal("the intake of a retired customer still accepts connections")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A customer's intake listens on loopback only, as the other intakes do.
func TestACustomerIntakeListensOnLoopbackOnly(t *testing.T) {
	_, leases, _, store, _ := callerFixture(t, activeFacts())
	c, err := NewCustomerIntake([32]byte{1}, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, sharedOne(t), oneShare(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(context.Background(), "192.0.2.10:0"); err != ErrIntakeNotLoopback {
		t.Fatalf("err = %v; want ErrIntakeNotLoopback", err)
	}
}

// One customer's chain reads are held to its share, and the others still read; the total is held too.
func TestAReadShareHoldsEachCustomerAndTheTotal(t *testing.T) {
	s, err := NewReadShare(4, 2)
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := [32]byte{1}, [32]byte{2}, [32]byte{3}
	ra1, err1 := s.take(a)
	ra2, err2 := s.take(a)
	if err1 != nil || err2 != nil {
		t.Fatal("the first two reads of a customer are refused")
	}
	if _, err := s.take(a); err != ErrReadShareFull {
		t.Fatalf("a read past the customer's share: err = %v", err)
	}
	rb1, err := s.take(b)
	rb2, err2 := s.take(b)
	if err != nil || err2 != nil {
		t.Fatal("another customer's reads are refused by the first customer's share")
	}
	if _, err := s.take(c); err != ErrReadShareFull {
		t.Fatalf("a read past the total: err = %v", err)
	}
	ra1()
	ra1()
	if _, err := s.take(c); err != nil {
		t.Fatal("a released read does not give its place back")
	}
	ra2()
	rb1()
	rb2()
}

// Many leases of one customer do not slow another customer's declarations in the revision store: the
// other customer's declaration is accepted at once, and its revision is kept.
func TestManyLeasesOfOneCustomerDoNotSlowAnother(t *testing.T) {
	store, err := OpenRevisionStore(filepath.Join(t.TempDir(), "rev.log"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.minInterval = 0
	var digest [32]byte
	floorA := [32]byte{1}
	for lease := uint64(1); lease <= 2000; lease++ {
		if err := store.Accept(lease, floorA, 1, digest); err != nil {
			t.Fatalf("customer A's lease %d: %v", lease, err)
		}
	}
	floorB := [32]byte{2}
	start := time.Now()
	if err := store.Accept(9000, floorB, 1, digest); err != nil {
		t.Fatalf("customer B's declaration after 2000 of A's: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("customer B's declaration took %v after 2000 of A's leases", took)
	}
	other := [32]byte{7}
	if err := store.Accept(9000, floorB, 1, other); err == nil {
		t.Fatal("a second digest at a recorded revision is accepted")
	}
}

// A customer intake without a chain-read share is refused: it would read without a limit.
func TestACustomerIntakeNeedsAChainReadShare(t *testing.T) {
	_, leases, _, store, _ := callerFixture(t, activeFacts())
	if _, err := NewCustomerIntake([32]byte{1}, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, sharedOne(t), nil); err == nil {
		t.Fatal("an intake without a read share was created")
	}
}

// An intake starts once, and not after it is stopped.
func TestACustomerIntakeStartsOnceAndNotAfterItsStop(t *testing.T) {
	_, leases, _, store, _ := callerFixture(t, activeFacts())
	c, err := NewCustomerIntake([32]byte{1}, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, sharedOne(t), oneShare(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(context.Background(), "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(context.Background(), "127.0.0.1:0"); err == nil {
		t.Fatal("a second start was accepted")
	}
	c.Stop()
	if _, err := c.Start(context.Background(), "127.0.0.1:0"); err == nil {
		t.Fatal("a start after the stop was accepted")
	}
}

// A start and a stop at the same moment never leave the listener open.
func TestACustomerIntakeStoppedWhileItStartsIsClosed(t *testing.T) {
	_, leases, _, store, _ := callerFixture(t, activeFacts())
	for i := 0; i < 200; i++ {
		c, err := NewCustomerIntake([32]byte{1}, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, sharedOne(t), oneShare(t))
		if err != nil {
			t.Fatal(err)
		}
		begin, stopped := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(stopped)
			<-begin
			c.Stop()
		}()
		close(begin)
		addr, err := c.Start(context.Background(), "127.0.0.1:0")
		<-stopped
		if err != nil {
			continue // the stop came first
		}
		ln, err := net.Listen("tcp", addr.String())
		if err != nil {
			t.Fatalf("round %d: the intake of a stopped customer still holds its address: %v", i, err)
		}
		_ = ln.Close()
	}
}

// Removal ends the customer's own-domain names first, and needs that end to be given.
func TestRemovalEndsTheOwnDomainNamesFirstAndNeedsThem(t *testing.T) {
	_, leases, _, store, _ := callerFixture(t, activeFacts())
	a := [32]byte{1}
	c, err := NewCustomerIntake(a, callerGateway, ingressDraft().Genesis, leases, store, signsForItself, sharedOne(t), oneShare(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := RetireCustomer(c, startSNI(t, SNIConfig{}), nil); err == nil {
		t.Fatal("a removal without the own-domain end was accepted")
	}
	var ended [32]byte
	if _, _, err := RetireCustomer(c, startSNI(t, SNIConfig{}), func(consumer [32]byte) int {
		ended = consumer
		return 2
	}); err != nil {
		t.Fatal(err)
	}
	if ended != a {
		t.Fatal("the own-domain end was not given the customer's account")
	}
}
