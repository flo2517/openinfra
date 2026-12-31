package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/pki"
	"github.com/openinfra/network/internal/replicaroute"
)

// noLeases is a lease reader that finds no lease: the customer intake is built and started, and every
// declaration it is sent is refused, which is all these tests need.
type noLeases struct{}

func (noLeases) LeaseFacts(context.Context, uint64) (gateway.LeaseFacts, bool, error) {
	return gateway.LeaseFacts{}, false, nil
}

// hexFill is 32 bytes of one value, as hex.
func hexFill(b byte) string { return strings.Repeat(fmt.Sprintf("%02x", b), 32) }

// writeFile writes a test file.
func writeFile(path, text string) error { return os.WriteFile(path, []byte(text), 0o600) }

// newTestSNI is a customer-list listener on loopback, not started.
func newTestSNI(t *testing.T) *gateway.SNIListener {
	t.Helper()
	l, err := gateway.NewSNIListener(gateway.SNIConfig{Enabled: true, ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func acct(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

// listOf makes a customer list from lines: name, account byte, commitment byte, intake address.
func listOf(t *testing.T, lines ...string) gateway.CustomerList {
	t.Helper()
	path := filepath.Join(t.TempDir(), "customers.txt")
	text := strings.Join(lines, "\n") + "\n"
	if err := writeFile(path, text); err != nil {
		t.Fatal(err)
	}
	list, err := gateway.ReadCustomerList(path)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// buildFor makes each customer's intake the way the command does, from a shared revision store.
func buildFor(t *testing.T) func(gateway.CustomerEntry) (*gateway.CustomerIntake, error) {
	t.Helper()
	store, err := gateway.OpenRevisionStore(filepath.Join(t.TempDir(), "rev.log"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	head, err := gateway.NewSharedHead(func(context.Context) (string, uint64, error) { return "0x1", 1, nil })
	if err != nil {
		t.Fatal(err)
	}
	share, err := gateway.NewReadShare(customerReadsTotal, customerReadsEach)
	if err != nil {
		t.Fatal(err)
	}
	return func(e gateway.CustomerEntry) (*gateway.CustomerIntake, error) {
		return gateway.NewCustomerIntake(e.Account, acct(9), acct(8), noLeases{}, store,
			func(_ context.Context, account [32]byte) ([32]byte, error) { return account, nil }, head, share)
	}
}

// A customer's intake address that is one of the command's own listeners is refused, and the customer
// is named.
func TestACustomerAddressOfAnotherListenerIsRefused(t *testing.T) {
	list := listOf(t, "shop.example.test "+hexFill(1)+" "+hexFill(2)+" 127.0.0.1:9101")
	err := checkCustomerAddresses(list, map[string]string{"--sni-listen": "127.0.0.1:9101"})
	if err == nil || !strings.Contains(err.Error(), "shop.example.test") {
		t.Fatalf("an address of the command's own listener was accepted: %v", err)
	}
	if err := checkCustomerAddresses(list, map[string]string{"--sni-listen": "127.0.0.1:9100"}); err != nil {
		t.Fatalf("a different address was refused: %v", err)
	}
}

// Each customer gets its own intake on its own address; a removal retires only that customer, and its
// intake stops accepting connections.
func TestCustomersGetTheirOwnIntakesAndARemovalRetiresOnlyThatOne(t *testing.T) {
	ports := freeLoopbackPorts(t, 2)
	list := listOf(t,
		"one.example.test "+hexFill(1)+" "+hexFill(2)+" "+ports[0],
		"two.example.test "+hexFill(3)+" "+hexFill(4)+" "+ports[1],
	)
	cs, err := newCustomerIntakes(acct(7), list, map[string]string{"--sni-listen": "127.0.0.1:1"}, buildFor(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.byAcct) != 2 {
		t.Fatalf("%d customers, want two", len(cs.byAcct))
	}
	logf := func(string, ...any) {}
	if err := cs.startAll(context.Background(), logf); err != nil {
		t.Fatal(err)
	}
	if n := len(sortedAccounts(cs.byAcct)); n != 2 {
		t.Fatalf("%d intakes in force, want two", n)
	}
	gone := acct(1)
	l := newTestSNI(t)
	if _, _, err := cs.retireAccount(gone, l); err != nil {
		t.Fatal(err)
	}
	if _, ok := cs.byAcct[gone]; ok {
		t.Fatal("a removed customer is still in force")
	}
	if _, ok := cs.byAcct[acct(3)]; !ok {
		t.Fatal("another customer was removed with it")
	}
	waitRefused(t, ports[0])
	if conn, err := net.DialTimeout("tcp", ports[1], time.Second); err != nil {
		t.Fatalf("the other customer's intake stopped: %v", err)
	} else {
		_ = conn.Close()
	}
}

// A reload retires a customer that is gone, gives its address to a new one, tries a customer whose intake did
// not start again, and leaves the list in force when a line names the command's own group.
func TestAReloadRetiresStartsAndTriesAgain(t *testing.T) {
	ports := freeLoopbackPorts(t, 2)
	path := filepath.Join(t.TempDir(), "customers.txt")
	write := func(lines ...string) {
		t.Helper()
		if err := writeFile(path, strings.Join(lines, "\n")+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	line := func(name string, account byte, addr string) string {
		return name + ".example.test " + hexFill(account) + " " + hexFill(2) + " " + addr
	}
	build := buildFor(t)
	write(line("one", 1, ports[0]))
	list, err := gateway.ReadCustomerList(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newCustomerIntakes(acct(1), list, nil, build); err == nil {
		t.Fatal("the command's own group was accepted as a customer")
	}
	cs, err := newCustomerIntakes(acct(7), list, nil, build)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.startAll(t.Context(), t.Logf); err != nil {
		t.Fatal(err)
	}
	l := newTestSNI(t)
	reload := func() { cs.reload(t.Context(), path, l, nil, build, t.Logf) }
	answers := func(addr string) bool {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	}

	write(line("one", 1, ports[0]), line("group", 7, ports[1]))
	reload()
	if len(cs.byAcct) != 1 || answers(ports[1]) {
		t.Fatal("a list that names the command's own group was applied")
	}

	// The new customer takes the address of the one that is gone. The other address is busy.
	busy, err := net.Listen("tcp", ports[1])
	if err != nil {
		t.Fatal(err)
	}
	write(line("two", 3, ports[0]), line("three", 4, ports[1]))
	reload()
	if cs.byAcct[acct(1)] != nil || cs.byAcct[acct(3)] == nil || !answers(ports[0]) {
		t.Fatal("the new customer does not answer on the freed address")
	}
	if cs.byAcct[acct(4)] != nil {
		t.Fatal("a customer whose intake did not start is in force")
	}
	if err := busy.Close(); err != nil {
		t.Fatal(err)
	}
	reload()
	if cs.byAcct[acct(4)] == nil || !answers(ports[1]) {
		t.Fatal("the customer whose intake did not start was not tried again")
	}
}

// Until a customer's route is built, no name is served for it.
func TestNoNameIsServedBeforeTheCustomersRouteIsBuilt(t *testing.T) {
	cs := &customerIntakes{byAcct: map[[32]byte]*customerSlot{}}
	if _, err := cs.gatewayFor(gateway.CustomerEntry{Account: acct(1)}); err == nil {
		t.Fatal("a name with no customer was given a route")
	}
	cs.byAcct[acct(1)] = &customerSlot{}
	if _, err := cs.gatewayFor(gateway.CustomerEntry{Account: acct(1)}); err == nil {
		t.Fatal("a customer's name was given a route before the route is built")
	}
}

// fakeRoutes gives each customer a route whose builder runs until the route is stopped.
func fakeRoutes(t *testing.T) func(context.Context, *customerSlot) (*customerRoute, error) {
	t.Helper()
	return func(ctx context.Context, slot *customerSlot) (*customerRoute, error) {
		gw, err := gateway.New(gateway.Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
			Endpoints: map[uint64]string{1: "127.0.0.1:1"}, AllowLoopbackEndpoints: true, Quorum: 1, Now: time.Now})
		if err != nil {
			return nil, err
		}
		rctx, cancel := context.WithCancel(ctx)
		r := &customerRoute{gw: gw, cancel: cancel, done: make(chan struct{})}
		go func() {
			defer close(r.done)
			<-rctx.Done()
		}()
		return r, nil
	}
}

// Each customer has its own route and gateway, and a name gets the gateway of its own customer only.
func TestEachCustomerHasItsOwnRouteAndGateway(t *testing.T) {
	ports := freeLoopbackPorts(t, 2)
	list := listOf(t,
		"one.example.test "+hexFill(1)+" "+hexFill(2)+" "+ports[0],
		"two.example.test "+hexFill(3)+" "+hexFill(4)+" "+ports[1],
	)
	cs, err := newCustomerIntakes(acct(7), list, nil, buildFor(t))
	if err != nil {
		t.Fatal(err)
	}
	cs.route = fakeRoutes(t)
	if err := cs.startAll(t.Context(), t.Logf); err != nil {
		t.Fatal(err)
	}
	one, two := cs.byAcct[acct(1)], cs.byAcct[acct(3)]
	if one.route == nil || two.route == nil || one.route == two.route || one.route.gw == two.route.gw {
		t.Fatal("two customers do not have their own route and gateway")
	}
	gwOne, err := cs.gatewayFor(gateway.CustomerEntry{Account: acct(1)})
	if err != nil || gwOne != one.route.gw {
		t.Fatalf("a name of customer one got another gateway: %v", err)
	}
	gwTwo, err := cs.gatewayFor(gateway.CustomerEntry{Account: acct(3)})
	if err != nil || gwTwo != two.route.gw {
		t.Fatalf("a name of customer two got another gateway: %v", err)
	}
	cs.retireAccount(acct(1), newTestSNI(t))
	if _, err := cs.gatewayFor(gateway.CustomerEntry{Account: acct(1)}); err == nil {
		t.Fatal("a removed customer still has a gateway")
	}
	select {
	case <-two.route.done:
		t.Fatal("another customer's route stopped with the removal")
	default:
	}
	cs.retireAccount(acct(3), newTestSNI(t))
}

// A removal stops the customer's route before its names are taken away, and a list applied at the same
// moment does not recreate a removed customer's route.
func TestARemovalStopsTheRouteAndTheSameListRecreatesNothing(t *testing.T) {
	ports := freeLoopbackPorts(t, 2)
	path := filepath.Join(t.TempDir(), "customers.txt")
	line := func(name string, account byte, addr string) string {
		return name + ".example.test " + hexFill(account) + " " + hexFill(2) + " " + addr
	}
	if err := writeFile(path, line("one", 1, ports[0])+"\n"+line("two", 3, ports[1])+"\n"); err != nil {
		t.Fatal(err)
	}
	list, err := gateway.ReadCustomerList(path)
	if err != nil {
		t.Fatal(err)
	}
	build := buildFor(t)
	cs, err := newCustomerIntakes(acct(7), list, nil, build)
	if err != nil {
		t.Fatal(err)
	}
	cs.route = fakeRoutes(t)
	if err := cs.startAll(t.Context(), t.Logf); err != nil {
		t.Fatal(err)
	}
	gone := cs.byAcct[acct(1)].route
	if err := writeFile(path, line("two", 3, ports[1])+"\n"); err != nil {
		t.Fatal(err)
	}
	cs.reload(t.Context(), path, newTestSNI(t), nil, build, t.Logf)
	select {
	case <-gone.done:
	default:
		t.Fatal("the removed customer's route was not stopped")
	}
	if _, ok := cs.byAcct[acct(1)]; ok {
		t.Fatal("the removed customer is still in force")
	}
	if _, err := cs.gatewayFor(gateway.CustomerEntry{Account: acct(1)}); err == nil {
		t.Fatal("a removed customer's name got a route in the same list")
	}
	if cs.byAcct[acct(3)].route == nil {
		t.Fatal("the remaining customer lost its route")
	}
}

// freeLoopbackPorts returns n loopback addresses with explicit ports that nothing is using now.
//
// The ports are taken from below the kernel's default ephemeral range (32768 and up). The tests' own
// outgoing connections take their source ports from that range, so a port taken from it could be
// grabbed by such a connection between this check and the intake's bind, which then fails with
// "address already in use".
func freeLoopbackPorts(t *testing.T, n int) []string {
	t.Helper()
	out := make([]string, 0, n)
	for attempt := 0; len(out) < n; attempt++ {
		if attempt > 1000 {
			t.Fatal("no free loopback port below the ephemeral range")
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(20000+rand.Intn(12000)))
		if slices.Contains(out, addr) {
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = ln.Close()
		out = append(out, addr)
	}
	return out
}

// waitRefused waits until nothing accepts on addr any more.
func waitRefused(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		if time.Now().After(deadline) {
			t.Fatal("a removed customer's intake still accepts connections")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// servedBy says which backend a visitor of name reaches through the listener: the index of the backend
// that receives the visitor's bytes, or -1 when the name is refused.
func servedBy(t *testing.T, l *gateway.SNIListener, name string, backends []net.Listener) int {
	t.Helper()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	refused := make(chan struct{})
	go func() {
		defer close(refused)
		_ = tls.Client(conn, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12, CurvePreferences: pki.CurvePreferences()}).Handshake()
	}()
	reached := make(chan int, len(backends))
	var accepting sync.WaitGroup
	for i, b := range backends {
		_ = b.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
		accepting.Add(1)
		go func() {
			defer accepting.Done()
			if c, err := b.Accept(); err == nil {
				_ = c.Close()
				reached <- i
			}
		}()
	}
	// Every accept ends before the probe returns. Otherwise an accept left over from this probe could
	// take the connection of the next probe, which would then look like a name that reaches no backend.
	defer func() {
		for _, b := range backends {
			_ = b.(*net.TCPListener).SetDeadline(time.Now())
		}
		accepting.Wait()
	}()
	select {
	case i := <-reached:
		return i
	case <-refused:
		select {
		case i := <-reached:
			return i
		case <-time.After(100 * time.Millisecond):
			return -1
		}
	}
}

// The list read at the start is served without waiting for a change of the file, and a customer whose
// commitment changes gets a new route: its old one is stopped, and its names reach the new group only.
// A new route that cannot be built is tried again.
func TestTheFirstListIsServedAndANewCommitmentGetsANewRoute(t *testing.T) {
	backends := make([]net.Listener, 2)
	for i := range backends {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		backends[i] = ln
	}
	port := freeLoopbackPorts(t, 1)[0]
	path := filepath.Join(t.TempDir(), "customers.txt")
	write := func(commitment byte) {
		if err := writeFile(path, "one.example.test "+hexFill(1)+" "+hexFill(commitment)+" "+port+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	write(1)
	list, err := gateway.ReadCustomerList(path)
	if err != nil {
		t.Fatal(err)
	}
	build := buildFor(t)
	cs, err := newCustomerIntakes(acct(7), list, nil, build)
	if err != nil {
		t.Fatal(err)
	}
	failing := false
	fake := fakeRoutes(t)
	cs.route = func(ctx context.Context, slot *customerSlot) (*customerRoute, error) {
		if failing {
			return nil, errors.New("not now")
		}
		r, err := fake(ctx, slot)
		if err != nil {
			return nil, err
		}
		// Commitment 1 is the first backend's group, commitment 2 the second's.
		backend := backends[slot.entry.Commitment[0]-1].Addr().String()
		r.gw, err = gateway.New(gateway.Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
			Endpoints: map[uint64]string{1: backend}, AllowLoopbackEndpoints: true,
			AllowedObservers: []string{gateway.SelfObserver}, Quorum: 1, Now: time.Now})
		if err != nil {
			return nil, err
		}
		if !r.gw.Record(replicaroute.Observation{Lease: 1, Observer: gateway.SelfObserver, Sequence: 1, Healthy: true, Deadline: time.Now().Add(time.Minute)}) {
			return nil, errors.New("the observation was refused")
		}
		return r, nil
	}
	l := newTestSNI(t)
	go func() { _ = l.Serve(t.Context()) }()
	for l.Addr() == nil {
		time.Sleep(time.Millisecond)
	}
	if err := cs.startAll(t.Context(), t.Logf); err != nil {
		t.Fatal(err)
	}
	cs.serveNames(l, t.Logf)
	if got := servedBy(t, l, "one.example.test", backends); got != 0 {
		t.Fatalf("the first list's name reached backend %d, want the first group's", got)
	}

	first := cs.byAcct[acct(1)].route
	failing = true
	write(2)
	cs.reload(t.Context(), path, l, nil, build, t.Logf)
	select {
	case <-first.done:
	default:
		t.Fatal("the old commitment's route was not stopped")
	}
	if got := servedBy(t, l, "one.example.test", backends); got != -1 {
		t.Fatalf("with no route for the new commitment the name reached backend %d", got)
	}
	failing = false
	cs.reload(t.Context(), path, l, nil, build, t.Logf)
	if got := servedBy(t, l, "one.example.test", backends); got != 1 {
		t.Fatalf("after the commitment changed the name reached backend %d, want the new group's", got)
	}
	cs.retireAccount(acct(1), l)
	if got := servedBy(t, l, "one.example.test", backends); got != -1 {
		t.Fatalf("a removed customer's name reached backend %d", got)
	}
}

// One customer has one route, so a list that gives its names two commitments is refused.
func TestACustomerWithTwoCommitmentsIsRefused(t *testing.T) {
	list := listOf(t,
		"one.example.test "+hexFill(1)+" "+hexFill(2)+" 127.0.0.1:7901",
		"two.example.test "+hexFill(1)+" "+hexFill(3)+" 127.0.0.1:7901",
	)
	if _, err := newCustomerIntakes(acct(7), list, nil, buildFor(t)); err == nil {
		t.Fatal("a customer with two commitments was accepted")
	}
}
