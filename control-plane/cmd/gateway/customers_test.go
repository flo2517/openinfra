package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/gateway"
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
	reload := func() {
		cs.reload(t.Context(), path, l, nil, build, func(ctx context.Context, slot *customerSlot) error {
			_, err := slot.intake.Start(ctx, slot.entry.Intake)
			return err
		}, noRoute, t.Logf)
	}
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
	if _, err := noRoute(gateway.CustomerEntry{}); err == nil {
		t.Fatal("a customer's name was given a route before the route is built")
	}
}

// freeLoopbackPorts returns n loopback addresses with explicit ports that nothing is using now.
func freeLoopbackPorts(t *testing.T, n int) []string {
	t.Helper()
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, ln.Addr().String())
		_ = ln.Close()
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
