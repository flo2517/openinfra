package gateway

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeList(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// openSNI opens a connection for a name, checks that it is served, and leaves it open.
func openSNI(t *testing.T, addr net.Addr, name string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(clientHelloFor(name)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 64)); err != nil {
		t.Fatalf("%s is not served: %v", name, err)
	}
	return c
}

func wantClosed(t *testing.T, c net.Conn, what string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.Read(make([]byte, 64))
	if ne, ok := err.(net.Error); err == nil || ok && ne.Timeout() {
		t.Fatalf("%s is still open: %v", what, err)
	}
}

// A name taken down is refused at once and its connections close, a name under it is not touched,
// and it is served again when it comes off the list, without a new SetRoute.
func TestATakenDownNameClosesAtOnceAndComesBackWhenItLeavesTheList(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	for _, n := range []string{"shop.example.test", "a.shop.example.test"} {
		if err := l.SetRoute(n, sniGateway(t, startSNIReplica(t, n), clk)); err != nil {
			t.Fatal(err)
		}
	}
	listed, under := openSNI(t, l.Addr(), "shop.example.test"), openSNI(t, l.Addr(), "a.shop.example.test")
	if closed := l.SetTakeDown(TakeDown{Names: map[string]struct{}{"shop.example.test": {}}}); closed != 1 {
		t.Fatalf("closed %d connections, want 1", closed)
	}
	wantClosed(t, listed, "the connection of a name taken down")
	if _, err := under.Write([]byte("x")); err != nil {
		t.Fatalf("the connection of a name that is not listed: %v", err)
	}
	if got, err := sniSend(t, l.Addr(), clientHelloFor("shop.example.test")); err == nil {
		t.Fatalf("a name taken down got an answer: %q", got)
	}
	l.SetTakeDown(TakeDown{})
	openSNI(t, l.Addr(), "shop.example.test")
}

// A customer taken down is refused under every name, and the other customers are not touched.
func TestATakenDownCustomerClosesUnderEveryName(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	own := &fakeOwnRoutes{}
	own.set("one.example.test", 1)
	own.set("two.example.test", 1)
	own.set("other.example.test", 2)
	if err := l.SetOwnRoutes(own, ownSNIGateway(t, clk, map[uint64]*sniReplica{1: startSNIReplica(t, "a"), 2: startSNIReplica(t, "b")})); err != nil {
		t.Fatal(err)
	}
	one, two := openSNI(t, l.Addr(), "one.example.test"), openSNI(t, l.Addr(), "two.example.test")
	openSNI(t, l.Addr(), "other.example.test")
	if closed := l.SetTakeDown(TakeDown{Accounts: map[[32]byte]struct{}{{1}: {}}}); closed != 2 {
		t.Fatalf("closed %d connections, want the customer's 2", closed)
	}
	wantClosed(t, one, "the customer's first name")
	wantClosed(t, two, "the customer's second name")
	if got, err := sniSend(t, l.Addr(), clientHelloFor("one.example.test")); err == nil {
		t.Fatalf("a customer taken down got an answer: %q", got)
	}
	openSNI(t, l.Addr(), "other.example.test")
}

// The plain routes belong to the group's customer: they close with that customer, stay open for
// another, and close when nobody said whose they are.
func TestThePlainRoutesCloseWithTheGroupsCustomer(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	if err := l.SetRoute("shop.example.test", sniGateway(t, startSNIReplica(t, "a"), clk)); err != nil {
		t.Fatal(err)
	}
	list := TakeDown{Accounts: map[[32]byte]struct{}{{9}: {}}}
	l.SetTakeDown(list)
	if got, err := sniSend(t, l.Addr(), clientHelloFor("shop.example.test")); err == nil {
		t.Fatalf("a plain route with no known customer got an answer: %q", got)
	}
	l.SetGroupAccount([32]byte{8})
	c := openSNI(t, l.Addr(), "shop.example.test")
	list = TakeDown{Accounts: map[[32]byte]struct{}{{8}: {}}}
	if closed := l.SetTakeDown(list); closed != 1 {
		t.Fatalf("closed %d connections, want 1", closed)
	}
	wantClosed(t, c, "the group's connection")
}

func TestTheTakeDownListIsReadLineByLineAndABadLineRefusesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "takedown.txt")
	account := strings.Repeat("0a", 32)
	writeList(t, path, "# list of names\r\nshop.example # a comment\n\n  blog.example\naccount "+account+" # a customer\naccount 0x"+strings.Repeat("0B", 32)+"\n")
	list, err := ReadTakeDown(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Names) != 2 || !list.name("shop.example") || !list.name("blog.example") || len(list.Accounts) != 2 || !list.account([32]byte([]byte(strings.Repeat("\x0a", 32))), true) {
		t.Fatalf("read %v, want two names and two accounts", list)
	}
	for _, bad := range []string{"Bad_Name", "Shop.example", "shop.example.", "*.example", "shop.example blog.example", "account", "account 0a", account} {
		writeList(t, path, "shop.example\n"+bad+"\n")
		if _, err := ReadTakeDown(path); err == nil {
			t.Fatalf("the line %q was read", bad)
		}
	}
	if _, err := ReadTakeDown(path + ".missing"); err == nil {
		t.Fatal("a missing list was read")
	}
}

// The watcher applies a changed list, says so even when it closed nothing, and keeps the list in
// force when the file is wrong or gone.
func TestTheWatcherAppliesAChangedListAndKeepsItWhenTheFileIsWrong(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "takedown.txt")
	writeList(t, path, "shop.example\n")
	ctx, cancel := context.WithCancel(context.Background())
	lines := make(chan string, 100)
	done := make(chan struct{})
	go func() {
		defer close(done)
		WatchTakeDown(ctx, l, path, TakeDown{}, 5*time.Millisecond, func(f string, a ...any) {
			select {
			case lines <- fmt.Sprintf(f, a...):
			default:
			}
		})
	}()
	defer func() { cancel(); <-done }()
	next := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if !strings.Contains(got, want) {
				t.Fatalf("log line %q, want %q", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no log line; want %q", want)
		}
	}
	denied := func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.denied.name("shop.example")
	}
	next("a new list is in force: 1 name(s), 0 account(s)")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	next("the list in force stays")
	if !denied() {
		t.Fatal("a missing file put the name back")
	}
}
