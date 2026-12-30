package gateway

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The list is read line by line; a bad line refuses the whole read.
func TestTheCustomerListIsReadAndABadLineRefusesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "customers.txt")
	good := strings.Repeat("0a", 32)
	writeList(t, path, "# names of customers\nshop.example.test "+good+" # one\n\nblog.example.test 0x"+strings.Repeat("0b", 32)+"\n")
	list, err := ReadCustomerList(path)
	if err != nil {
		t.Fatal(err)
	}
	var tenA, tenB [32]byte
	for i := range tenA {
		tenA[i], tenB[i] = 0x0a, 0x0b
	}
	if len(list) != 2 || list["shop.example.test"] != tenA || list["blog.example.test"] != tenB {
		t.Fatalf("read %v, want two names", list)
	}
	for _, bad := range []string{
		"Shop.example.test " + good,
		"shop.example.test",
		"shop.example.test " + strings.Repeat("00", 32),
		"shop.example.test 0a",
		"shop.example.test " + good + "\nshop.example.test " + good,
	} {
		writeList(t, path, bad+"\n")
		if _, err := ReadCustomerList(path); err == nil {
			t.Fatalf("the list %q was read", bad)
		}
	}
	if _, err := ReadCustomerList(path + ".missing"); err == nil {
		t.Fatal("a missing list was read")
	}
}

// A list applies the names: a new name is served for its customer, a name that moves to another
// customer closes its connection first, a name no longer listed is removed, and a name that cannot be
// set does not stop the others.
func TestApplyingACustomerListMovesAndRemovesNames(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	a, b := [32]byte{1}, [32]byte{2}
	gatewayFor := func(account [32]byte) (*Gateway, error) {
		if account == ([32]byte{9}) {
			return nil, errors.New("the customer has no gateway")
		}
		return sniGateway(t, startSNIReplica(t, "r"), clk), nil
	}
	list := CustomerList{"one.example.test": a, "two.example.test": a, "bad.example.test": {9}}
	if _, err := l.ApplyCustomerList(list, gatewayFor); err == nil || !strings.Contains(err.Error(), "bad.example.test") {
		t.Fatalf("a name with no gateway was not reported: %v", err)
	}
	if len(l.ownedNames()) != 2 {
		t.Fatalf("%d names served, want the two that could be set", len(l.ownedNames()))
	}
	moved := openSNI(t, l.Addr(), "one.example.test")
	if _, err := l.ApplyCustomerList(CustomerList{"one.example.test": b, "two.example.test": a}, gatewayFor); err != nil {
		t.Fatal(err)
	}
	wantClosed(t, moved, "the connection of a name that moved to another customer")
	openSNI(t, l.Addr(), "one.example.test")
	if _, err := l.ApplyCustomerList(CustomerList{"one.example.test": b}, gatewayFor); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.ownedNames()["two.example.test"]; ok {
		t.Fatal("a name no longer listed is still served")
	}
}

// The watcher applies a changed list without a restart, and keeps the list in force when the file is
// bad or gone.
func TestTheCustomerListIsReadAgainWithoutARestart(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	gatewayFor := func([32]byte) (*Gateway, error) { return sniGateway(t, startSNIReplica(t, "w"), clk), nil }
	path := filepath.Join(t.TempDir(), "customers.txt")
	writeList(t, path, "shop.example.test "+strings.Repeat("0c", 32)+"\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	lines := make(chan string, 100)
	go func() {
		defer close(done)
		WatchCustomerList(ctx, l, path, nil, 5*time.Millisecond, gatewayFor, func(f string, a ...any) {
			select {
			case lines <- fmt.Sprintf(f, a...):
			default:
			}
		})
	}()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, ok := l.ownedNames()["shop.example.test"]; ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the new list was not applied")
		}
		time.Sleep(5 * time.Millisecond)
	}
	writeList(t, path, "shop.example.test oops\n")
	time.Sleep(50 * time.Millisecond)
	if _, ok := l.ownedNames()["shop.example.test"]; !ok {
		t.Fatal("a bad list took the name down")
	}
}
