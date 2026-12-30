package gateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// filled is 32 bytes of one value, as hex.
func filled(b byte) string { return strings.Repeat(fmt.Sprintf("%02x", b), 32) }

func filledBytes(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

// The list is read line by line: a name, an account and a commitment. A bad or missing field refuses the
// whole read.
func TestTheCustomerListIsReadAndABadLineRefusesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "customers.txt")
	writeList(t, path, "# names of customers\nshop.example.test "+filled(0x0a)+" "+filled(0x1a)+" # one\n\nblog.example.test 0x"+filled(0x0b)[0:]+" "+filled(0x1b)+"\n")
	list, err := ReadCustomerList(path)
	if err != nil {
		t.Fatal(err)
	}
	want := CustomerEntry{Account: filledBytes(0x0a), Commitment: filledBytes(0x1a)}
	if len(list) != 2 || list["shop.example.test"] != want {
		t.Fatalf("read %v, want two names", list)
	}
	for _, bad := range []string{
		"Shop.example.test " + filled(1) + " " + filled(2),
		"shop.example.test " + filled(1),
		"shop.example.test " + filled(1) + " " + filled(2) + " extra",
		"shop.example.test " + filled(1) + " " + strings.Repeat("00", 32),
		"shop.example.test " + filled(1) + " 0a",
		"shop.example.test " + filled(1) + " " + filled(2) + "\nshop.example.test " + filled(1) + " " + filled(2),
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
	a := CustomerEntry{Account: filledBytes(1), Commitment: filledBytes(11)}
	b := CustomerEntry{Account: filledBytes(2), Commitment: filledBytes(12)}
	bad := CustomerEntry{Account: filledBytes(9), Commitment: filledBytes(19)}
	gatewayFor := func(e CustomerEntry) (*Gateway, error) {
		if e.Account == bad.Account {
			return nil, errors.New("the customer has no gateway")
		}
		return sniGateway(t, startSNIReplica(t, "r"), clk), nil
	}
	list := CustomerList{"one.example.test": a, "two.example.test": a, "bad.example.test": bad}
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

// replaceList writes the file the way an operator should: a new file renamed over the old one, so the
// watcher never reads a half-written file (a truncated file is an empty, valid list).
func replaceList(t *testing.T, path, text string) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// The watcher applies a changed list without a restart, and keeps the list in force when the file is
// bad or gone.
func TestTheCustomerListIsReadAgainWithoutARestart(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	gatewayFor := func(CustomerEntry) (*Gateway, error) { return sniGateway(t, startSNIReplica(t, "w"), clk), nil }
	path := filepath.Join(t.TempDir(), "customers.txt")
	writeList(t, path, "shop.example.test "+filled(0x0c)+" "+filled(0x1c)+"\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		WatchCustomerList(ctx, l, path, nil, 5*time.Millisecond, gatewayFor, func(string, ...any) {})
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
	replaceList(t, path, "shop.example.test "+filled(0x0c)+"\n")
	time.Sleep(50 * time.Millisecond)
	if _, ok := l.ownedNames()["shop.example.test"]; !ok {
		t.Fatal("a bad list took the name down")
	}
}
