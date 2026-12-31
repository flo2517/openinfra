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

// The list is read line by line: a name, an account, a commitment and an intake address. A bad or
// missing field refuses the whole read.
func TestTheCustomerListIsReadAndABadLineRefusesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "customers.txt")
	writeList(t, path, "# names of customers\nshop.example.test "+filled(0x0a)+" "+filled(0x1a)+" 127.0.0.1:9101 # one\n\nblog.example.test 0x"+filled(0x0b)+" "+filled(0x1b)+" 127.0.0.1:9102\n")
	list, err := ReadCustomerList(path)
	if err != nil {
		t.Fatal(err)
	}
	want := CustomerEntry{Account: filledBytes(0x0a), Commitment: filledBytes(0x1a), Intake: "127.0.0.1:9101"}
	if len(list) != 2 || list["shop.example.test"] != want {
		t.Fatalf("read %v, want two names", list)
	}
	for _, bad := range []string{
		"Shop.example.test " + filled(1) + " " + filled(2) + " 127.0.0.1:9101",
		"shop.example.test " + filled(1) + " " + filled(2),
		"shop.example.test " + filled(1) + " " + filled(2) + " 127.0.0.1:9101 extra",
		"shop.example.test " + filled(1) + " " + strings.Repeat("00", 32) + " 127.0.0.1:9101",
		"shop.example.test " + filled(1) + " 0a 127.0.0.1:9101",
		"shop.example.test " + filled(1) + " " + filled(2) + " 192.0.2.10:9101",
		"shop.example.test " + filled(1) + " " + filled(2) + " 127.0.0.1:0",
		"shop.example.test " + filled(1) + " " + filled(2) + " 127.0.0.1",
		"shop.example.test " + filled(1) + " " + filled(2) + " [::1]",
		"shop.example.test " + filled(1) + " " + filled(2) + " 127.0.0.1:9101\nshop.example.test " + filled(1) + " " + filled(2) + " 127.0.0.1:9102",
		"shop.example.test " + filled(1) + " " + filled(2) + " 127.0.0.1:9101\nblog.example.test " + filled(3) + " " + filled(4) + " 127.0.0.1:9101",
		"shop.example.test " + filled(1) + " " + filled(2) + " 127.0.0.1:9101\nblog.example.test " + filled(3) + " " + filled(4) + " 127.0.0.1:09101",
		"shop.example.test " + filled(1) + " " + filled(2) + " 127.0.0.1:9101\nblog.example.test " + filled(1) + " " + filled(4) + " 127.0.0.1:9102",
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

// A list with more customers than one process may hold is refused.
func TestACustomerListIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "customers.txt")
	text := ""
	for i := 1; i <= MaxCustomers+1; i++ {
		text += fmt.Sprintf("c%d.example.test %s %s 127.0.0.1:%d\n", i, filled(byte(i)), filled(1), 9100+i)
		writeList(t, path, text)
		if _, err := ReadCustomerList(path); (err == nil) != (i <= MaxCustomers) {
			t.Fatalf("%d customers: %v", i, err)
		}
	}
}

// A customer with two names has one intake: both lines carry its address, and reading the same list
// again is not a change of address.
func TestACustomerWithTwoNamesHasOneIntake(t *testing.T) {
	path := filepath.Join(t.TempDir(), "customers.txt")
	writeList(t, path, "shop.example.test "+filled(1)+" "+filled(2)+" 127.0.0.1:9101\nblog.example.test "+filled(1)+" "+filled(3)+" 127.0.0.1:9101\n")
	list, err := ReadCustomerList(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("read %v, want two names", list)
	}
	if err := CheckIntakesUnchanged(list, list); err != nil {
		t.Fatalf("the list in force is refused when it is read again: %v", err)
	}
}

// An intake address that changes for a customer in force refuses the reload, and a new customer
// with a new address is allowed.
func TestAnIntakeAddressDoesNotMoveWithoutARestart(t *testing.T) {
	in := CustomerList{"shop.example.test": {Account: filledBytes(1), Intake: "127.0.0.1:9101"}}
	same := CustomerList{"shop.example.test": {Account: filledBytes(1), Intake: "127.0.0.1:9101"}, "blog.example.test": {Account: filledBytes(2), Intake: "127.0.0.1:9102"}}
	if err := CheckIntakesUnchanged(in, same); err != nil {
		t.Fatalf("an unchanged address with a new customer is refused: %v", err)
	}
	moved := CustomerList{"shop.example.test": {Account: filledBytes(1), Intake: "127.0.0.1:9199"}}
	if err := CheckIntakesUnchanged(in, moved); err == nil {
		t.Fatal("a moved intake address was allowed without a restart")
	}
	if err := CheckIntakesUnchanged(nil, moved); err != nil {
		t.Fatalf("the first list is refused: %v", err)
	}
}

// A list applies the names: a new name is served for its customer, a name that moves to another
// customer closes its connection first, a name no longer listed is removed, and a name that cannot be
// set does not stop the others.
func TestApplyingACustomerListMovesAndRemovesNames(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	a := CustomerEntry{Account: filledBytes(1), Commitment: filledBytes(11), Intake: "127.0.0.1:9101"}
	b := CustomerEntry{Account: filledBytes(2), Commitment: filledBytes(12), Intake: "127.0.0.1:9102"}
	bad := CustomerEntry{Account: filledBytes(9), Commitment: filledBytes(19), Intake: "127.0.0.1:9109"}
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

// The watcher applies a changed list without a restart, and keeps the list in force when the file is
// bad or gone.
func TestTheCustomerListIsReadAgainWithoutARestart(t *testing.T) {
	clk := &clock{now: time.Unix(1_700_000_000, 0)}
	l := startSNI(t, SNIConfig{})
	gatewayFor := func(CustomerEntry) (*Gateway, error) { return sniGateway(t, startSNIReplica(t, "w"), clk), nil }
	path := filepath.Join(t.TempDir(), "customers.txt")
	writeList(t, path, "shop.example.test "+filled(0x0c)+" "+filled(0x1c)+" 127.0.0.1:9103\n")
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
	// Replace by rename: a truncated file reads as an empty, valid list and would remove the name.
	replaceList(t, path, "shop.example.test "+filled(0x0c)+" "+filled(0x1c)+" 127.0.0.1:9199\n")
	time.Sleep(50 * time.Millisecond)
	if _, ok := l.ownedNames()["shop.example.test"]; !ok {
		t.Fatal("an intake address that moved took the name down")
	}
}

// replaceList writes the file the way an operator should: a new file renamed over the old one.
func replaceList(t *testing.T, path, text string) {
	t.Helper()
	tmp := path + ".new"
	writeList(t, tmp, text)
	if err := renameFile(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func renameFile(from, to string) error { return os.Rename(from, to) }
