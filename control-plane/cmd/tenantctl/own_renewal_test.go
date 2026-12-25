package main

import (
	"errors"
	"testing"
)

// A saved renewal is sent again only while it still matches: the same lease, port, key, gateway
// and expiry, an expiry ahead of the head, a revision above every held one, and a good signature.
func TestASavedRenewalIsSentAgainOnlyWhileItMatches(t *testing.T) {
	d, _ := signedDeclaration(t)
	s := ingressSend{label: d.Label, lease: 7, port: 8080, gateway: [32]byte{0x67}, expiry: 5000}
	genesis := [32]byte{0x6e}
	account := d.Account
	if err := checkReusedDeclaration(d, s, genesis, account, 1000, 0); err != nil {
		t.Fatalf("a matching saved renewal was refused: %v", err)
	}
	cases := map[string]func() error{
		"expired": func() error { return checkReusedDeclaration(d, s, genesis, account, 5000, 0) },
		"port changed": func() error {
			x := s
			x.port = 9090
			return checkReusedDeclaration(d, x, genesis, account, 1000, 0)
		},
		"expiry changed": func() error {
			x := s
			x.expiry = 6000
			return checkReusedDeclaration(d, x, genesis, account, 1000, 0)
		},
		"key changed": func() error {
			other := [32]byte{0x01}
			return checkReusedDeclaration(d, s, genesis, other, 1000, 0)
		},
		"revision not above the held one": func() error { return checkReusedDeclaration(d, s, genesis, account, 1000, d.Revision) },
	}
	for name, run := range cases {
		if err := run(); !errors.Is(err, errStaleRenewal) {
			t.Errorf("%s: want errStaleRenewal, got %v", name, err)
		}
	}
}

// The saved renewal is found by its gateway and names its slot; another gateway's is not used.
func TestASavedRenewalNamesItsSlotAndGateway(t *testing.T) {
	d, _ := signedDeclaration(t)
	gw := "0000000000000000000000000000000000000000000000000000000000000067"
	st := ingressState{Renewal: &ingressRenewal{Key: "2", Gateway: gw, Declaration: ingressFileOf(d)}}
	if _, slot, ok := pairSavedRenewal(st, gw); !ok || slot != 2 {
		t.Fatalf("the saved renewal: slot %d, ok %v; want slot 2", slot, ok)
	}
	if _, _, ok := pairSavedRenewal(st, "other"); ok {
		t.Fatal("another gateway's saved renewal was used")
	}
	st.Renewal.Key = "9"
	if _, _, ok := pairSavedRenewal(st, gw); ok {
		t.Fatal("a saved renewal for a slot that does not exist was used")
	}
	var none ingressState
	if _, _, ok := pairSavedRenewal(none, gw); ok {
		t.Fatal("a state without a saved renewal reported one")
	}
}

// The saved renewal is kept in the state file, and clearing it removes it.
func TestTheSavedRenewalIsKeptInTheStateFileUntilCleared(t *testing.T) {
	d, _ := signedDeclaration(t)
	path := t.TempDir() + "/state.json"
	if err := saveIngressState(path, ingressState{Lease: 7, Slots: map[string]ingressSlotRecord{}}); err != nil {
		t.Fatal(err)
	}
	if err := pairSetRenewal(path, 7, &ingressRenewal{Key: "1", Gateway: "gw", Declaration: ingressFileOf(d)}); err != nil {
		t.Fatal(err)
	}
	st, err := loadIngressState(path, 7)
	if err != nil {
		t.Fatal(err)
	}
	if st.Renewal == nil || st.Renewal.Key != "1" {
		t.Fatalf("the saved renewal was not kept: %+v", st.Renewal)
	}
	if err := pairSetRenewal(path, 7, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = loadIngressState(path, 7); st.Renewal != nil {
		t.Fatal("the saved renewal was not cleared")
	}
}
