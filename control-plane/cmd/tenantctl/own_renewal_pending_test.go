package main

import "testing"

// A renewal saved for another expiry is finished before a new expiry is signed.
func TestANewExpiryWaitsForTheSavedRenewal(t *testing.T) {
	d, _ := signedDeclaration(t) // expiry 5000
	gw := "gw"
	st := ingressState{Renewal: &ingressRenewal{Key: "1", Gateway: gw, Declaration: ingressFileOf(d)}}
	if err := pairRenewalPending(st, gw, 5000, 1000); err != nil {
		t.Fatalf("the same expiry as the saved renewal was refused: %v", err)
	}
	if err := pairRenewalPending(st, gw, 6000, 1000); err == nil {
		t.Fatal("a new expiry was signed while the saved renewal is unfinished")
	}
	if err := pairRenewalPending(st, gw, 6000, 5000); err != nil {
		t.Fatalf("an expired saved renewal blocked the new expiry: %v", err)
	}
	if err := pairRenewalPending(st, "other", 6000, 1000); err != nil {
		t.Fatalf("another gateway's saved renewal blocked this one: %v", err)
	}
}
