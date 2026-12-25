package main

import (
	"path/filepath"
	"testing"
)

// A script that runs the same command for a new expiry: a run cut before the gateway answers leaves the
// saved renewal in place, the next run finishes it, and the run after that signs the new expiry.
func TestAPendingRenewalIsFinishedBeforeANewExpiry(t *testing.T) {
	d, _ := signedDeclaration(t) // expiry 5000
	const gw, lease, head, next = "gw", uint64(7), uint64(1000), uint64(6000)
	path := filepath.Join(t.TempDir(), "ingress.json")
	st := ingressState{Renewal: &ingressRenewal{Key: "1", Gateway: gw, Declaration: ingressFileOf(d)}}
	if err := saveIngressState(path, st); err != nil {
		t.Fatal(err)
	}
	// Run 1, cut before the gateway answered: the saved renewal is still there and still pending.
	saved, pending, err := pendingRenewalFirst(path, lease, gw, next, head)
	if err != nil || !pending || saved.Expiry != d.Expiry || saved.Revision != d.Revision {
		t.Fatalf("run 1: pending=%v expiry=%d rev=%d err=%v; want the saved renewal", pending, saved.Expiry, saved.Revision, err)
	}
	// Run 2: finishes the saved renewal; the gateway answers 204, which clears it.
	saved, pending, err = pendingRenewalFirst(path, lease, gw, next, head)
	if err != nil || !pending || saved.Expiry != d.Expiry {
		t.Fatalf("run 2: pending=%v expiry=%d err=%v; want the saved renewal again", pending, saved.Expiry, err)
	}
	if err := pairSetRenewal(path, lease, nil); err != nil {
		t.Fatal(err)
	}
	// Run 3: nothing is pending, so the new expiry is signed.
	if _, pending, err := pendingRenewalFirst(path, lease, gw, next, head); err != nil || pending {
		t.Fatalf("run 3: pending=%v err=%v; want the new expiry to go ahead", pending, err)
	}
	// Another gateway's saved renewal never blocks this one.
	st.Renewal = &ingressRenewal{Key: "1", Gateway: "other", Declaration: ingressFileOf(d)}
	if err := saveIngressState(path, st); err != nil {
		t.Fatal(err)
	}
	if _, pending, _ := pendingRenewalFirst(path, lease, gw, next, head); pending {
		t.Fatal("another gateway's saved renewal was finished for this one")
	}
}
