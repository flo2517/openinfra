package main

import (
	"context"
	"errors"
	"testing"
)

type fakeRotation struct {
	identities map[[32]byte][32]byte
	inForce    map[[32]byte][32]byte
	err        error
}

func (f *fakeRotation) IdentityOfKeyAt(_ context.Context, _ string, key [32]byte) ([32]byte, bool, error) {
	if f.err != nil {
		return [32]byte{}, false, f.err
	}
	id, ok := f.identities[key]
	return id, ok, nil
}

func (f *fakeRotation) PresentKeyAt(_ context.Context, _ string, account [32]byte) ([32]byte, error) {
	if f.err != nil {
		return [32]byte{}, f.err
	}
	if k, ok := f.inForce[account]; ok {
		return k, nil
	}
	return account, nil
}

// Not rotated: the wallet key signs for itself and is in force.
func TestSigningAccountWithoutRotationIsTheWalletKey(t *testing.T) {
	wallet := [32]byte{1}
	acct, in, err := signingAccount(context.Background(), &fakeRotation{}, "h", wallet)
	if err != nil || acct != wallet || in != wallet {
		t.Fatalf("no rotation: account %x, in force %x, err %v", acct, in, err)
	}
}

// Rotated in: the wallet key signs for the identity it was rotated in for, and is the key in force.
func TestSigningAccountAfterRotationIsTheLeaseAccount(t *testing.T) {
	account, newKey := [32]byte{0xA}, [32]byte{0xB}
	chain := &fakeRotation{identities: map[[32]byte][32]byte{newKey: account}, inForce: map[[32]byte][32]byte{account: newKey}}
	acct, in, err := signingAccount(context.Background(), chain, "h", newKey)
	if err != nil || acct != account || in != newKey {
		t.Fatalf("rotated: account %x, in force %x, err %v", acct, in, err)
	}
}

// An unreadable chain refuses: it never falls back to the wallet key as the account.
func TestSigningAccountRefusesOnAnUnreadableChain(t *testing.T) {
	chain := &fakeRotation{err: errors.New("rpc down")}
	if _, _, err := signingAccount(context.Background(), chain, "h", [32]byte{1}); err == nil {
		t.Fatal("an unreadable chain must refuse, not fall back to the wallet key")
	}
}
