package main

import (
	"bufio"
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A wallet key that is not in force is done: the account acts with another key now.
func TestRotationDecisionFollowsTheKeyInForce(t *testing.T) {
	wallet := [32]byte{1}
	other := [32]byte{2}
	now := time.Unix(1_800_000_000, 0)
	if got := decideRotation(wallet, other, nil, now); got != actionDone {
		t.Fatalf("a retired wallet key must be done, got %v", got)
	}
	if got := decideRotation(wallet, wallet, nil, now); got != actionRotate {
		t.Fatalf("the key in force with nothing pending must rotate, got %v", got)
	}
	recent := &rotationMarker{SubmittedAt: now.Unix() - 60}
	if got := decideRotation(wallet, wallet, recent, now); got != actionWait {
		t.Fatalf("a rotation submitted a minute ago must be waited for, not sent again, got %v", got)
	}
	old := &rotationMarker{SubmittedAt: now.Unix() - rotationDeadlineSeconds - 1}
	if got := decideRotation(wallet, wallet, old, now); got != actionRotate {
		t.Fatalf("a rotation whose deadline has passed can be sent again, got %v", got)
	}
}

// The cost the owner sees names the burn, the float, and that the amounts are provisional.
func TestCostTextNamesTheBurnAndTheFloat(t *testing.T) {
	text := rotationCostText(500)
	for _, want := range []string{"free balance now: 500", "burns 10", "up to 100", "provisional"} {
		if !strings.Contains(text, want) {
			t.Fatalf("cost text lacks %q:\n%s", want, text)
		}
	}
}

// The new key is used only when the keystore reads back as the seed that was written.
func TestNewKeystoreMustReadBackAsWritten(t *testing.T) {
	want := bytes.Repeat([]byte{5}, 32)
	same := func(string) ([]byte, error) { return append([]byte{}, want...), nil }
	if err := verifyNewKeystore("x", want, same); err != nil {
		t.Fatalf("a keystore that reads back must pass: %v", err)
	}
	other := func(string) ([]byte, error) { return bytes.Repeat([]byte{6}, 32), nil }
	if err := verifyNewKeystore("x", want, other); err == nil {
		t.Fatal("a keystore that reads back as another key must refuse")
	}
	broken := func(string) ([]byte, error) { return nil, errors.New("wrong passphrase") }
	if err := verifyNewKeystore("x", want, broken); err == nil {
		t.Fatal("a keystore that does not open must refuse")
	}
}

// Only a typed "yes" confirms; an empty or closed input does not.
func TestRotationNeedsTheWordYes(t *testing.T) {
	var out bytes.Buffer
	if !confirm(bufio.NewReader(strings.NewReader("yes\n")), &out) {
		t.Fatal("yes must confirm")
	}
	if confirm(bufio.NewReader(strings.NewReader("no\n")), &out) {
		t.Fatal("no must not confirm")
	}
	if confirm(bufio.NewReader(strings.NewReader("")), &out) {
		t.Fatal("no input must not confirm")
	}
}

// The marker that stops a second paid rotation is written and read back next to the new keystore.
func TestRotationMarkerRoundTrips(t *testing.T) {
	dir := t.TempDir()
	newPath := filepath.Join(dir, "new.keystore")
	m, err := readRotationMarker(newPath)
	if err != nil || m != nil {
		t.Fatalf("no marker yet: got %v, %v", m, err)
	}
	want := rotationMarker{NewAccount: "ab", SubmittedAt: 1_800_000_000}
	if err := writeRotationMarker(newPath, want); err != nil {
		t.Fatal(err)
	}
	got, err := readRotationMarker(newPath)
	if err != nil || got == nil || *got != want {
		t.Fatalf("marker = %+v, %v; want %+v", got, err, want)
	}
}

// Missing flags are refused before anything is read or sent.
func TestKeysRotateRefusesMissingFlags(t *testing.T) {
	if err := runKeys([]string{"rotate"}); err == nil {
		t.Fatal("rotate without flags must refuse")
	}
	if err := runKeys([]string{"other"}); err == nil {
		t.Fatal("an unknown keys command must refuse")
	}
}

// The account of a key made by an earlier rotation is the one its record names, even after the chain has retired the
// key; a key with no record takes the chain's answer, and a key never rotated in is its own account.
func TestAccountOfAKeyComesFromItsRecordThenTheChain(t *testing.T) {
	walletKey := [32]byte{2}
	identity := [32]byte{1}
	record := &rotationMarker{NewAccount: "02", Identity: "01" + strings.Repeat("00", 31)}
	got, err := accountOf(walletKey, record, [32]byte{}, false)
	if err != nil || got != identity {
		t.Fatalf("a rotated key with a record acts for %x, want %x (err %v)", got, identity, err)
	}
	got, err = accountOf(walletKey, nil, identity, true)
	if err != nil || got != identity {
		t.Fatalf("with no record the chain's identity is used: got %x, err %v", got, err)
	}
	got, err = accountOf(walletKey, nil, [32]byte{}, false)
	if err != nil || got != walletKey {
		t.Fatalf("a key never rotated in is its own account: got %x, err %v", got, err)
	}
	bad := &rotationMarker{Identity: "zz"}
	if _, err := accountOf(walletKey, bad, [32]byte{}, false); err == nil {
		t.Fatal("a record that names no valid account must refuse")
	}
}

// A rotation to the key it is made from is refused before anything is sent.
func TestNewKeyMustNotBeTheCurrentKey(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	if err := refuseSameKey(a, a); err == nil {
		t.Fatal("the same key must be refused")
	}
	if err := refuseSameKey(a, b); err != nil {
		t.Fatalf("a different key must pass: %v", err)
	}
}
