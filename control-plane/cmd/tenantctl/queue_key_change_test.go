package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/queueregistry"
)

// changeKey puts a new wallet's key in force for the account of the run's wallet, and returns the new wallet.
func (r *readersRun) changeKey(t *testing.T) (wallet string, account, key [32]byte) {
	t.Helper()
	wallet, _, _ = setupInputs(t, "", "3")
	for dst, path := range map[*[32]byte]string{&account: r.wallet, &key: wallet} {
		raw, err := hex.DecodeString(hexOwner(t, path))
		if err != nil {
			t.Fatal(err)
		}
		copy(dst[:], raw)
	}
	r.storage = map[string]string{
		blockchainbridge.MapStorageKey("Keys", "IdentityOfKey", key[:]):  "0x" + hex.EncodeToString(account[:]),
		blockchainbridge.MapStorageKey("Keys", "CurrentKey", account[:]): "0x" + hex.EncodeToString(key[:]),
	}
	return wallet, account, key
}

// The queue's bundle was signed before the key changed. The new key changes the readers from that same bundle, and
// signs the next one for the same owner; the replaced key signs nothing.
func TestTheNewKeyChangesTheReadersFromTheBundleTheOldKeySigned(t *testing.T) {
	r := newReadersRun(t)
	add := [][32]byte{reader(4)}
	r.onSubmit = func() { r.final(t, 2, add, nil) }
	newWallet, account, key := r.changeKey(t)

	if _, err := r.run("--add", readerHex(add[0]), "--yes", "--out", r.out); err == nil || r.submitted != 0 {
		t.Fatalf("the replaced key must change nothing: %d calls, %v", r.submitted, err)
	}
	r.wallet = newWallet
	if out, err := r.run("--add", readerHex(add[0]), "--yes", "--out", r.out); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b := r.load(t, r.out)
	if r.submitted != 1 || b.Version != 2 || b.Policy.Owner != account || !bytes.Equal(b.OwnerKey[:32], key[:]) {
		t.Fatalf("submitted %d, version %d, owner %x, signed by %x", r.submitted, b.Version, b.Policy.Owner, b.OwnerKey[:32])
	}
	if err := b.VerifyRecorded(r.record.Commitment, r.record.Version); err != nil {
		t.Fatalf("a node must take the new bundle: %v", err)
	}
}

// A replica list that is not the committed one is refused before the call, and when the change is already final.
func TestReadersRefuseABundleWithAnotherReplicaList(t *testing.T) {
	for _, final := range []bool{false, true} {
		r := newReadersRun(t)
		add := [][32]byte{reader(4)}
		if final {
			r.final(t, 2, add, nil)
		}
		b := r.load(t, r.bundle)
		b.Replicas[0][0] ^= 1
		raw, err := queueregistry.MarshalBundle(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.bundle, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := r.run("--add", readerHex(add[0]), "--yes", "--out", r.out); err == nil || !strings.Contains(err.Error(), "replica list") || r.submitted != 0 {
			t.Fatalf("final=%v: %d calls, %v", final, r.submitted, err)
		}
		if _, err := os.Stat(r.out); !os.IsNotExist(err) {
			t.Fatal("no bundle may be written")
		}
	}
}

// Setup with the new key signs the same version again for the same owner, over the file the old key signed.
func TestSetupWithTheNewKeySignsTheOwnersBundleAgain(t *testing.T) {
	r := newReadersRun(t)
	wallet, replicas, policy := setupInputs(t, "", "3")
	r.wallet = wallet
	newWallet, account, key := r.changeKey(t)
	out := filepath.Join(t.TempDir(), "queue.json")
	setup := func(wallet string, w *bytes.Buffer) error {
		return runQueueSetup([]string{"--wallet", wallet, "--chain", r.url, "--nonce-hex", strings.Repeat("07", 32),
			"--replicas-file", replicas, "--policy-file", policy, "--version", "1", "--out", out}, w)
	}
	storage := r.storage
	r.storage = nil // before the change
	if err := setup(wallet, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	before := r.load(t, out)
	r.storage = storage
	if err := setup(wallet, &bytes.Buffer{}); err == nil {
		t.Fatal("the replaced key must sign nothing")
	}
	if err := setup(newWallet, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	after := r.load(t, out)
	if after.Policy.Owner != account || !bytes.Equal(after.OwnerKey[:32], key[:]) || !bytes.Equal(after.QueueID, before.QueueID) {
		t.Fatalf("owner %x, signed by %x", after.Policy.Owner, after.OwnerKey[:32])
	}
	var again bytes.Buffer
	if err := setup(newWallet, &again); err != nil || !strings.Contains(again.String(), "already set") {
		t.Fatalf("%v, %q", err, again.String())
	}
}

// A writer's bundle is checked against the version the chain holds, whichever key of the owner signed it.
func TestASendTakesTheBundleTheChainHoldsAndNoOther(t *testing.T) {
	r := newReadersRun(t)
	b := r.load(t, r.bundle)
	if err := checkSendBundle(b, r.record); err != nil {
		t.Fatalf("a bundle that the chain holds must pass with no look at the key in force: %v", err)
	}
	for name, change := range map[string]func(*queueregistry.Record){
		"not registered":     func(rec *queueregistry.Record) { rec.Found = false },
		"retired":            func(rec *queueregistry.Record) { rec.Retired = true },
		"another version":    func(rec *queueregistry.Record) { rec.Version++ },
		"another commitment": func(rec *queueregistry.Record) { rec.Commitment[0] ^= 1 },
	} {
		rec := r.record
		change(&rec)
		if err := checkSendBundle(b, rec); err == nil {
			t.Fatalf("%s: a send must be refused", name)
		}
	}
	b.Replicas[0][0] ^= 1
	if err := checkSendBundle(b, r.record); err == nil {
		t.Fatal("a replica list that is not the committed one must be refused")
	}
}
