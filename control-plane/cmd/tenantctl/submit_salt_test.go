package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
)

const saltTestWorkload = "11111111-2222-4333-8444-555555555555"

// saltTestWallet makes a wallet file in a new folder and returns its path.
func saltTestWallet(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wallet.key")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// saveSaltTestRecord writes a submit record beside the wallet, as a submit does before it pays.
func saveSaltTestRecord(t *testing.T, wallet string, salt []byte, workload string) {
	t.Helper()
	path := submitRecordPath(wallet, salt)
	won, err := publishSubmitRecord(path, submitRecord{Salt: hex.EncodeToString(salt), SpecHash: "01", WorkloadID: workload})
	if err != nil || !won {
		t.Fatalf("publish the record: won=%v err=%v", won, err)
	}
}

func TestAnExplicitSaltIsUsedAsGiven(t *testing.T) {
	explicit := bytes.Repeat([]byte{7}, tenantclient.SaltLen)
	got, err := resolveSubmitSalt(explicit, []byte("seed"), [32]byte{}, saltTestWorkload, true, saltTestWallet(t), true, &bytes.Buffer{})
	if err != nil || !bytes.Equal(got, explicit) {
		t.Fatalf("explicit salt: got %x err=%v", got, err)
	}
}

func TestWithoutAWorkloadIDTheDerivedSaltIsUsed(t *testing.T) {
	seed := bytes.Repeat([]byte{3}, 32)
	var genesis [32]byte
	want, err := tenantclient.DeriveSpecSalt(seed, genesis, saltTestWorkload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := resolveSubmitSalt(nil, seed, genesis, saltTestWorkload, false, saltTestWallet(t), false, &bytes.Buffer{})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("derived salt: got %x want %x err=%v", got, want, err)
	}
}

// After a key change the derived salt differs. A record of the id beside the wallet keeps the old salt, so the
// rerun is the same spec and the chain takes it as the same order.
func TestARecordOfTheIDKeepsItsSaltAfterAKeyChange(t *testing.T) {
	wallet := saltTestWallet(t)
	oldSalt := bytes.Repeat([]byte{9}, tenantclient.SaltLen)
	saveSaltTestRecord(t, wallet, oldSalt, saltTestWorkload)
	seed := bytes.Repeat([]byte{4}, 32)
	var out bytes.Buffer
	got, err := resolveSubmitSalt(nil, seed, [32]byte{}, saltTestWorkload, true, wallet, true, &out)
	if err != nil || !bytes.Equal(got, oldSalt) {
		t.Fatalf("the record's salt must be used: got %x err=%v", got, err)
	}
	if !strings.Contains(out.String(), "nothing is paid twice") {
		t.Fatalf("the notice must say the rerun pays nothing twice, got %q", out.String())
	}
}

// A record of another id is not this order.
func TestARecordOfAnotherIDIsNotUsed(t *testing.T) {
	wallet := saltTestWallet(t)
	saveSaltTestRecord(t, wallet, bytes.Repeat([]byte{9}, tenantclient.SaltLen), "99999999-2222-4333-8444-555555555555")
	seed := bytes.Repeat([]byte{4}, 32)
	var genesis [32]byte
	want, _ := tenantclient.DeriveSpecSalt(seed, genesis, saltTestWorkload)
	var out bytes.Buffer
	got, err := resolveSubmitSalt(nil, seed, genesis, saltTestWorkload, true, wallet, false, &out)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("a record of another id: got %x want %x err=%v", got, want, err)
	}
}

// Two records of one id with different salts: the caller cannot tell which order it is, so nothing is paid.
func TestTwoSaltsUnderOneIDAreRefused(t *testing.T) {
	wallet := saltTestWallet(t)
	saveSaltTestRecord(t, wallet, bytes.Repeat([]byte{1}, tenantclient.SaltLen), saltTestWorkload)
	saveSaltTestRecord(t, wallet, bytes.Repeat([]byte{2}, tenantclient.SaltLen), saltTestWorkload)
	if _, err := resolveSubmitSalt(nil, []byte("seed"), [32]byte{}, saltTestWorkload, true, wallet, false, &bytes.Buffer{}); err == nil {
		t.Fatal("two salts under one id must be refused")
	}
}

// No record and a changed key: the order goes on with the derived salt, and the user is told an order may exist elsewhere.
func TestNoRecordAfterAKeyChangeWarnsAndGoesOn(t *testing.T) {
	seed := bytes.Repeat([]byte{5}, 32)
	var genesis [32]byte
	want, _ := tenantclient.DeriveSpecSalt(seed, genesis, saltTestWorkload)
	var out bytes.Buffer
	got, err := resolveSubmitSalt(nil, seed, genesis, saltTestWorkload, true, saltTestWallet(t), true, &out)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("no record: got %x want %x err=%v", got, want, err)
	}
	if !strings.Contains(out.String(), "--salt-hex") {
		t.Fatalf("the warning must name --salt-hex, got %q", out.String())
	}
}

// A record without a workload id (written before this change) is not found by id.
func TestALegacyRecordWithoutIDIsNotFoundByID(t *testing.T) {
	wallet := saltTestWallet(t)
	salt := bytes.Repeat([]byte{6}, tenantclient.SaltLen)
	won, err := publishSubmitRecord(submitRecordPath(wallet, salt), submitRecord{Salt: hex.EncodeToString(salt), SpecHash: "01"})
	if err != nil || !won {
		t.Fatalf("publish: %v", err)
	}
	if _, ok, err := findSubmitRecordSalt(filepath.Dir(wallet), saltTestWorkload); err != nil || ok {
		t.Fatalf("a legacy record must not match an id: ok=%v err=%v", ok, err)
	}
}

// An explicit salt with a workload id is checked against the records of that id: a salt that is not one of them
// would be a second order, so the call is refused before paying. A matching salt, or no record, goes on.
func TestAnExplicitSaltWithAnIDIsCheckedAgainstItsRecords(t *testing.T) {
	recorded := bytes.Repeat([]byte{7}, tenantclient.SaltLen)
	other := bytes.Repeat([]byte{9}, tenantclient.SaltLen)
	wallet := saltTestWallet(t)
	var out bytes.Buffer

	// No record of the id beside the wallet: the explicit salt is used.
	got, err := resolveSubmitSalt(other, nil, [32]byte{}, saltTestWorkload, true, wallet, false, &out)
	if err != nil || !bytes.Equal(got, other) {
		t.Fatalf("no record: got %x, err %v", got, err)
	}

	saveSaltTestRecord(t, wallet, recorded, saltTestWorkload)

	// The record's own salt is accepted.
	got, err = resolveSubmitSalt(recorded, nil, [32]byte{}, saltTestWorkload, true, wallet, false, &out)
	if err != nil || !bytes.Equal(got, recorded) {
		t.Fatalf("matching record: got %x, err %v", got, err)
	}

	// Another salt under the same id is refused, and nothing is paid.
	if _, err := resolveSubmitSalt(other, nil, [32]byte{}, saltTestWorkload, true, wallet, false, &out); err == nil {
		t.Fatal("a second salt for a recorded id must be refused before paying")
	}

	// Without an id the explicit salt is used as given, as before.
	got, err = resolveSubmitSalt(other, nil, [32]byte{}, "", false, wallet, false, &out)
	if err != nil || !bytes.Equal(got, other) {
		t.Fatalf("no id: got %x, err %v", got, err)
	}
}
