package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/providerkey"
)

// An older key counter signs nothing after a newer one, so a batch under an older counter that comes after a
// batch under a newer one is refused, and nothing after it is shown as verified.
func TestAnOlderKeyCounterCannotSignAfterANewerOne(t *testing.T) {
	v, sk, genesis, signer := loadLogsVector(t)
	var out bytes.Buffer
	batches := []signedBatch{
		{sealed: v.sealed(t, 0), signer: keyedSigner{composite: signer, counter: 1}},
		{sealed: v.sealed(t, 2), signer: keyedSigner{composite: signer, counter: 0}},
	}
	if _, err := reportSignedLogs(&out, &out, sk, genesis, batches, time.Now(), false); err == nil || !strings.Contains(err.Error(), "older key signs nothing after a rotation") {
		t.Fatalf("an older counter after a newer one must be refused, got %v", err)
	}
}

// When the batches span more than one key counter, the report says which counter each run was signed under.
func TestReportSaysWhichKeyCounterSignedEachRun(t *testing.T) {
	v, sk, genesis, signer := loadLogsVector(t)
	var out, report bytes.Buffer
	batches := []signedBatch{
		{sealed: v.sealed(t, 0), signer: keyedSigner{composite: signer, counter: 0}},
		{sealed: v.sealed(t, 2), signer: keyedSigner{composite: signer, counter: 1}},
	}
	if _, err := reportSignedLogs(&out, &report, sk, genesis, batches, time.Now(), false); err != nil {
		t.Fatalf("report: %v", err)
	}
	for _, want := range []string{"batches from sequence 0 are signed under key counter 0", "batches from sequence 3 are signed under key counter 1"} {
		if !strings.Contains(report.String(), want) {
			t.Fatalf("want %q in the report:\n%s\nstdout:\n%s", want, report.String(), out.String())
		}
	}
}

// An older key statement is checked against the key pinned for its counter, and only that. A counter never
// pinned here is refused, and a statement that is not older than the key in force is refused.
func TestAnOlderStatementIsCheckedOnlyAgainstItsPin(t *testing.T) {
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	var genesis, account [32]byte
	genesis[0], account[0] = 7, 9
	pub := key.PublicKey()
	statement, err := providerkey.SignV2(key, genesis, account, 0)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := providerkey.EncodeV2(statement)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "statement.bin")
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(dir, "pin.json")

	if _, err := olderSigner(path, genesis, account, pinPath, 1); err == nil || !strings.Contains(err.Error(), "was not pinned") {
		t.Fatalf("a counter never pinned here must be refused, got %v", err)
	}
	if err := providerkey.CheckPin(pinPath, genesis, account[:], 0, pub, false); err != nil {
		t.Fatal(err)
	}
	got, err := olderSigner(path, genesis, account, pinPath, 1)
	if err != nil {
		t.Fatalf("the pinned older counter is accepted: %v", err)
	}
	if got.counter != 0 || !bytes.Equal(got.composite, pub) {
		t.Fatalf("the older signer must be the pinned key for counter 0, got counter %d", got.counter)
	}
	if _, err := olderSigner(path, genesis, account, pinPath, 0); err == nil || !strings.Contains(err.Error(), "not earlier") {
		t.Fatalf("a statement that is not older than the key in force must be refused, got %v", err)
	}
}
