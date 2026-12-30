package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const dbTestWorkload = "67e55044-10b1-426f-9247-bb680e5fe0c8"

func TestDatabaseCreateRefusesMissingDirOrWorkload(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runDatabase([]string{"create", "--workload-id", dbTestWorkload}, &out, &errOut); err == nil {
		t.Fatal("--dir is required")
	}
	dir := filepath.Join(t.TempDir(), "db")
	if err := runDatabase([]string{"create", "--dir", dir, "--workload-id", "not-a-uuid"}, &out, &errOut); err == nil {
		t.Fatal("a workload id that is not a UUID is refused")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("a refused create writes no keys")
	}
}

// The keys are written before the submit, so a failed submit keeps them and says how to retry.
func TestDatabaseCreateKeepsTheKeysWhenTheSubmitFails(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	var out, errOut bytes.Buffer
	// No wallet: the submit refuses before it dials anything.
	err := runDatabase([]string{"create", "--dir", dir, "--workload-id", dbTestWorkload}, &out, &errOut)
	if err == nil {
		t.Fatal("a submit without its inputs must fail")
	}
	for _, name := range []string{"server.crt", "server.key", "scram_verifier", "server.pin", "password", "group_id"} {
		if _, statErr := os.Stat(filepath.Join(dir, name)); statErr != nil {
			t.Fatalf("%s must be kept after a failed submit: %v", name, statErr)
		}
	}
	if !strings.Contains(errOut.String(), "the keys in") || !strings.Contains(errOut.String(), "--database-dir") {
		t.Fatalf("the retry must be printed: %q", errOut.String())
	}
	if strings.Contains(out.String()+errOut.String(), "BEGIN") {
		t.Fatal("no key material may be printed")
	}
}

func TestTakeValueRemovesTheFlagInBothForms(t *testing.T) {
	v, rest, err := takeValue([]string{"--a", "1", "--dir=x", "--b"}, "--dir")
	if err != nil || v != "x" || strings.Join(rest, " ") != "--a 1 --b" {
		t.Fatalf("got %q %v %v", v, rest, err)
	}
	if _, _, err := takeValue([]string{"--dir"}, "--dir"); err == nil {
		t.Fatal("a flag without a value is refused")
	}
}

func TestDatabaseProviderNoticeIsShownBeforePaying(t *testing.T) {
	notice := databaseProviderNotice()
	for _, want := range []string{"may refuse", "own provider can reach it", "stays pending", "tenantctl stop", "tenantctl abandon"} {
		if !strings.Contains(notice, want) {
			t.Fatalf("the notice lacks %q: %s", want, notice)
		}
	}
}
