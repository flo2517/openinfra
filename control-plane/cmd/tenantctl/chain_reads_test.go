package main

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestQueueVersionNeedsChainOwnerAndQueue(t *testing.T) {
	if err := runQueueVersion(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("want a usage error without flags")
	}
	if err := runQueueVersion([]string{"--chain", "http://127.0.0.1:1", "--owner-hex", "zz", "--queue-id-hex", "01"}, &bytes.Buffer{}); err == nil {
		t.Fatal("want an error for a malformed owner")
	}
}

func TestAccountBalanceNeedsWalletAndChain(t *testing.T) {
	if err := runAccountBalance(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("want a usage error without flags")
	}
	if err := runAccountBalance([]string{"--wallet", filepath.Join(t.TempDir(), "missing")}, &bytes.Buffer{}); err == nil {
		t.Fatal("want an error without --chain")
	}
}

func TestQueueSetupWithoutVersionNeedsChain(t *testing.T) {
	dir := t.TempDir()
	err := runQueueSetup([]string{
		"--wallet", filepath.Join(dir, "missing.key"),
		"--queue-id-hex", "01",
		"--replicas-file", filepath.Join(dir, "r"),
		"--policy-file", filepath.Join(dir, "p"),
		"--out", filepath.Join(dir, "b"),
	}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("want a refusal: no --version and no --chain")
	}
}
