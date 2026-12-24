package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// QG102: a second holder of a state directory's lock is refused, so a repair cannot run beside a node.
func TestStateDirLockRefusesASecondHolder(t *testing.T) {
	dir := t.TempDir()
	first, err := lockStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockStateDir(dir); err == nil {
		second.Close()
		t.Fatal("a second holder of the state directory was accepted")
	}
	first.Close()
	again, err := lockStateDir(dir)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	again.Close()
}

// QG102: a repair with a directory that does not exist is refused before it can create a store.
func TestRepairRefusesMissingDirectories(t *testing.T) {
	missing := t.TempDir() + "/nowhere"
	var out bytes.Buffer
	args := []string{"--chain-rpc", "http://127.0.0.1:1", "--store-dir", missing, "--state-dir", missing,
		"--genesis-hex", hex.EncodeToString(make([]byte, 32)), "--provider-hex", hex.EncodeToString(make([]byte, 32)),
		"--node-key-file", "k", "--certificate-file", "c", "--queue-id-hex", hex.EncodeToString(make([]byte, 32)),
		"--producer-hex", hex.EncodeToString(make([]byte, 32)), "--to", "1", "--bundle", "b", "--repair-peer", hex.EncodeToString(make([]byte, 32)) + "=127.0.0.1:9"}
	err := runRepair(args, &out)
	if err == nil || !strings.Contains(err.Error(), "existing directory") {
		t.Fatalf("a missing store directory was accepted: %v", err)
	}
	if _, statErr := os.Stat(missing); statErr == nil {
		t.Fatal("the repair command created a directory")
	}
}
