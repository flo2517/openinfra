package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQueueConsumerKeyWritesPrivateAndPrintsPublic(t *testing.T) {
	out := filepath.Join(t.TempDir(), "consumer.priv")
	var stdout bytes.Buffer
	if err := runQueueConsumerKey([]string{"--out", out}, &stdout); err != nil {
		t.Fatal(err)
	}
	pub := strings.TrimSpace(stdout.String())
	if raw, err := hex.DecodeString(pub); err != nil || len(raw) == 0 {
		t.Fatalf("stdout is not a public key in hex: %v", err)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode %v, want 0600", info.Mode().Perm())
	}
	priv, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hex.DecodeString(string(priv)); err != nil {
		t.Fatalf("private key file is not hex: %v", err)
	}
	if strings.Contains(stdout.String(), string(priv)) {
		t.Fatal("the private key was printed")
	}
}

func TestQueueConsumerKeyRefusesAnExistingFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "consumer.priv")
	if err := os.WriteFile(out, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runQueueConsumerKey([]string{"--out", out}, &bytes.Buffer{}); err == nil {
		t.Fatal("want a refusal for an existing file")
	}
	kept, _ := os.ReadFile(out)
	if string(kept) != "keep me" {
		t.Fatal("the existing file was overwritten")
	}
}

func TestQueueConsumerKeyNeedsOut(t *testing.T) {
	if err := runQueueConsumerKey(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("want an error without --out")
	}
}
