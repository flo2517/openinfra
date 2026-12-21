package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunStopRefusesMissingFlags(t *testing.T) {
	if err := runStop([]string{"--chain", "http://127.0.0.1:9944", "--lease-id", "7"}); err == nil ||
		!strings.Contains(err.Error(), "--wallet") {
		t.Fatalf("stop without --wallet: %v", err)
	}
}

func TestRunStatusRefusesRemoteWithoutTrustFlag(t *testing.T) {
	err := runStatus([]string{"--chain", "https://rpc.example.org", "--lease-id", "7"})
	if err == nil || !strings.Contains(err.Error(), "https://rpc.example.org") {
		t.Fatalf("status accepted a remote endpoint without --trust-rpc: %v", err)
	}
}

func TestRunStopRefusesRemoteWithoutTrustFlagBeforeSigning(t *testing.T) {
	wallet := t.TempDir() + "/tenant.key"
	if err := os.WriteFile(wallet, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runStop([]string{"--wallet", wallet, "--chain", "https://rpc.example.org", "--lease-id", "7"})
	if err == nil || !strings.Contains(err.Error(), "not loopback") {
		t.Fatalf("stop accepted a remote endpoint without --trust-rpc: %v", err)
	}
}
