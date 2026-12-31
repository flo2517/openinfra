package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
)

// remoteChain is a non-loopback endpoint. Every command below must refuse it before it opens the wallet or dials
// anything, so the test needs no network and no wallet file.
const remoteChain = "http://chain.example.invalid:9944"

// TestChainCommandsRefuseARemoteRPCWithoutTrust walks each command that reads chain state with a non-loopback
// --chain and expects the trust refusal, and checks that --trust-rpc lets the endpoint through the check.
func TestChainCommandsRefuseARemoteRPCWithoutTrust(t *testing.T) {
	const refusal = "is not loopback"
	ctx := context.Background()

	t.Run("escrow fund", func(t *testing.T) {
		var stderr bytes.Buffer
		req, err := parseEscrowFund(escrowFundArgs(map[string]string{"--chain": remoteChain}), &stderr)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		err = runEscrowFund(ctx, req, nil, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), refusal) {
			t.Fatalf("escrow fund with a remote --chain: want the trust refusal, got %v", err)
		}
	})

	t.Run("escrow status", func(t *testing.T) {
		var out, stderr bytes.Buffer
		err := runEscrow([]string{"status", "--chain", remoteChain, "--lease", "7"}, nil, &out, &stderr)
		if err == nil || !strings.Contains(err.Error(), refusal) {
			t.Fatalf("escrow status with a remote --chain: want the trust refusal, got %v", err)
		}
	})

	t.Run("escrow refund", func(t *testing.T) {
		var stderr bytes.Buffer
		req, err := parseEscrowRefund([]string{"--wallet", "w", "--chain", remoteChain, "--lease-id", "7", "--yes"}, &stderr)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		err = runEscrowRefund(ctx, req, nil, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), refusal) {
			t.Fatalf("escrow refund with a remote --chain: want the trust refusal, got %v", err)
		}
	})

	t.Run("abandon", func(t *testing.T) {
		var stderr bytes.Buffer
		req, err := parseLeaseAbandon([]string{"--wallet", "w", "--chain", remoteChain, "--lease", "7", "--yes"}, &stderr)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		err = runLeaseAbandon(ctx, req, nil, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), refusal) {
			t.Fatalf("abandon with a remote --chain: want the trust refusal, got %v", err)
		}
	})

	t.Run("keys rotate", func(t *testing.T) {
		in := bufio.NewReader(strings.NewReader(""))
		err := runKeysRotate([]string{"--wallet", "w", "--new-keystore", "n", "--chain", remoteChain}, in, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), refusal) {
			t.Fatalf("keys rotate with a remote --chain: want the trust refusal, got %v", err)
		}
	})

	t.Run("queue signing account", func(t *testing.T) {
		key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
		_, _, err := chainSigningAccount(remoteChain, [32]byte{}, key)
		if err == nil || !strings.Contains(err.Error(), refusal) {
			t.Fatalf("queue signing account with a remote chain: want the trust refusal, got %v", err)
		}
	})

	t.Run("trust-rpc lets a remote endpoint through the check", func(t *testing.T) {
		if err := checkChainFlag(remoteChain, true); err != nil {
			t.Fatalf("--trust-rpc must accept the endpoint: %v", err)
		}
		if err := checkChainFlag(remoteChain, false); err == nil {
			t.Fatal("without --trust-rpc a remote endpoint must be refused")
		}
	})
}
