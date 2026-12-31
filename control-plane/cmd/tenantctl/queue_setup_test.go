package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueregistry"
)

// setupInputs writes a plaintext wallet, a replica file and a policy file whose
// owner is the wallet's account, and returns their paths.
func setupInputs(t *testing.T, ownerHex string, maxReceives string) (wallet, replicas, policy string) {
	t.Helper()
	dir := t.TempDir()
	wallet = filepath.Join(dir, "owner.seed")
	seed := make([]byte, 32)
	rand.Read(seed)
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	if ownerHex == "" {
		ownerHex = hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	}
	producer, _ := compositesig.GenerateKey(compositesig.Composite65)
	replicas = filepath.Join(dir, "replicas.txt")
	os.WriteFile(replicas, []byte(strings.Repeat("09", 32)+"\n"+strings.Repeat("08", 32)+"\n"), 0o600)
	policy = filepath.Join(dir, "policy.txt")
	os.WriteFile(policy, []byte("replication_factor=5\nwrite_quorum=3\nretention_days=14\nmax_receives="+maxReceives+
		"\nmax_bytes=2097152\nowner="+ownerHex+"\nproducer="+hex.EncodeToString(producer.PublicKey())+
		"\nconsumer="+strings.Repeat("02", 32)+"\n"), 0o600)
	return wallet, replicas, policy
}

func setupArgs(t *testing.T, wallet, replicas, policy, out, version string) []string {
	return []string{"--wallet", wallet, "--chain", fakeChain(t, [32]byte{1}), "--nonce-hex", strings.Repeat("07", 32),
		"--replicas-file", replicas, "--policy-file", policy, "--version", version, "--out", out}
}

func TestSetupWritesAVerifiedBundleAndIsIdempotent(t *testing.T) {
	wallet, replicas, policy := setupInputs(t, "", "3")
	out := filepath.Join(t.TempDir(), "orders.bundle.json")
	var w bytes.Buffer
	if err := runQueueSetup(setupArgs(t, wallet, replicas, policy, out, "1"), &w); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	b, err := queueregistry.ParseBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Verify(b.Policy.Owner); err != nil || b.Version != 1 {
		t.Fatalf("bundle must verify at version 1: %v", err)
	}
	// Same policy, same version: nothing is rewritten.
	var again bytes.Buffer
	if err := runQueueSetup(setupArgs(t, wallet, replicas, policy, out, "1"), &again); err != nil {
		t.Fatalf("the same setup again must succeed: %v", err)
	}
	if !strings.Contains(again.String(), "already set") {
		t.Fatalf("output = %q", again.String())
	}
	raw2, _ := os.ReadFile(out)
	if !bytes.Equal(raw, raw2) {
		t.Fatal("an idempotent run must not rewrite the bundle")
	}
}

func TestSetupRefusesOlderAndDifferentPolicies(t *testing.T) {
	wallet, replicas, policy := setupInputs(t, "", "3")
	out := filepath.Join(t.TempDir(), "orders.bundle.json")
	if err := runQueueSetup(setupArgs(t, wallet, replicas, policy, out, "2"), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := runQueueSetup(setupArgs(t, wallet, replicas, policy, out, "1"), &bytes.Buffer{}); err == nil ||
		!strings.Contains(err.Error(), "refusing the older policy") {
		t.Fatalf("an older version must be refused, got %v", err)
	}
	_, _, changed := setupInputs(t, hexOwner(t, wallet), "4")
	if err := runQueueSetup([]string{"--wallet", wallet, "--chain", fakeChain(t, [32]byte{1}), "--nonce-hex", strings.Repeat("07", 32),
		"--replicas-file", replicas, "--policy-file", changed, "--version", "2", "--out", out}, &bytes.Buffer{}); err == nil ||
		!strings.Contains(err.Error(), "different policy") {
		t.Fatalf("a different policy under the same version must be refused, got %v", err)
	}
}

// hexOwner returns the wallet's account, so a second policy file can name the same owner.
func hexOwner(t *testing.T, wallet string) string {
	t.Helper()
	seed, err := os.ReadFile(wallet)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}

func TestSetupRefusesAWalletThatIsNotTheOwner(t *testing.T) {
	stranger := strings.Repeat("07", 32)
	wallet, replicas, policy := setupInputs(t, stranger, "3")
	out := filepath.Join(t.TempDir(), "orders.bundle.json")
	if err := runQueueSetup(setupArgs(t, wallet, replicas, policy, out, "1"), &bytes.Buffer{}); err == nil {
		t.Fatal("a wallet that is not the policy's owner must not write a bundle")
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused setup must not create the bundle")
	}
}
