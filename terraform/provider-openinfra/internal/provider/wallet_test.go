package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequireLoopbackChainAcceptsOnlyLoopback(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:9944", "http://localhost:9944", "http://[::1]:9944"} {
		if err := requireLoopbackChain(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"https://rpc.example.org", "http://10.0.0.5:9944", "ws://127.0.0.1:9944", "not a url"} {
		if err := requireLoopbackChain(bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestEncryptedWalletNeedsThePassphraseFromTheEnvironment(t *testing.T) {
	t.Setenv(PassphraseEnv, "")
	_, err := envPassphrase("")
	if err == nil || !strings.Contains(err.Error(), PassphraseEnv) {
		t.Fatalf("no passphrase in the environment was not refused: %v", err)
	}
	t.Setenv(PassphraseEnv, "correct horse")
	got, err := envPassphrase("")
	if err != nil || string(got) != "correct horse" {
		t.Fatalf("passphrase from the environment: %q, %v", got, err)
	}
}

func TestLoadSeedWarnsForAPlaintextWalletWithoutReturningItsContents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tenant.key")
	if err := os.WriteFile(path, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	seed, warning, err := loadSeed(path)
	if err != nil {
		t.Fatalf("loadSeed: %v", err)
	}
	if len(seed) != 32 {
		t.Fatalf("seed length %d", len(seed))
	}
	if !strings.Contains(warning, "plaintext seed") || strings.Contains(warning, string(seed)) {
		t.Fatalf("warning is wrong or echoes the seed: %q", warning)
	}
}
