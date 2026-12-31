package main

// Issue #281's cmd-level tests for set-on-chain-scheduling: the argument
// validation and the chain-spec guard's refusal behavior. The encoding,
// the read-back, and the finalization wait are tested where they live
// (internal/blockchainbridge/onchainscheduling_test.go); these tests cover
// the operator-facing surface -- a wrong invocation never reaches the
// chain, and a non-dev chain is refused before anything is signed.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// systemChainServer answers every request with the given system_chain
// result -- the guard's only chain read before it refuses (and, for the
// dev-spec cases, everything up to the signer-key setup that follows).
func systemChainServer(t *testing.T, name string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%q}`, name)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestSetOnChainSchedulingArgumentValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no mode flag", []string{"set-on-chain-scheduling"}, "--enable|--disable"},
		{"both mode flags", []string{"set-on-chain-scheduling", "--enable", "--disable"}, "exactly one"},
		{"unknown argument", []string{"set-on-chain-scheduling", "--enable", "--bogus"}, "unknown argument"},
		{"no validator key", []string{"set-on-chain-scheduling", "--enable"}, "--validator-key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := run(c.args)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("run(%v) = %v, want an error containing %q", c.args, err, c.want)
			}
		})
	}
}

func TestSetOnChainSchedulingRequiresEnv(t *testing.T) {
	t.Setenv("SUBSTRATE_RPC_URL", "")
	err := run([]string{"set-on-chain-scheduling", "--enable", "--validator-key", "/nonexistent/validator-key.pem"})
	if err == nil || !strings.Contains(err.Error(), "SUBSTRATE_RPC_URL is required") {
		t.Fatalf("run(--enable) with no RPC URL = %v, want the required-env error", err)
	}
}

func TestSetOnChainSchedulingRefusesNonDevChain(t *testing.T) {
	server := systemChainServer(t, "Polkadot")
	t.Setenv("SUBSTRATE_RPC_URL", server.URL)
	err := run([]string{"set-on-chain-scheduling", "--enable", "--validator-key", "/nonexistent/validator-key.pem"})
	if err == nil || !strings.Contains(err.Error(), "REFUSING") || !strings.Contains(err.Error(), "Polkadot") {
		t.Fatalf("run(--enable) against a non-dev chain = %v, want a refusal naming the chain", err)
	}
	// With the acknowledgment the guard passes -- the next failure is the
	// validator key, proving the refusal above was the guard and nothing else.
	err = run([]string{"set-on-chain-scheduling", "--enable", "--validator-key", "/nonexistent/validator-key.pem", "--i-know-this-is-not-dev"})
	if err == nil || !strings.Contains(err.Error(), "validator key") {
		t.Fatalf("run(--enable --i-know-this-is-not-dev) = %v, want the validator-key failure past the guard", err)
	}
}

func TestSetOnChainSchedulingDevChainPassesTheGuard(t *testing.T) {
	for _, name := range []string{"OpenInfra Development", "OpenInfra Local Testnet"} {
		server := systemChainServer(t, name)
		t.Setenv("SUBSTRATE_RPC_URL", server.URL)
		err := run([]string{"set-on-chain-scheduling", "--enable", "--validator-key", "/nonexistent/validator-key.pem"})
		// Past the guard: the validator-key setup failure (no key file at the
		// configured path) -- the guard itself let both dev specs through.
		if err == nil || !strings.Contains(err.Error(), "validator key") {
			t.Fatalf("run(--enable) against dev spec %q = %v, want the validator-key failure past the guard", name, err)
		}
	}
}

// ---- verify-provider (ADR-049 Amendment 3) --------------------------------

func writeTestValidatorKey(t *testing.T) string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "validator-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVerifyProviderArgumentValidation(t *testing.T) {
	provider := strings.Repeat("07", 32)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no arguments", []string{"verify-provider"}, "usage: controlplane-admin verify-provider"},
		{"no validator key", []string{"verify-provider", provider}, "--validator-key"},
		{"no provider", []string{"verify-provider", "--validator-key", "k.pem"}, "usage: controlplane-admin verify-provider"},
		{"unknown flag", []string{"verify-provider", provider, "--validator-key", "k.pem", "--bogus"}, "unknown argument"},
		{"flag without value", []string{"verify-provider", provider, "--validator-key"}, "needs a value"},
		{"bad provider hex", []string{"verify-provider", "zz", "--validator-key", "k.pem"}, "parse provider"},
		{"short provider", []string{"verify-provider", "0707", "--validator-key", "k.pem"}, "want 32"},
		{"bad timeout", []string{"verify-provider", provider, "--validator-key", "k.pem", "--timeout", "soon"}, "positive duration"},
		{"extra argument", []string{"verify-provider", provider, provider, "--validator-key", "k.pem"}, "unexpected extra argument"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := run(c.args)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("run(%v) = %v, want an error containing %q", c.args, err, c.want)
			}
		})
	}
}

func TestVerifyProviderRequiresEnvAndReadableKeys(t *testing.T) {
	provider := strings.Repeat("07", 32)
	t.Setenv("SUBSTRATE_RPC_URL", "")
	err := run([]string{"verify-provider", provider, "--validator-key", "k.pem"})
	if err == nil || !strings.Contains(err.Error(), "SUBSTRATE_RPC_URL is required") {
		t.Fatalf("no RPC URL: %v", err)
	}
	server := systemChainServer(t, "OpenInfra Development")
	t.Setenv("SUBSTRATE_RPC_URL", server.URL)
	err = run([]string{"verify-provider", provider, "--validator-key", "/nonexistent/validator-key.pem"})
	if err == nil || !strings.Contains(err.Error(), "validator key") {
		t.Fatalf("a missing key file must fail before any chain write: %v", err)
	}
}

func TestVerifyProviderRefusesNonDevChainWithNoOverride(t *testing.T) {
	provider := "0x" + strings.Repeat("07", 32) // the 0x form is accepted
	key := writeTestValidatorKey(t)
	server := systemChainServer(t, "Polkadot")
	t.Setenv("SUBSTRATE_RPC_URL", server.URL)
	err := run([]string{"verify-provider", provider, "--validator-key", key})
	if err == nil || !strings.Contains(err.Error(), "Polkadot") || !strings.Contains(err.Error(), "dev chain spec") {
		t.Fatalf("a non-dev chain must be refused naming the chain, got %v", err)
	}
	// There is deliberately no --i-know-this-is-not-dev for this tool.
	err = run([]string{"verify-provider", provider, "--validator-key", key, "--i-know-this-is-not-dev"})
	if err == nil || !strings.Contains(err.Error(), "unknown argument") {
		t.Fatalf("verify-provider must have no non-dev override, got %v", err)
	}
}

func TestSetEscrowPauseSignsFromAnUnfinalizedBlockOnlyWhenAsked(t *testing.T) {
	for _, pause := range []string{"--pause", "--resume"} {
		parsed, err := parseSetEscrowPause([]string{pause})
		if err != nil || parsed.finalityStalled || parsed.pause != (pause == "--pause") {
			t.Fatalf("%s: %+v, %v", pause, parsed, err)
		}
	}
	parsed, err := parseSetEscrowPause([]string{"--pause", "--finality-stalled"})
	if err != nil || !parsed.finalityStalled || !parsed.pause {
		t.Fatalf("flagged pause: %+v, %v", parsed, err)
	}
	for _, args := range [][]string{nil, {"--finality-stalled"}, {"--pause", "--resume"}, {"--pause", "--force"}, {"--resume", "--finality-stalled"}} {
		if _, err := parseSetEscrowPause(args); err == nil {
			t.Fatalf("%v: want an error", args)
		}
	}
}

// A command that spends or that uses the sudo key signs only for a chain the
// operator named; a dev chain may go unnamed.
func TestCommandsThatSignNeedTheChainNamedOutsideADevChain(t *testing.T) {
	t.Setenv("SUBSTRATE_SIGNER_KEY_FILE", writeTestValidatorKey(t))
	const pastTheCheck = "state_getRuntimeVersion"
	named := []string{"--expect-genesis", "0x" + strings.Repeat("11", 32)}
	for _, command := range [][]string{
		{"fund-account", strings.Repeat("22", 32), "2000"},
		{"set-escrow-pause", "--pause"},
	} {
		for _, c := range []struct {
			chain string
			extra []string
			want  string
		}{
			{"OpenInfra Test Network", nil, "must be named with --expect-genesis"},
			{"OpenInfra Test Network", []string{"--expect-genesis"}, "takes the chain's genesis hash"},
			{"OpenInfra Test Network", []string{"--expect-genesis", "0x11"}, "is not a genesis hash"},
			{"OpenInfra Test Network", named, pastTheCheck},
			{"OpenInfra Development", nil, pastTheCheck},
		} {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct{ Method string }
				_ = json.NewDecoder(r.Body).Decode(&request)
				if request.Method == "system_chain" {
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%q}`, c.chain)
					return
				}
				// The first read of a signature.
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":%q}}`, request.Method)
			}))
			t.Setenv("SUBSTRATE_RPC_URL", server.URL)
			args := append(slices.Clone(command), c.extra...)
			if err := run(args); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("run(%v) on %q = %v, want an error containing %q", args, c.chain, err, c.want)
			}
			server.Close()
		}
	}
}
