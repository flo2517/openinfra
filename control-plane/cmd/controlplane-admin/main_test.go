package main

// Issue #281's cmd-level tests for set-on-chain-scheduling: the argument
// validation and the chain-spec guard's refusal behavior. The encoding,
// the read-back, and the finalization wait are tested where they live
// (internal/blockchainbridge/onchainscheduling_test.go); these tests cover
// the operator-facing surface -- a wrong invocation never reaches the
// chain, and a non-dev chain is refused before anything is signed.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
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
	t.Setenv("SUBSTRATE_SIGNER_KEY_FILE", "")
	err := run([]string{"set-on-chain-scheduling", "--enable"})
	if err == nil || !strings.Contains(err.Error(), "SUBSTRATE_RPC_URL is required") {
		t.Fatalf("run(--enable) with no RPC URL = %v, want the required-env error", err)
	}
}

func TestSetOnChainSchedulingRefusesNonDevChain(t *testing.T) {
	server := systemChainServer(t, "Polkadot")
	t.Setenv("SUBSTRATE_RPC_URL", server.URL)
	t.Setenv("SUBSTRATE_SIGNER_KEY_FILE", "/nonexistent/bridge-key.pem")
	err := run([]string{"set-on-chain-scheduling", "--enable"})
	if err == nil || !strings.Contains(err.Error(), "REFUSING") || !strings.Contains(err.Error(), "Polkadot") {
		t.Fatalf("run(--enable) against a non-dev chain = %v, want a refusal naming the chain", err)
	}
	// With the acknowledgment the guard passes -- the next failure is the
	// signer key, proving the refusal above was the guard and nothing else.
	err = run([]string{"set-on-chain-scheduling", "--enable", "--i-know-this-is-not-dev"})
	if err == nil || !strings.Contains(err.Error(), "signer key") {
		t.Fatalf("run(--enable --i-know-this-is-not-dev) = %v, want the signer-key failure past the guard", err)
	}
}

func TestSetOnChainSchedulingDevChainPassesTheGuard(t *testing.T) {
	for _, name := range []string{"OpenInfra Development", "OpenInfra Local Testnet"} {
		server := systemChainServer(t, name)
		t.Setenv("SUBSTRATE_RPC_URL", server.URL)
		t.Setenv("SUBSTRATE_SIGNER_KEY_FILE", "/nonexistent/bridge-key.pem")
		err := run([]string{"set-on-chain-scheduling", "--enable"})
		// Past the guard: the signer-key setup failure (no key file at the
		// configured path) -- the guard itself let both dev specs through.
		if err == nil || !strings.Contains(err.Error(), "signer key") {
			t.Fatalf("run(--enable) against dev spec %q = %v, want the signer-key failure past the guard", name, err)
		}
	}
}
