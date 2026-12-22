package provider

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"os"

	"github.com/openinfra/network/pkg/tenantwallet"
)

// PassphraseEnv names the environment variable that carries the keystore
// passphrase. The provider never reads a passphrase from configuration, so
// it cannot reach the plan, the state or a log (ADR-062 §7, "What state may
// contain").
const PassphraseEnv = "OPENINFRA_KEYSTORE_PASSPHRASE"

// envPassphrase is the passphrase source tenantwallet.LoadSeed uses here.
func envPassphrase(string) ([]byte, error) {
	value := os.Getenv(PassphraseEnv)
	if value == "" {
		return nil, fmt.Errorf("the wallet is an encrypted keystore: set %s in the environment (it is never read from configuration)", PassphraseEnv)
	}
	return []byte(value), nil
}

// loadSeed loads the tenant's wallet seed from path. It returns the seed,
// which the caller zeroes, and any plaintext-seed warning as text.
func loadSeed(path string) ([]byte, string, error) {
	var warn bytes.Buffer
	seed, err := tenantwallet.LoadSeed(path, envPassphrase, &warn)
	return seed, warn.String(), err
}

// requireLoopbackChain refuses any chain endpoint that is not on this
// machine. The provider has no --trust-rpc opt-in yet, so the fail-closed
// default applies (ADR-062 §4, Stage A).
func requireLoopbackChain(endpoint string) error {
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("chain %q must be an http or https URL with a host", endpoint)
	}
	host := parsed.Hostname()
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("chain %q is not loopback: the provider refuses a remote RPC until the trust opt-in exists (ADR-062 §4)", endpoint)
}
