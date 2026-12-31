package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"

	"github.com/openinfra/network/pkg/tenantclient"
)

// Chain endpoint trust (ADR-062 §4, Stage A): tenantctl reads finalized
// state (leases, the provider's encryption key) from the endpoint it is
// given, and an endpoint that lies about that state can make the tenant
// seal a spec to an attacker's key. Stage A therefore accepts only a
// loopback endpoint -- a node the tenant runs itself -- unless the tenant
// names a remote endpoint with --trust-rpc. The flag never becomes a
// default, and every run that uses it says so on stderr.

// isLoopbackEndpoint reports whether a validated endpoint URL points at this
// machine: the host "localhost", or an IP address in a loopback range.
func isLoopbackEndpoint(endpoint string) (bool, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false, fmt.Errorf("endpoint %q: %w", endpoint, err)
	}
	host := parsed.Hostname()
	if host == "localhost" {
		return true, nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false, nil
	}
	return ip.IsLoopback(), nil
}

// checkChainTrust refuses any non-loopback endpoint unless trustRPC is set.
// With trustRPC, it writes one warning line per remote endpoint to warn.
// The error names the endpoint, never a secret.
func checkChainTrust(endpoints []string, trustRPC bool, warn io.Writer) error {
	for _, endpoint := range endpoints {
		loopback, err := isLoopbackEndpoint(endpoint)
		if err != nil {
			return err
		}
		if loopback {
			continue
		}
		if !trustRPC {
			return errors.New("chain endpoint " + endpoint + " is not loopback: " +
				"tenantctl refuses a remote RPC by default because its answers are not verified " +
				"against finalized headers (ADR-062 §4). Run your own node on loopback, or pass --trust-rpc to accept that risk")
		}
		fmt.Fprintf(warn, "tenantctl: warning: chain endpoint %s is not verified against finalized headers (--trust-rpc)\n", endpoint)
	}
	return nil
}

// checkChainFlag parses a --chain endpoint and applies checkChainTrust to it, with the warning on os.Stderr. Every
// command that reads chain state calls it before it builds a client, so nothing is read from a refused endpoint.
func checkChainFlag(chain string, trustRPC bool) error {
	endpoints, err := tenantclient.ParseEndpoints(chain)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	return checkChainTrust(endpoints, trustRPC, os.Stderr)
}
