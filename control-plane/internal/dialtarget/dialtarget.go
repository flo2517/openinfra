// Package dialtarget checks a provider's address at the moment the Control Plane dials it.
//
// A name is resolved here, every address it names is checked, and the connection goes to the exact
// address that was checked, so the name cannot change to an internal address between the check and
// the connection. Checking the name only at join time is not enough: a name can later resolve to a
// private address.
package dialtarget

import (
	"context"
	"errors"
	"fmt"
	"net"
)

// ErrInternal is returned when an address names a loopback, private, link-local or otherwise
// internal host and internal hosts are not allowed.
var ErrInternal = errors.New("address is internal and internal addresses are not allowed")

// internalPrefixes are the ranges a provider must not be dialed at. The IPv6 entries include the
// translation and tunnel prefixes that can carry traffic to an internal IPv4 address (CP-31).
var internalPrefixes = mustPrefixes(
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "240.0.0.0/4",
	"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "fec0::/10",
)

func mustPrefixes(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// IsInternal reports whether ip is an address a provider must not be dialed at from the
// Control Plane: loopback, unspecified, multicast, link-local, private, carrier-internal, or inside a
// reserved or translation range.
func IsInternal(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
		return true
	}
	for _, n := range internalPrefixes {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Resolve returns the "ip:port" to dial for hostport. An IP literal is checked as given. A name is
// resolved, and every address it names must pass the check when internal addresses are not
// allowed; the first address is then the one dialed. The caller dials the returned address and
// keeps the name as the TLS server name.
func Resolve(ctx context.Context, hostport string, allowInternal bool) (string, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", fmt.Errorf("address %q: %w", hostport, err)
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return "", fmt.Errorf("resolve %q: %w", host, err)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("resolve %q: no address", host)
	}
	if !allowInternal {
		for _, ip := range ips {
			if IsInternal(ip) {
				return "", fmt.Errorf("%s resolves to an internal address: %w", host, ErrInternal)
			}
		}
	}
	return net.JoinHostPort(ips[0].String(), port), nil
}
