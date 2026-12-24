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

// IsInternal reports whether ip is an address a provider must not be dialed at from the
// Control Plane: loopback, unspecified, multicast, link-local, private, or carrier-internal.
func IsInternal(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
		return true
	}
	// Shared address space (RFC 6598) is carrier-internal, not public.
	return ip.To4() != nil && ip.To4()[0] == 100 && ip.To4()[1]&0xc0 == 64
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
