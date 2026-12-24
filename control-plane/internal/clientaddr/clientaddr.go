// Package clientaddr finds the address a request came from. The
// X-Forwarded-For header is believed only when the peer is a configured proxy.
package clientaddr

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Trusted is the set of proxy addresses whose X-Forwarded-For header is
// believed. The zero value trusts none, so the peer address is always used.
type Trusted struct {
	prefixes []netip.Prefix
}

// Parse reads a comma-separated list of IP addresses or CIDR ranges. An empty
// list trusts no proxy.
func Parse(list string) (Trusted, error) {
	var trusted Trusted
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !strings.Contains(item, "/") {
			addr, err := netip.ParseAddr(item)
			if err != nil {
				return Trusted{}, fmt.Errorf("clientaddr: %q is not an IP address or range: %w", item, err)
			}
			trusted.prefixes = append(trusted.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return Trusted{}, fmt.Errorf("clientaddr: %q is not an IP address or range: %w", item, err)
		}
		trusted.prefixes = append(trusted.prefixes, prefix)
	}
	return trusted, nil
}

func (t Trusted) trusts(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, prefix := range t.prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// IP returns the client's address. The peer address is used unless the peer is
// a trusted proxy. Then the X-Forwarded-For list is read from the right,
// skipping trusted proxies, and the first other address is the client. A
// malformed list falls back to the peer address.
func (t Trusted) IP(r *http.Request) string {
	return t.IPFor(r.RemoteAddr, r.Header.Values("X-Forwarded-For"))
}

// IPFor is IP for a peer address and the X-Forwarded-For lines it sent. A gRPC
// caller's lines arrive as metadata under the same name, so the same rule applies.
func (t Trusted) IPFor(remoteAddr string, forwarded []string) string {
	peer := peerHost(remoteAddr)
	if len(t.prefixes) == 0 {
		return peer
	}
	peerAddr, err := netip.ParseAddr(peer)
	if err != nil || !t.trusts(peerAddr) {
		return peer
	}
	// Every X-Forwarded-For line counts, in the order the hops were added: a
	// proxy that appends its own line must not hide the one before it.
	hops := strings.Split(strings.Join(forwarded, ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return peer
		}
		if !t.trusts(hop) {
			return hop.Unmap().String()
		}
	}
	return peer
}

// LimitKey is the address a per-client limit counts. It is IP, except that an
// IPv6 client is counted by its /64, so one host cannot multiply its limit by
// changing the low bits of its address. IPv4 clients are counted one by one.
func (t Trusted) LimitKey(r *http.Request) string {
	return t.KeyFor(t.IP(r))
}

// KeyFor is the limit key of an address that IP or IPFor returned.
func (t Trusted) KeyFor(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is6() {
		return ip
	}
	return netip.PrefixFrom(addr, 64).Masked().Addr().String() + "/64"
}

func peerHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
