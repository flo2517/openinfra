package gateway

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
)

// ErrEndpointRefused is returned for an endpoint the gateway will not dial
// (GW1): a name instead of a literal address, a non-public range, or one of
// the gateway's own addresses.
var ErrEndpointRefused = errors.New("endpoint refused by the gateway's target policy")

// globalUnicast6 is the IPv6 global unicast allocation, 2000::/3.
var globalUnicast6 = mustCIDR("2000::/3")

// sharedCGNAT is 100.64.0.0/10, shared address space (RFC 6598).
var sharedCGNAT = mustCIDR("100.64.0.0/10")

// reserved covers ranges that are not ordinary unicast hosts, in both families:
// IPv4 reserved and documentation blocks, IPv6 translation and tunnel prefixes
// (which can carry traffic to an address the policy above would refuse),
// Teredo, 6to4, documentation and benchmarking networks (GW1c).
var reserved = []*net.IPNet{
	mustCIDR("0.0.0.0/8"),
	mustCIDR("192.0.0.0/24"),    // IETF protocol assignments
	mustCIDR("192.0.2.0/24"),    // TEST-NET-1
	mustCIDR("192.88.99.0/24"),  // 6to4 relay anycast
	mustCIDR("198.18.0.0/15"),   // benchmarking
	mustCIDR("198.51.100.0/24"), // TEST-NET-2
	mustCIDR("203.0.113.0/24"),  // TEST-NET-3
	mustCIDR("240.0.0.0/4"),
	mustCIDR("::/128"),
	mustCIDR("::/96"),        // IPv4-compatible (deprecated)
	mustCIDR("64:ff9b::/96"), // NAT64 well-known prefix
	mustCIDR("64:ff9b:1::/48"),
	mustCIDR("100::/64"),      // discard-only
	mustCIDR("2001::/32"),     // Teredo
	mustCIDR("2001:2::/48"),   // benchmarking
	mustCIDR("2001:db8::/32"), // documentation
	mustCIDR("2002::/16"),     // 6to4
	mustCIDR("3fff::/20"),     // documentation
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// checkTarget applies the target policy to one literal IP. allowLoopback is the
// named development switch (Config.AllowLoopbackEndpoints): tests need loopback
// replicas, and nothing else turns it on.
func checkTarget(ip net.IP, allowLoopback bool) error {
	if ip4 := ip.To4(); ip4 != nil {
		// IPv4-mapped IPv6 (::ffff:a.b.c.d) is judged by its IPv4 form.
		ip = ip4
	}
	if ip.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("%w: loopback", ErrEndpointRefused)
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: unspecified, multicast or link-local", ErrEndpointRefused)
	}
	if ip.To4() == nil && !globalUnicast6.Contains(ip) {
		// IPv6 is limited to global unicast 2000::/3 (GW1c follow-up).
		return fmt.Errorf("%w: IPv6 outside global unicast", ErrEndpointRefused)
	}
	if ip.IsPrivate() || sharedCGNAT.Contains(ip) {
		return fmt.Errorf("%w: private or shared address", ErrEndpointRefused)
	}
	for _, n := range reserved {
		if n.Contains(ip) {
			return fmt.Errorf("%w: reserved range", ErrEndpointRefused)
		}
	}
	return nil
}

// ErrNoOwnAddresses is returned when the gateway cannot read its interface
// addresses. Without them an endpoint pointing back at the gateway would pass,
// so the gateway refuses to route at all (GE5).
var ErrNoOwnAddresses = errors.New("the gateway's own addresses are unknown")

// ErrOwnListUnset is returned when the operator has neither listed the gateway's
// other addresses nor said that there are none. Forgetting the list is an error,
// not a silent empty set (GE5).
var ErrOwnListUnset = errors.New("the own-address list is not set: list the addresses or set NoOwnAddresses")

// ErrOwnListConflict is returned when the list and the explicit "none" are both set.
var ErrOwnListConflict = errors.New("OwnAddresses and NoOwnAddresses are both set")

// OwnSet is the set of addresses no endpoint may be: the gateway's interface
// addresses plus the operator's list (single addresses and ranges, IPv4 and
// IPv6). Every prefix is stored unmapped and masked, so an IPv4-mapped IPv6
// address matches the IPv4 entry it names.
type OwnSet struct {
	prefixes []netip.Prefix
}

// Contains reports whether addr is in the set. An IPv4-mapped IPv6 address
// (::ffff:a.b.c.d) is compared as the IPv4 address it maps.
func (o OwnSet) Contains(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range o.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// normalizePrefix unmaps a mapped prefix (::ffff:0:0/96 and up becomes IPv4)
// and masks host bits, so 10.0.0.5/24 means the network 10.0.0.0/24.
func normalizePrefix(p netip.Prefix) (netip.Prefix, error) {
	a, bits := p.Addr(), p.Bits()
	if a.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, fmt.Errorf("%w: %v is wider than an IPv4 range", ErrEndpointRefused, p)
		}
		a, bits = a.Unmap(), bits-96
	}
	return netip.PrefixFrom(a, bits).Masked(), nil
}

// ParseOwnList parses the operator's entries: a single address or a range
// (CIDR), IPv4 or IPv6. Anything else is an error at start-up.
func ParseOwnList(entries []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(entries))
	for _, e := range entries {
		var p netip.Prefix
		if strings.Contains(e, "/") {
			q, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, fmt.Errorf("%w: %q: %v", ErrEndpointRefused, e, err)
			}
			p = q
		} else {
			a, err := netip.ParseAddr(e)
			if err != nil {
				return nil, fmt.Errorf("%w: %q: %v", ErrEndpointRefused, e, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		n, err := normalizePrefix(p)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

// interfaceAddrs reads the host's interface addresses. A variable, so a test can
// make the read fail and check that routes then end (GE5).
var interfaceAddrs = net.InterfaceAddrs

func readInterfaces() ([]net.Addr, error) { return interfaceAddrs() }

// ownFromInterfaces returns the exact address of each non-loopback interface
// address. The address is kept as a single host, never as its network.
func ownFromInterfaces(addrs []net.Addr) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no non-loopback interface address", ErrNoOwnAddresses)
	}
	return out, nil
}

// buildOwn returns the forbidden set for an endpoint: the interface addresses
// found now, plus the operator's list. The list must be set explicitly: either
// OwnAddresses has entries, or NoOwnAddresses says there are none. Both or
// neither is an error. Interface addresses are read on each call, so an address
// that changes is seen.
func buildOwn(cfg Config, readAddrs func() ([]net.Addr, error)) (OwnSet, error) {
	hasList := len(cfg.OwnAddresses) > 0
	if hasList && cfg.NoOwnAddresses {
		return OwnSet{}, ErrOwnListConflict
	}
	if !hasList && !cfg.NoOwnAddresses {
		return OwnSet{}, ErrOwnListUnset
	}
	addrs, err := readAddrs()
	if err != nil {
		return OwnSet{}, fmt.Errorf("%w: %v", ErrNoOwnAddresses, err)
	}
	iface, err := ownFromInterfaces(addrs)
	if err != nil {
		return OwnSet{}, err
	}
	listed, err := ParseOwnList(cfg.OwnAddresses)
	if err != nil {
		return OwnSet{}, err
	}
	return OwnSet{prefixes: append(iface, listed...)}, nil
}

// ownOf builds an OwnSet from literal entries, for tests and the prober.
func ownOf(entries ...string) OwnSet {
	p, err := ParseOwnList(entries)
	if err != nil {
		panic(err)
	}
	return OwnSet{prefixes: p}
}

// validateEndpoint accepts only a literal IP and a port, and refuses targets
// the policy forbids (GW1) and the gateway's own forbidden addresses (GE5).
// Names are refused: resolving a name per connection lets a later DNS answer
// change the target.
func validateEndpoint(endpoint string, allowLoopback bool, own OwnSet) error {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrEndpointRefused, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%w: port %q", ErrEndpointRefused, port)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: %q is not a literal IP address", ErrEndpointRefused, host)
	}
	addr = addr.Unmap()
	if own.Contains(addr) {
		return fmt.Errorf("%w: the gateway's own or a forbidden address", ErrEndpointRefused)
	}
	return checkTarget(net.IP(addr.AsSlice()), allowLoopback)
}

// dialControl checks the address the socket actually connects to, after
// validation, so nothing between the two checks can change the target.
func dialControl(allowLoopback bool, own OwnSet) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return ErrEndpointRefused
		}
		// GE5: the address actually dialled, after the validation before it.
		if own.Contains(addr) {
			return fmt.Errorf("%w: dialled a forbidden address", ErrEndpointRefused)
		}
		return checkTarget(net.IP(addr.Unmap().AsSlice()), allowLoopback)
	}
}
