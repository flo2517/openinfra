package gateway

import (
	"errors"
	"fmt"
	"net"
	"strconv"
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

// ErrNoOwnAddresses is returned when the gateway cannot tell its own addresses.
// Without them an endpoint that points back at the gateway would pass, so the
// gateway refuses to route at all rather than fail open (GE5).
var ErrNoOwnAddresses = errors.New("the gateway's own addresses are unknown")

// ownAddresses returns the gateway host's own interface addresses, so an
// endpoint that points back at the gateway is refused.
func ownAddresses() (map[string]bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoOwnAddresses, err)
	}
	return ownFrom(addrs)
}

// ownFrom takes the exact address of each interface, never its network: a range
// such as 10.0.0.0/8 is not an address of this host, so it is not added, and no
// other host in that range is refused for being our own. An empty result fails.
func ownFrom(addrs []net.Addr) (map[string]bool, error) {
	own := map[string]bool{}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() {
			continue
		}
		own[ipn.IP.String()] = true
	}
	if len(own) == 0 {
		return nil, fmt.Errorf("%w: no non-loopback address", ErrNoOwnAddresses)
	}
	return own, nil
}

// validateEndpoint accepts only a literal IP and a port, and refuses targets
// the policy forbids (GW1). Names are refused: resolving a name per connection
// lets a later DNS answer change the target.
func validateEndpoint(endpoint string, allowLoopback bool, own map[string]bool) error {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrEndpointRefused, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%w: port %q", ErrEndpointRefused, port)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("%w: %q is not a literal IP address", ErrEndpointRefused, host)
	}
	if own[ip.String()] {
		return fmt.Errorf("%w: the gateway's own address", ErrEndpointRefused)
	}
	return checkTarget(ip, allowLoopback)
}

// dialControl checks the address the socket actually connects to, after
// validation, so nothing between the two checks can change the target.
func dialControl(allowLoopback bool) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return ErrEndpointRefused
		}
		return checkTarget(ip, allowLoopback)
	}
}
