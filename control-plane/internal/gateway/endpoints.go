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

// sharedCGNAT is 100.64.0.0/10, shared address space (RFC 6598).
var sharedCGNAT = mustCIDR("100.64.0.0/10")

// reserved4 covers the IPv4 ranges not used for unicast hosts.
var reserved4 = []*net.IPNet{
	mustCIDR("0.0.0.0/8"),
	mustCIDR("240.0.0.0/4"),
	mustCIDR("169.254.0.0/16"),
	mustCIDR("10.0.0.0/8"),
	mustCIDR("172.16.0.0/12"),
	mustCIDR("192.168.0.0/16"),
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
	if ip.IsPrivate() || sharedCGNAT.Contains(ip) {
		return fmt.Errorf("%w: private or shared address", ErrEndpointRefused)
	}
	for _, n := range reserved4 {
		if n.Contains(ip) {
			return fmt.Errorf("%w: reserved range", ErrEndpointRefused)
		}
	}
	return nil
}

// ownAddresses returns the gateway host's own interface addresses, so an
// endpoint that points back at the gateway is refused.
func ownAddresses() map[string]bool {
	own := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return own
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() {
			own[ipn.IP.String()] = true
		}
	}
	return own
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
