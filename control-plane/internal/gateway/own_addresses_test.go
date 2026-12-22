package gateway

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

func addr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// GE5: the operator's list takes single addresses and ranges, IPv4 and IPv6.
func TestTheOwnListCoversRangesAndSingleAddresses(t *testing.T) {
	own := ownOf("203.0.113.9", "10.0.0.0/8", "2001:db8::/32")
	for _, in := range []string{"203.0.113.9", "10.1.2.3", "2001:db8::1"} {
		if !own.Contains(addr(t, in)) {
			t.Errorf("%s is not forbidden", in)
		}
	}
	for _, out := range []string{"203.0.113.10", "11.0.0.1", "2001:db9::1"} {
		if own.Contains(addr(t, out)) {
			t.Errorf("%s is forbidden but was not listed", out)
		}
	}
}

// IPv4-mapped IPv6 addresses compare as the IPv4 address they map, both for an
// entry and for the address dialled.
func TestIPv4MappedAddressesCompareAsIPv4(t *testing.T) {
	own := ownOf("192.0.2.5", "::ffff:198.51.100.0/120", "::ffff:10.0.0.0/104")
	for _, in := range []string{"::ffff:192.0.2.5", "192.0.2.5", "198.51.100.7", "10.9.8.7"} {
		if !own.Contains(addr(t, in)) {
			t.Errorf("%s is not forbidden", in)
		}
	}
	if own.Contains(addr(t, "::ffff:192.0.2.6")) {
		t.Error("a neighbour of a listed mapped address is forbidden")
	}
}

// A host bit in an entry is masked: 10.0.0.5/24 is the network 10.0.0.0/24.
func TestAnEntryIsMaskedToItsNetwork(t *testing.T) {
	own := ownOf("10.0.0.5/24")
	if !own.Contains(addr(t, "10.0.0.200")) || own.Contains(addr(t, "10.0.1.1")) {
		t.Fatal("the entry is not the network it names")
	}
}

func TestAMalformedEntryFailsAtStartUp(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/33", "not-an-address", "10.0.0.0/"} {
		if _, err := ParseOwnList([]string{bad}); !errors.Is(err, ErrEndpointRefused) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}

func ifaceNet(ip string, bits int) net.Addr {
	return &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(bits, 32)}
}

// The interface address is kept as a host, the range is not.
func TestInterfaceAddressesAreExactHosts(t *testing.T) {
	cfg := Config{NoOwnAddresses: true}
	own, err := buildOwn(cfg, func() ([]net.Addr, error) {
		return []net.Addr{ifaceNet("10.0.0.5", 24)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !own.Contains(addr(t, "10.0.0.5")) || own.Contains(addr(t, "10.0.0.6")) {
		t.Fatal("the interface address is not an exact host")
	}
}

// GE5: the list must be set explicitly, and both set is an error.
func TestTheOwnListMustBeSetExplicitly(t *testing.T) {
	ifaces := func() ([]net.Addr, error) { return []net.Addr{ifaceNet("10.0.0.5", 24)}, nil }
	if _, err := buildOwn(Config{}, ifaces); !errors.Is(err, ErrOwnListUnset) {
		t.Fatalf("an unset list was accepted: %v", err)
	}
	if _, err := buildOwn(Config{NoOwnAddresses: true, OwnAddresses: []string{"198.51.100.1"}}, ifaces); !errors.Is(err, ErrOwnListConflict) {
		t.Fatalf("a list and NoOwnAddresses were accepted: %v", err)
	}
	own, err := buildOwn(Config{OwnAddresses: []string{"198.51.100.1"}}, ifaces)
	if err != nil || !own.Contains(addr(t, "198.51.100.1")) || !own.Contains(addr(t, "10.0.0.5")) {
		t.Fatalf("the listed and the interface addresses are not both forbidden: %v", err)
	}
}

// GE5: unknown interface addresses fail closed.
func TestUnknownInterfaceAddressesFailClosed(t *testing.T) {
	cfg := Config{NoOwnAddresses: true}
	if _, err := buildOwn(cfg, func() ([]net.Addr, error) { return nil, errors.New("no netlink") }); !errors.Is(err, ErrNoOwnAddresses) {
		t.Fatalf("an unreadable interface list did not fail: %v", err)
	}
	lo := ifaceNet("127.0.0.1", 8)
	if _, err := buildOwn(cfg, func() ([]net.Addr, error) { return []net.Addr{lo}, nil }); !errors.Is(err, ErrNoOwnAddresses) {
		t.Fatalf("loopback only did not fail: %v", err)
	}
}

// GE5: the address actually dialled is checked, not only the one validated.
func TestTheDialledAddressIsCheckedAgainstTheOwnSet(t *testing.T) {
	control := dialControl(true, ownOf("127.0.0.1", "::ffff:127.0.0.2"))
	if err := control("tcp", "127.0.0.1:9", nil); !errors.Is(err, ErrEndpointRefused) {
		t.Fatalf("a forbidden address was dialled: %v", err)
	}
	if err := control("tcp", "[::ffff:127.0.0.2]:9", nil); !errors.Is(err, ErrEndpointRefused) {
		t.Fatalf("a mapped forbidden address was dialled: %v", err)
	}
	if err := control("tcp", "127.0.0.3:9", nil); err != nil {
		t.Fatalf("an allowed loopback address was refused: %v", err)
	}
}

// A range in the list also refuses the endpoint at validation.
func TestAnEndpointInTheListedRangeIsRefused(t *testing.T) {
	own := ownOf("192.0.2.0/24")
	if err := validateEndpoint("192.0.2.77:443", false, own); !errors.Is(err, ErrEndpointRefused) {
		t.Fatalf("an endpoint in a listed range was accepted: %v", err)
	}
}
