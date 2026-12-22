package gateway

import (
	"errors"
	"net"
	"testing"
)

// GE5: own addresses are exact. A network range is not an address of this host.
func TestOwnAddressesAreExactNotRanges(t *testing.T) {
	// The interface's address is 10.0.0.5 on a /24: the host is kept, the range is not.
	iface := &net.IPNet{IP: net.ParseIP("10.0.0.5").To4(), Mask: net.CIDRMask(24, 32)}
	own, err := ownFrom([]net.Addr{iface})
	if err != nil {
		t.Fatal(err)
	}
	if !own["10.0.0.5"] {
		t.Fatal("the interface's own address is missing")
	}
	if own["10.0.0.6"] || len(own) != 1 {
		t.Fatalf("the range leaked into the own set: %v", own)
	}
}

// GE5: no known own address is an error, never an empty set that passes everything.
func TestUnknownOwnAddressesFailClosed(t *testing.T) {
	if _, err := ownFrom(nil); !errors.Is(err, ErrNoOwnAddresses) {
		t.Fatalf("an empty interface list did not fail: %v", err)
	}
	lo := &net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)}
	if _, err := ownFrom([]net.Addr{lo}); !errors.Is(err, ErrNoOwnAddresses) {
		t.Fatalf("loopback only did not fail: %v", err)
	}
}
