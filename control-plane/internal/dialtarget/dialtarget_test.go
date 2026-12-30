package dialtarget

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestInternalLiteralsAreRefusedUnlessAllowed(t *testing.T) {
	ctx := context.Background()
	for _, host := range []string{"127.0.0.1:50052", "10.0.0.5:50052", "192.168.1.9:50052", "100.64.0.1:50052", "[::1]:50052"} {
		if _, err := Resolve(ctx, host, false); !errors.Is(err, ErrInternal) {
			t.Fatalf("%s: want ErrInternal, got %v", host, err)
		}
		if got, err := Resolve(ctx, host, true); err != nil || got != host {
			t.Fatalf("%s allowed: got %q, %v", host, got, err)
		}
	}
}

func TestPublicLiteralPassesAndIsDialedExactly(t *testing.T) {
	got, err := Resolve(context.Background(), "203.0.113.7:50052", false)
	if err != nil || got != "203.0.113.7:50052" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// A name that resolves to a loopback address is refused at dial time, even though the name itself
// looks public. This is the case join-time checks cannot see.
func TestNameResolvingToLoopbackIsRefused(t *testing.T) {
	if _, err := Resolve(context.Background(), "localhost:50052", false); !errors.Is(err, ErrInternal) {
		t.Fatalf("localhost: want ErrInternal, got %v", err)
	}
	got, err := Resolve(context.Background(), "localhost:50052", true)
	if err != nil {
		t.Fatalf("allowed: %v", err)
	}
	if host, _, _ := net.SplitHostPort(got); net.ParseIP(host) == nil {
		t.Fatalf("the dialed target must be an exact address, got %q", got)
	}
}

func TestMalformedAddressIsRefused(t *testing.T) {
	if _, err := Resolve(context.Background(), "no-port-here", false); err == nil {
		t.Fatal("an address without a port is refused")
	}
}

// CP-31: IPv6 forms that carry an internal IPv4 address, and reserved IPv4 ranges, are refused.
func TestTranslationAndReservedRangesAreInternal(t *testing.T) {
	for _, s := range []string{"64:ff9b::7f00:1", "64:ff9b:1::1", "2002:7f00:1::1", "::7f00:1", "fec0::1", "192.0.0.9", "240.1.2.3"} {
		if !IsInternal(net.ParseIP(s)) {
			t.Fatalf("%s must be internal", s)
		}
	}
	for _, s := range []string{"203.0.113.7", "2606:4700::1111"} {
		if IsInternal(net.ParseIP(s)) {
			t.Fatalf("%s must be public", s)
		}
	}
}
