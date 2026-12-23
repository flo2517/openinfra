package clientaddr

import (
	"net/http"
	"testing"
)

func request(remote, forwarded string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = remote
	if forwarded != "" {
		r.Header.Set("X-Forwarded-For", forwarded)
	}
	return r
}

func TestWithoutTrustedProxiesThePeerIsUsed(t *testing.T) {
	var none Trusted
	if got := none.IP(request("198.51.100.4:5555", "203.0.113.9")); got != "198.51.100.4" {
		t.Fatalf("IP = %q, want the peer address; a forwarded header must not be believed", got)
	}
}

func TestATrustedProxyYieldsTheForwardedClient(t *testing.T) {
	trusted, err := Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if got := trusted.IP(request("10.1.2.3:4000", "203.0.113.9")); got != "203.0.113.9" {
		t.Fatalf("IP = %q, want 203.0.113.9", got)
	}
	if got := trusted.IP(request("10.1.2.3:4000", "203.0.113.9, 10.9.9.9")); got != "203.0.113.9" {
		t.Fatalf("chain through a second trusted proxy: IP = %q, want 203.0.113.9", got)
	}
}

func TestAnUntrustedPeerCannotForgeTheClient(t *testing.T) {
	trusted, _ := Parse("10.0.0.0/8")
	if got := trusted.IP(request("198.51.100.4:5555", "192.0.2.77")); got != "198.51.100.4" {
		t.Fatalf("IP = %q, want the untrusted peer", got)
	}
}

func TestAMalformedForwardedHeaderFallsBackToThePeer(t *testing.T) {
	trusted, _ := Parse("10.0.0.0/8")
	if got := trusted.IP(request("10.1.2.3:4000", "not-an-address")); got != "10.1.2.3" {
		t.Fatalf("IP = %q, want the peer", got)
	}
	if got := trusted.IP(request("10.1.2.3:4000", "")); got != "10.1.2.3" {
		t.Fatalf("no header: IP = %q, want the peer", got)
	}
}

func TestParseRejectsGarbageAndAcceptsEmpty(t *testing.T) {
	if _, err := Parse("10.0.0.0/33"); err == nil {
		t.Fatal("an invalid range must be refused")
	}
	if _, err := Parse("ten"); err == nil {
		t.Fatal("an invalid address must be refused")
	}
	if got, err := Parse(""); err != nil || len(got.prefixes) != 0 {
		t.Fatalf("empty list: %+v, %v", got, err)
	}
}

// A proxy that appends its own X-Forwarded-For line leaves the client's line
// first. Every line is read, so the client is still the rightmost untrusted hop.
func TestEveryForwardedLineIsRead(t *testing.T) {
	trusted, err := Parse("10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	r := request("10.0.0.1:443", "")
	r.Header.Add("X-Forwarded-For", "203.0.113.50")
	r.Header.Add("X-Forwarded-For", "198.51.100.7")
	if got := trusted.IP(r); got != "198.51.100.7" {
		t.Fatalf("IP = %q, want the address the trusted proxy added", got)
	}
}

// Two trusted proxies in a chain: the client is the first untrusted hop from the
// right. A forged address on the left is ignored.
func TestAChainOfTwoProxiesYieldsTheClient(t *testing.T) {
	trusted, err := Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	got := trusted.IP(request("10.0.0.2:443", "192.0.2.66, 203.0.113.9, 10.0.0.1"))
	if got != "203.0.113.9" {
		t.Fatalf("IP = %q, want 203.0.113.9", got)
	}
}

// IPv6 clients are limited by their /64: two addresses in one /64 share a limit
// key, and an IPv4 client keeps its own address.
func TestAnIPv6ClientIsLimitedByItsSixtyFourBits(t *testing.T) {
	trusted, err := Parse("10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	a := trusted.LimitKey(request("10.0.0.1:443", "2001:db8:1:2::1"))
	b := trusted.LimitKey(request("10.0.0.1:443", "2001:db8:1:2:ffff::9"))
	if a != b || a != "2001:db8:1:2::/64" {
		t.Fatalf("keys %q and %q, want the same /64 key", a, b)
	}
	other := trusted.LimitKey(request("10.0.0.1:443", "2001:db8:1:3::1"))
	if other == a {
		t.Fatalf("a different /64 shares key %q", a)
	}
	v4 := trusted.LimitKey(request("10.0.0.1:443", "203.0.113.9"))
	if v4 != "203.0.113.9" {
		t.Fatalf("IPv4 key = %q, want the address itself", v4)
	}
}
