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
