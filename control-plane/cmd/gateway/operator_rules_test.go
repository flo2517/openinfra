package main

import "testing"

// A built-in operator is not overridden by --own-operator, and the TLS server name counts
// as much as the address: a second address of a named service is one operator, not two.
func TestTheBuiltInOperatorWins(t *testing.T) {
	if _, err := ownResolvers([]string{
		"1.1.1.1:853@cloudflare-dns.com", "1.0.0.1:853@cloudflare-dns.com", "9.9.9.9:853@dns.quad9.net",
	}, nil, []string{"1.0.0.1=other"}); err == nil {
		t.Fatal("--own-operator must not turn a built-in Cloudflare address into a second operator")
	}
}

func TestTheServerNameIsLookedAt(t *testing.T) {
	if _, err := ownResolvers([]string{
		"1.1.1.1:853@cloudflare-dns.com", "10.0.0.5:853@cloudflare-dns.com", "9.9.9.9:853@dns.quad9.net",
	}, nil, []string{"10.0.0.5=acme"}); err == nil {
		t.Fatal("two resolvers with the same registered domain in the server name must not pass")
	}
}
