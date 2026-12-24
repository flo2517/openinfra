package gateway

import "testing"

// The public slice's address rules, checked before any public listener exists.

// An IPv6 endpoint is dialled only inside global unicast: a unique-local address is refused,
// and a global one is accepted.
func TestAnIPv6EndpointIsGlobalUnicastOnly(t *testing.T) {
	var none OwnSet
	if err := validateEndpoint("[fd00::5]:8443", false, none); err == nil {
		t.Fatal("a unique-local IPv6 endpoint was accepted")
	}
	if err := validateEndpoint("[2600:1234::5]:8443", false, none); err != nil {
		t.Fatalf("a global IPv6 endpoint was refused: %v", err)
	}
}

// Sources that share a /48 share one wide limit, so a /64 cannot be multiplied by moving within its /48.
func TestSourcesInOneIPv6PrefixShareTheWideLimit(t *testing.T) {
	if wideKey(sourceKey("[2600:1234:5678:1::7]:4000")) != wideKey(sourceKey("[2600:1234:5678:2::9]:4000")) {
		t.Fatal("two /64s in one /48 have different wide keys")
	}
	if wideKey(sourceKey("[2600:1234:5678:1::7]:4000")) == wideKey(sourceKey("[2600:1235::7]:4000")) {
		t.Fatal("two different /48s share a wide key")
	}
}
