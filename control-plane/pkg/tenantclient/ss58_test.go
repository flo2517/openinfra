package tenantclient

import "testing"

// Alice's public key and its generic (prefix 42) address, as published with the
// Substrate docs. The Python and TypeScript SDKs check the same vector.
func TestSS58AddressMatchesThePublishedVector(t *testing.T) {
	var alice [32]byte
	key := "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d"
	for i := range alice {
		var b byte
		for j := 0; j < 2; j++ {
			c := key[2*i+j]
			switch {
			case c >= '0' && c <= '9':
				c -= '0'
			default:
				c = c - 'a' + 10
			}
			b = b<<4 | c
		}
		alice[i] = b
	}
	if got, want := SS58Address(alice), "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"; got != want {
		t.Fatalf("SS58Address = %s, want %s", got, want)
	}
}
