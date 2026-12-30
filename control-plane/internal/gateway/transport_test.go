package gateway

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// testTransport is the gateway identity the tests sign challenges with.
func testTransport(t *testing.T) Transport {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, ed25519.SeedSize))
	var acc [32]byte
	acc[0] = 0x31
	return Transport{Account: acc, Key: priv}
}
