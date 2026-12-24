package main

import (
	"bytes"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/gateway"
)

// The gateway the command starts has the transport identity its probes sign with (A).
func TestTheStartedGatewayProberHasItsTransport(t *testing.T) {
	gw, err := gateway.New(gateway.Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:1"}, AllowLoopbackEndpoints: true, Quorum: 1, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	transport := gateway.Transport{
		Account: [32]byte{1},
		Key:     ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize)),
	}
	p, err := newProber(gw, time.Now, true, transport, filepath.Join(t.TempDir(), "pins.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !p.HasTransport() {
		t.Fatal("the started gateway's prober has no transport key")
	}
}

// A prober built without the transport refuses every probe, so the command must set it.
func TestAProberWithoutTheTransportHasNone(t *testing.T) {
	gw, err := gateway.New(gateway.Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:1"}, AllowLoopbackEndpoints: true, Quorum: 1, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	p, err := gateway.NewProberFor(gw, time.Now, true)
	if err != nil {
		t.Fatal(err)
	}
	if p.HasTransport() {
		t.Fatal("a prober with no transport reports one")
	}
}
