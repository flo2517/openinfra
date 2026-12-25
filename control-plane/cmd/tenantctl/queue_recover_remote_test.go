package main

import (
	"strings"
	"testing"
)

// Recover takes replicas off loopback (dialed over TLS); the other commands still refuse them.
func TestRecoverReplicaListAcceptsARemoteAddress(t *testing.T) {
	const prov = "0101010101010101010101010101010101010101010101010101010101010101"
	var remote remoteReplicaList
	if err := remote.Set(prov + "@192.0.2.2:9000"); err != nil || len(remote) != 1 {
		t.Fatalf("remote list must take a host address: %v (%d entries)", err, len(remote))
	}
	var loop replicaList
	if err := loop.Set(prov + "@192.0.2.2:9000"); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("the loopback-only list must still refuse a host address, got %v", err)
	}
}

func TestAnyRemoteSeesOnlyOffLoopback(t *testing.T) {
	loop := []replicaRef{{addr: "127.0.0.1:9000"}, {addr: "[::1]:9001"}}
	if anyRemote(loop) {
		t.Fatal("loopback replicas need no TLS dialer")
	}
	if !anyRemote(append(loop, replicaRef{addr: "192.0.2.2:9002"})) {
		t.Fatal("a host address needs the TLS dialer")
	}
}
