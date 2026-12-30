package main

import (
	"strings"
	"testing"
)

// A dead-letter read off loopback needs --bundle and --chain-rpc, and never dials plaintext.
func TestDeadLettersRefuseARemoteReplicaWithoutBundleAndChain(t *testing.T) {
	const prov = "0101010101010101010101010101010101010101010101010101010101010101"
	var remote remoteReplicaList
	if err := remote.Set(prov + "@192.0.2.2:9000"); err != nil {
		t.Fatal(err)
	}
	var f queueFlags
	_, err := deadLetterReplicas(&f, quorumSource{}, replicaList(remote))
	if err == nil || !strings.Contains(err.Error(), "--bundle") || !strings.Contains(err.Error(), "--chain-rpc") {
		t.Fatalf("a remote replica without the two flags must name both, got %v", err)
	}
	if f.dial != nil {
		t.Fatal("no dialer may be set for a refused read")
	}
}

// Loopback needs neither flag: the read works as before.
func TestDeadLettersLoopbackNeedsNoBundle(t *testing.T) {
	const prov = "0101010101010101010101010101010101010101010101010101010101010101"
	var loop replicaList
	if err := loop.Set(prov + "@127.0.0.1:9000"); err != nil {
		t.Fatal(err)
	}
	var f queueFlags
	refs, err := deadLetterReplicas(&f, quorumSource{}, loop)
	if err != nil || len(refs) != 1 {
		t.Fatalf("loopback replicas need no bundle: %v (%d)", err, len(refs))
	}
}
