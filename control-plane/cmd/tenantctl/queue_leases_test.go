package main

import (
	"strings"
	"testing"
)

// A replicas file names each replica's lease; dead-letter reads need the bundle and chain that confirm it.
func TestDeadLetterReplicasFileNeedsBundleAndChain(t *testing.T) {
	var f queueFlags
	_, err := deadLetterReplicas(&f, quorumSource{replicasPath: "replicas.json"}, nil)
	if err == nil || !strings.Contains(err.Error(), "needs --bundle and --chain-rpc") {
		t.Fatalf("a replicas file without the bundle and chain must be refused, got %v", err)
	}
}

// A replicas file and --replica addresses are alternatives.
func TestDeadLetterReplicasFileAndReplicaAreExclusive(t *testing.T) {
	var f queueFlags
	const prov = "0101010101010101010101010101010101010101010101010101010101010101"
	var loop replicaList
	if err := loop.Set(prov + "@127.0.0.1:9000"); err != nil {
		t.Fatal(err)
	}
	_, err := deadLetterReplicas(&f, quorumSource{replicasPath: "replicas.json"}, loop)
	if err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("a replicas file with --replica must be refused, got %v", err)
	}
}
