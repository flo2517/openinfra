package main

import "testing"

// With --replicas-file the file names each replica's address, provider and lease, so receive and ack do not ask
// for the Agent endpoint, the provider or the lease. A flag given for them is refused.
func TestQuorumFlagsNeedNoAgentProviderOrLease(t *testing.T) {
	base := queueFlags{wallet: "w", genesisHex: "g", queueID: "q", producerHex: "p", perReplicaLease: true}
	if err := base.checkFor(); err != nil {
		t.Fatalf("replicas-file without the Agent fields: %v", err)
	}
	withAgent := base
	withAgent.agent = "127.0.0.1:9000"
	if err := withAgent.checkFor(); err == nil {
		t.Fatal("--agent with --replicas-file was accepted")
	}
	withProvider := base
	withProvider.providerHex = "ab"
	if err := withProvider.checkFor(); err == nil {
		t.Fatal("--provider-hex with --replicas-file was accepted")
	}
	missing := base
	missing.wallet = ""
	if err := missing.checkFor(); err == nil {
		t.Fatal("a missing wallet was accepted")
	}
}

// Without --replicas-file the single-Agent check still asks for the Agent endpoint.
func TestSingleAgentFlagsStillRequired(t *testing.T) {
	f := queueFlags{wallet: "w", genesisHex: "g", queueID: "q", producerHex: "p", leaseID: 1}
	if err := f.checkFor(); err == nil {
		t.Fatal("the single-Agent path accepted no --agent")
	}
}
