package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/queuequorum"
)

// routesFor builds the replicas file's entries for a five-replica policy: provider i has node key 100+i.
func routesFor(n int) ([][32]byte, []replicaRoute) {
	var policy [][32]byte
	var routes []replicaRoute
	for i := 0; i < n; i++ {
		var p, k [32]byte
		p[0], k[0] = byte(i+1), byte(100+i)
		policy = append(policy, p)
		routes = append(routes, replicaRoute{entry: queuequorum.ReplicaEntry{Provider: p, Key: k},
			url: "127.0.0.1:" + string(rune('1'+i)), lease: uint64(i + 1)})
	}
	return policy, routes
}

// Each policy replica is asked once, with its own lease from the file; a file that misses a replica, lists one
// twice, or gives two providers one node key is refused.
func TestBindRoutesCountsEachReplicaOnce(t *testing.T) {
	policy, routes := routesFor(5)
	refs, err := bindRoutes(policy, routes)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 5 {
		t.Fatalf("%d replicas bound, want 5", len(refs))
	}
	for i, r := range refs {
		if r.provider != policy[i] || r.lease != uint64(i+1) || r.addr != routes[i].url {
			t.Fatalf("replica %d bound wrong: %+v", i, r)
		}
	}
	if _, err := bindRoutes(policy, routes[:4]); err == nil {
		t.Fatal("a file that misses a replica was accepted")
	}
	dup := append(append([]replicaRoute{}, routes...), routes[0])
	if _, err := bindRoutes(policy, dup); err == nil {
		t.Fatal("a provider listed twice was accepted")
	}
	shared := append([]replicaRoute{}, routes...)
	shared[1].entry.Key = shared[0].entry.Key
	if _, err := bindRoutes(policy, shared); err == nil || !strings.Contains(err.Error(), "share one node key") {
		t.Fatalf("two providers with one node key were not refused as one node: %v", err)
	}
}

// The file names each replica's lease, so --lease-id and --replica are refused with it, before anything is sent.
func TestReceiveAndAckRefuseLeaseOrReplicaWithTheFile(t *testing.T) {
	base := []string{"--wallet", "unused", "--agent", "127.0.0.1:1", "--genesis-hex", strings.Repeat("00", 32),
		"--provider-hex", strings.Repeat("11", 32), "--queue-id", "orders", "--producer-hex", strings.Repeat("22", 32),
		"--replicas-file", "missing.json"}
	var out bytes.Buffer
	withLease := append(append([]string{}, base...), "--lease-id", "7")
	if err := runQueueReceive(withLease, &out); err == nil || !strings.Contains(err.Error(), "--lease-id and --replicas-file") {
		t.Fatalf("receive with --lease-id and the file: %v", err)
	}
	if err := runQueueAck(append(append([]string{}, withLease...), "--sequence", "1"), &out); err == nil || !strings.Contains(err.Error(), "--lease-id and --replicas-file") {
		t.Fatalf("ack with --lease-id and the file: %v", err)
	}
	withReplica := append(append([]string{}, base...), "--replica", strings.Repeat("11", 32)+"@127.0.0.1:1")
	if err := runQueueReceive(withReplica, &out); err == nil || !strings.Contains(err.Error(), "--replica and --replicas-file") {
		t.Fatalf("receive with --replica and the file: %v", err)
	}
}
