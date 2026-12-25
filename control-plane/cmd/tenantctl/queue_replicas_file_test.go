package main

import (
	"bytes"
	"os"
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

// The read and ack dial plaintext on loopback only. A file naming a remote address, or one address for two
// replicas, is refused before anything is sent. The file needs the bundle that confirms it.
func TestReplicasFileIsLoopbackOnlyAndNeedsItsBundle(t *testing.T) {
	dir := t.TempDir()
	write := func(addrs ...string) string {
		p := dir + "/replicas.json"
		var b bytes.Buffer
		b.WriteString(`{"replicas":[`)
		for i, a := range addrs {
			if i > 0 {
				b.WriteString(",")
			}
			prov := strings.Repeat(string(rune('a'+i)), 64)
			cert := `{"genesis":"` + strings.Repeat("00", 32) + `","provider":"` + prov + `","node_key":"` + strings.Repeat("00", 32) +
				`","purpose":"queue replica","issued_at":1,"not_after":2,"signature":"` + strings.Repeat("00", 64) + `"}`
			b.WriteString(`{"provider":"` + prov + `","url":"` + a + `","lease_id":1,"certificate":` + cert + `}`)
		}
		b.WriteString("]}")
		if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	src := quorumSource{replicasPath: write("192.0.2.2:1", "192.0.2.2:2", "192.0.2.2:3", "192.0.2.2:4", "192.0.2.2:5")}
	if _, err := src.replicasFor([][32]byte{}, false); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("a remote address was accepted: %v", err)
	}
	dup := quorumSource{replicasPath: write("127.0.0.1:1", "127.0.0.1:1", "127.0.0.1:3", "127.0.0.1:4", "127.0.0.1:5")}
	if _, err := dup.replicasFor([][32]byte{}, false); err == nil || !strings.Contains(err.Error(), "listed twice") {
		t.Fatalf("one address for two replicas was accepted: %v", err)
	}
	var f queueFlags
	noBundle := quorumSource{replicasPath: "x.json"}
	if err := noBundle.useReplicasFile(&f); err == nil || !strings.Contains(err.Error(), "needs --bundle") {
		t.Fatalf("the file without a bundle was accepted: %v", err)
	}
}

// Off loopback the node key is counted at the handshake, so a shared key in the file does not stop the read for
// all replicas: the file binds, and the second provider is unavailable when it is dialed.
func TestBindRoutesKeepsTheFileWhenAReplicaIsRemote(t *testing.T) {
	policy, routes := routesFor(5)
	for i := range routes {
		routes[i].url = "192.0.2." + string(rune('1'+i)) + ":7000"
	}
	routes[1].entry.Key = routes[0].entry.Key
	refs, err := bindRoutes(policy, routes)
	if err != nil {
		t.Fatalf("a shared key off loopback must not refuse the whole file: %v", err)
	}
	if len(refs) != 5 {
		t.Fatalf("%d replicas bound, want 5", len(refs))
	}
}

// A shared node key is tolerated only between two remote entries. A loopback entry in the pair refuses the file.
func TestBindRoutesRefusesASharedKeyWithALoopbackEntry(t *testing.T) {
	policy, routes := routesFor(5)
	// Replicas 0 and 1 are loopback and share a key; replica 2 is remote.
	routes[2].url = "192.0.2.3:7000"
	routes[1].entry.Key = routes[0].entry.Key
	if _, err := bindRoutes(policy, routes); err == nil || !strings.Contains(err.Error(), "share one node key") {
		t.Fatalf("two loopback entries sharing a key must refuse the file even with a remote one: %v", err)
	}
	// Replica 0 is loopback and replica 1 is remote; they share a key.
	policy, routes = routesFor(5)
	routes[1].url = "192.0.2.2:7000"
	routes[1].entry.Key = routes[0].entry.Key
	if _, err := bindRoutes(policy, routes); err == nil || !strings.Contains(err.Error(), "share one node key") {
		t.Fatalf("a loopback entry and a remote entry sharing a key must refuse the file: %v", err)
	}
}
