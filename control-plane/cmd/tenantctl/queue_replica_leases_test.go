package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/openinfra/network/internal/callerauth"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// with --replicas-file the dead-letter read does not ask for the Agent flags. Giving them as well is refused.
func TestDeadLettersReplicasFileNeedsNoAgentFlags(t *testing.T) {
	dir := t.TempDir()
	args := []string{"--wallet", filepath.Join(dir, "w.seed"), "--genesis-hex", strings.Repeat("01", 32),
		"--queue-id", "orders", "--producer-hex", strings.Repeat("02", 32),
		"--replicas-file", filepath.Join(dir, "replicas.json"),
		"--consumer-private-file", filepath.Join(dir, "c"), "--producer-pub-file", filepath.Join(dir, "p")}
	var out bytes.Buffer
	err := runQueueDeadLetters(args, &out)
	if err == nil || !strings.Contains(err.Error(), "needs --bundle and --chain-rpc") {
		t.Fatalf("a replicas file must be the only replica source, got %v", err)
	}
}

func TestDeadLettersReplicasFileRefusesAgentFlags(t *testing.T) {
	dir := t.TempDir()
	args := []string{"--wallet", filepath.Join(dir, "w.seed"), "--genesis-hex", strings.Repeat("01", 32),
		"--queue-id", "orders", "--producer-hex", strings.Repeat("02", 32),
		"--agent", "127.0.0.1:9000", "--lease-id", "7",
		"--replicas-file", filepath.Join(dir, "replicas.json"),
		"--consumer-private-file", filepath.Join(dir, "c"), "--producer-pub-file", filepath.Join(dir, "p")}
	var out bytes.Buffer
	err := runQueueDeadLetters(args, &out)
	if err == nil || !strings.Contains(err.Error(), "cannot be combined with --replicas-file") {
		t.Fatalf("--agent and --lease-id with --replicas-file must be refused, got %v", err)
	}
}

// each replica is asked with its own lease, not the flagged one. Two replicas that record the lease they
// are asked with show it; if the read used the flagged lease for both, the test fails.
func TestDeadLetterReadAsksEachReplicaWithItsOwnLease(t *testing.T) {
	dir := t.TempDir()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 21)
	}
	wallet := filepath.Join(dir, "consumer.seed")
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	const genesis = "0101010101010101010101010101010101010101010101010101010101010101"
	f := queueFlags{wallet: wallet, genesisHex: genesis, queueID: "orders", producerHex: strings.Repeat("02", 32),
		leaseID: 7, ttl: 5 * time.Minute}
	recA := startLeaseRecorder(t)
	recB := startLeaseRecorder(t)
	replicas := []replicaRef{
		{addr: recA.addr, providerHex: strings.Repeat("0a", 32), lease: 11},
		{addr: recB.addr, providerHex: strings.Repeat("0b", 32), lease: 22},
	}
	var out bytes.Buffer
	if err := readDeadLetters(&out, &f, []byte("orders"), [32]byte{2}, nil, nil, replicas); err != nil {
		t.Fatalf("dead-letter read: %v", err)
	}
	if got := recA.leases(); len(got) != 1 || got[0] != "11" {
		t.Fatalf("replica A must be asked with its lease 11, got %v", got)
	}
	if got := recB.leases(); len(got) != 1 || got[0] != "22" {
		t.Fatalf("replica B must be asked with its lease 22, got %v", got)
	}
}

// replicaLease is the lease each replica is asked with: its own when it has one, else the flagged lease.
func TestReplicaLeaseIsTheReplicasOwnLease(t *testing.T) {
	if got := replicaLease(replicaRef{lease: 11}, 7); got != 11 {
		t.Fatalf("a replica with its own lease is asked with it, got %d", got)
	}
	if got := replicaLease(replicaRef{}, 7); got != 7 {
		t.Fatalf("a replica without a lease falls back to the flagged one, got %d", got)
	}
}

// leaseRecorder is a plaintext loopback replica that records the lease in each dead-letter read.
type leaseRecorder struct {
	queuev1.UnimplementedQueueServiceServer
	addr string
	mu   sync.Mutex
	seen []string
}

func (r *leaseRecorder) DeadLetterRead(ctx context.Context, _ *queuev1.DeadLetterReadRequest) (*queuev1.DeadLetterReadResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	md, _ := metadata.FromIncomingContext(ctx)
	if v := md.Get(callerauth.HeaderLeaseID); len(v) == 1 {
		r.seen = append(r.seen, v[0])
	} else {
		r.seen = append(r.seen, "missing:"+strconv.Itoa(len(v)))
	}
	return &queuev1.DeadLetterReadResponse{}, nil
}

func (r *leaseRecorder) leases() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

func startLeaseRecorder(t *testing.T) *leaseRecorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := &leaseRecorder{addr: ln.Addr().String()}
	srv := grpc.NewServer()
	queuev1.RegisterQueueServiceServer(srv, rec)
	go srv.Serve(ln)
	t.Cleanup(srv.Stop)
	return rec
}

// The TLS side: one node key counts once in a run. The same provider may show it again; another provider
// showing it is refused.
func TestNodeKeyCountsOncePerRun(t *testing.T) {
	keys := newNodeKeys()
	var k1, k2, p1, p2 [32]byte
	k1[0], k2[0], p1[0], p2[0] = 1, 2, 0xA1, 0xA2
	if err := keys.claim(k1, p1); err != nil {
		t.Fatal(err)
	}
	if err := keys.claim(k1, p1); err != nil {
		t.Fatalf("the same provider showing its key again is fine: %v", err)
	}
	if err := keys.claim(k1, p2); err == nil || !strings.Contains(err.Error(), "counts once") {
		t.Fatalf("a second provider on the same node key must be refused: %v", err)
	}
	if err := keys.claim(k2, p2); err != nil {
		t.Fatalf("a different node key is fine: %v", err)
	}
}
