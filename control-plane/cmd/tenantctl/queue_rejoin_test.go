package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueconsume"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuestore"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// liveNode is a replica whose store lives in a directory, so it can stop and
// restart from its own disk.
type liveNode struct {
	dir   string
	cfg   queuenode.Config
	store *queuestore.Store
	node  *queuenode.Node
}

func openLiveNode(t *testing.T, dir string, consumer, genesis, provider [32]byte, producer *compositesig.PrivateKey) *liveNode {
	t.Helper()
	store, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: filepath.Join(dir, "store"), Now: time.Now,
		BlockHeight: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	ln := &liveNode{dir: dir, store: store}
	ln.cfg = queuenode.Config{
		MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30,
		Enabled: true, ListenAddr: "127.0.0.1:0", Store: store, Leases: queueLeases{consumer: consumer},
		Genesis: genesis, Provider: provider, ReplayDir: filepath.Join(dir, "replay"),
		Admissions: testAdmissions{admitted: &queueregistry.Admitted{
			QueueID: []byte("orders"), AdmittedAt: 100,
			Policy: tenantclient.QueuePolicy{ReplicationFactor: 3, WriteQuorum: 2, RetentionDays: 14, MaxReceives: 3, MaxBytes: 1 << 20,
				Owner: [32]byte{1}, Producers: [][]byte{producer.PublicKey()}, Consumers: [][32]byte{consumer}},
		}},
		Registry: testHead{height: 100},
	}
	ln.start(t)
	return ln
}

func (ln *liveNode) start(t *testing.T) {
	t.Helper()
	n, err := queuenode.New(ln.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	ln.node = n
}

// stop takes the node down: the server closes, and the store's files are closed.
// The directory keeps everything the node wrote.
func (ln *liveNode) stop(t *testing.T) {
	t.Helper()
	if err := ln.node.Close(); err != nil {
		t.Fatal(err)
	}
	ln.store.Close()
}

// restart reopens the store from the directory and brings the node back on a new port.
func (ln *liveNode) restart(t *testing.T) {
	t.Helper()
	store, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: filepath.Join(ln.dir, "store"), Now: time.Now,
		BlockHeight: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	ln.store = store
	ln.cfg.Store = store
	ln.start(t)
}

// chainOf makes n entries of one producer's chain, each naming the one before.
func chainOf(t *testing.T, p *compositesig.PrivateKey, n int) []storedEntry {
	t.Helper()
	var out []storedEntry
	var prev [32]byte
	for i := 1; i <= n; i++ {
		ct := []byte{byte('a' + i)}
		e := queueentry.Entry{
			QueueID: []byte("orders"), ProducerKey: p.ShortID(), Sequence: uint64(i),
			PrevEntryHash: prev, Group: []byte("g"), PayloadHash: [32]byte{byte(i)},
			CiphertextHash: sha256.Sum256(ct), Deadline: 1000,
		}
		core, err := queueentry.CoreBytes(e)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := p.Sign("openinfra-queue-entry-v1", core)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, storedEntry{e: e, sig: sig, ct: ct})
		prev, err = queueentry.EntryHash(e)
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// TestReplicaRestartsAndRejoinsWithoutLoss: a replica stops, misses two messages,
// restarts from its own disk and catches up. The consumer acks at a quorum
// throughout, the replica is owed the acks it missed, and the owed acks are
// cleared once it catches up. Nothing is lost, and every sequence is acked once.
func TestReplicaRestartsAndRejoinsWithoutLoss(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	var consumer [32]byte
	copy(consumer[:], ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	genesis := [32]byte{1, 2, 3}
	p := quorumProducer(t)
	entries := chainOf(t, p, 3)

	var nodes []*liveNode
	var replicas []replicaRef
	for i := 0; i < 3; i++ {
		var provider [32]byte
		provider[0] = byte(0xC0 + i)
		ln := openLiveNode(t, t.TempDir(), consumer, genesis, provider, p)
		nodes = append(nodes, ln)
		replicas = append(replicas, replicaRef{providerHex: hex.EncodeToString(provider[:]), provider: provider, addr: ln.node.Addr()})
	}
	t.Cleanup(func() {
		for _, ln := range nodes {
			_ = ln.node.Close()
			ln.store.Close()
		}
	})
	wallet := filepath.Join(t.TempDir(), "wallet.seed")
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	flags := queueFlags{wallet: wallet, genesisHex: hex.EncodeToString(genesis[:]), leaseID: 7, queueID: "orders", ttl: 5 * time.Minute}
	req := &queuev1.ReceiveRequest{QueueId: []byte("orders"), VisibilityBlocks: 0, MaxReceives: 3, ProducerKey: producerShortIDBytes(p)}
	read := func(expected uint64) (queueconsume.Result, []*queuev1.ReceiveResponse) {
		return quorumReceive(replicas, expected, 2, []byte("orders"), p.ShortID(), 10*time.Second, receiveFrom(flags, req))
	}
	ackAll := func(rec *consumerRecord, recPath string) error {
		return finishAck(recPath, rec, replicas, 2, 10*time.Second, ackFrom(flags, []byte("orders"), p.ShortID()), false)
	}
	recPath := consumerRecordPath(wallet, []byte("orders"))
	rec := consumerRecord{QueueID: hex.EncodeToString([]byte("orders")), ProducerKey: hex.EncodeToString(producerShortIDBytes(p))}

	// Every replica holds message 1. The consumer reads it and acks at a quorum.
	for _, ln := range nodes {
		if err := ln.store.Append(entries[0].e, entries[0].sig, entries[0].ct); err != nil {
			t.Fatal(err)
		}
	}
	d, resps := read(1)
	if d.Verdict != queueconsume.Deliver {
		t.Fatalf("message 1: %v %s", d.Verdict, d.Detail)
	}
	eh1, _ := queueentry.EntryHash(entries[0].e)
	rec.Delivered = &consumerEntry{Sequence: 1, EntryHash: hex.EncodeToString(eh1[:])}
	_ = resps
	if err := ackAll(&rec, recPath); err != nil {
		t.Fatalf("ack 1: %v", err)
	}

	// Replica 2 stops. Messages 2 and 3 reach only replicas 0 and 1.
	nodes[2].stop(t)
	for _, ln := range nodes[:2] {
		for _, e := range entries[1:] {
			if err := ln.store.Append(e.e, e.sig, e.ct); err != nil {
				t.Fatal(err)
			}
		}
	}
	d, _ = read(2)
	if d.Verdict != queueconsume.Deliver {
		t.Fatalf("message 2 with replica 2 down: %v %s", d.Verdict, d.Detail)
	}
	eh2, _ := queueentry.EntryHash(entries[1].e)
	rec.Delivered = &consumerEntry{Sequence: 2, EntryHash: hex.EncodeToString(eh2[:])}
	if err := ackAll(&rec, recPath); err != nil {
		t.Fatalf("ack 2 at a quorum: %v", err)
	}
	if len(rec.Owed) != 1 || rec.Owed[0].Replica != replicas[2].providerHex {
		t.Fatalf("replica 2 must be owed the ack of 2, owed %+v", rec.Owed)
	}

	// Replica 2 restarts from its own disk, catches up on the messages it missed,
	// and rejoins at its new address.
	nodes[2].restart(t)
	replicas[2].addr = nodes[2].node.Addr()
	for _, e := range entries[1:] {
		if err := nodes[2].store.Append(e.e, e.sig, e.ct); err != nil {
			t.Fatal(err)
		}
	}
	if err := ackAll(&rec, recPath); err != nil {
		t.Fatalf("the next run after the rejoin: %v", err)
	}
	if len(rec.Owed) != 0 {
		t.Fatalf("after the rejoin the owed ack must be cleared, still owed %+v", rec.Owed)
	}

	// Message 3 is delivered at a quorum of all three.
	d, _ = read(3)
	if d.Verdict != queueconsume.Deliver {
		t.Fatalf("message 3 after the rejoin: %v %s", d.Verdict, d.Detail)
	}
	eh3, _ := queueentry.EntryHash(entries[2].e)
	rec.Delivered = &consumerEntry{Sequence: 3, EntryHash: hex.EncodeToString(eh3[:])}
	if err := ackAll(&rec, recPath); err != nil {
		t.Fatalf("ack 3: %v", err)
	}
	if rec.AckedSequence != 3 || rec.Delivered != nil || len(rec.Owed) != 0 {
		t.Fatalf("final record = %+v: every message acked once, nothing owed", rec)
	}
}
