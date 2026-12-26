package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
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

// storedEntry is one signed entry a test node holds.
type storedEntry struct {
	e   queueentry.Entry
	sig []byte
	ct  []byte
}

func signedEntry(t *testing.T, producer *compositesig.PrivateKey, seq uint64, payload byte, ct []byte) storedEntry {
	t.Helper()
	e := queueentry.Entry{
		QueueID: []byte("orders"), ProducerKey: producer.ShortID(), Sequence: seq,
		Group: []byte("g"), PayloadHash: [32]byte{payload}, CiphertextHash: sha256.Sum256(ct), Deadline: 1000,
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := producer.Sign("openinfra-queue-entry-v1", core)
	if err != nil {
		t.Fatal(err)
	}
	return storedEntry{e: e, sig: sig, ct: ct}
}

// startEntryNode starts a loopback node that admits the producer and the
// consumer and holds exactly the given entries. An empty list holds nothing.
func startEntryNode(t *testing.T, consumer, genesis, provider [32]byte, producer *compositesig.PrivateKey, held []storedEntry, freed ...uint64) string {
	t.Helper()
	dir := t.TempDir()
	store, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: filepath.Join(dir, "store"), Now: time.Now,
		BlockHeight: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	for _, s := range held {
		if err := store.Append(s.e, s.sig, s.ct); err != nil {
			t.Fatal(err)
		}
	}
	// A freed sequence is settled for the consumer here: this replica no longer
	// answers it, as a replica that freed the entry does not.
	for _, seq := range freed {
		for _, h := range held {
			if h.e.Sequence != seq {
				continue
			}
			eh, err := queueentry.EntryHash(h.e)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.ApplySettled([]byte("orders"), producer.ShortID(), consumer, seq, eh, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	node, err := queuenode.New(queuenode.Config{MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30,
		Enabled: true, ListenAddr: "127.0.0.1:0", Store: store, Leases: queueLeases{consumer: consumer},
		Genesis: genesis, Provider: provider, ReplayDir: filepath.Join(dir, "replay"),
		Admissions: testAdmissions{admitted: &queueregistry.Admitted{
			QueueID: []byte("orders"), AdmittedAt: 100,
			Policy: tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 2, RetentionDays: 14, MaxReceives: 3, MaxBytes: 2 << 20,
				Owner: [32]byte{1}, Producers: [][]byte{producer.PublicKey()}, Consumers: [][32]byte{consumer}},
		}},
		Registry: testHead{height: 100},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })
	return node.Addr()
}

// quorumWorld is a consumer wallet, the producer, and one node per entry list,
// each node a replica of the policy.
type quorumWorld struct {
	producer *compositesig.PrivateKey
	flags    queueFlags
	req      *queuev1.ReceiveRequest
	replicas []replicaRef
}

func newQuorumWorld(t *testing.T, producer *compositesig.PrivateKey, held ...[]storedEntry) *quorumWorld {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, 32)
	var consumer [32]byte
	copy(consumer[:], ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	genesis := [32]byte{1, 2, 3}
	wallet := filepath.Join(t.TempDir(), "wallet.seed")
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	w := &quorumWorld{producer: producer}
	for i, h := range held {
		var provider [32]byte
		provider[0] = byte(0xB0 + i)
		addr := startEntryNode(t, consumer, genesis, provider, producer, h)
		w.replicas = append(w.replicas, replicaRef{providerHex: hex.EncodeToString(provider[:]), provider: provider, addr: addr})
	}
	w.flags = queueFlags{wallet: wallet, genesisHex: hex.EncodeToString(genesis[:]), leaseID: 7,
		queueID: "orders", ttl: 5 * time.Minute}
	w.req = &queuev1.ReceiveRequest{QueueId: []byte("orders"), VisibilityBlocks: 0, MaxReceives: 3,
		ProducerKey: producerShortID(producer)}
	return w
}

// read runs the quorum read at the expected sequence with write quorum W.
func (w *quorumWorld) read(expected uint64, quorum int, timeout time.Duration) (queueconsume.Result, []*queuev1.ReceiveResponse) {
	return quorumReceive(w.replicas, expected, quorum, []byte("orders"), w.producer.ShortID(), timeout,
		receiveFrom(w.flags, w.req))
}

// A message held by a write quorum is delivered, and the agreed entry is the one returned.
func TestQuorumReadDeliversWhenAWriteQuorumHoldsTheEntry(t *testing.T) {
	p := quorumProducer(t)
	ct := []byte("hello from the quorum")
	x := signedEntry(t, p, 1, 5, ct)
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{x}, nil)
	d, resps := w.read(1, 2, 10*time.Second)
	if d.Verdict != queueconsume.Deliver {
		t.Fatalf("want deliver, got %v (%s)", d.Verdict, d.Detail)
	}
	if !bytes.Equal(resps[d.Chosen].Ciphertext, ct) {
		t.Fatal("the delivered entry must be the agreed one")
	}
}

// One replica holds it, below W: nothing is delivered and the report says so.
func TestQuorumReadRefusesToDeliverBelowAQuorum(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("only one holds this"))
	w := newQuorumWorld(t, p, []storedEntry{x}, nil, nil)
	d, _ := w.read(1, 2, 10*time.Second)
	if d.Verdict != queueconsume.NotDelivered {
		t.Fatalf("want not-delivered, got %v (%s)", d.Verdict, d.Detail)
	}
	if !strings.Contains(d.Detail, "not delivered") {
		t.Fatalf("the report must say not delivered: %s", d.Detail)
	}
}

// A replica that holds a different entry at the same sequence cannot deliver
// it, and the honest quorum still does. The liar is named.
func TestQuorumReadNamesALyingReplica(t *testing.T) {
	p := quorumProducer(t)
	honest := signedEntry(t, p, 1, 5, []byte("the real message"))
	forged := signedEntry(t, p, 1, 6, []byte("a different message"))
	w := newQuorumWorld(t, p, []storedEntry{honest}, []storedEntry{honest}, []storedEntry{forged})
	d, resps := w.read(1, 2, 10*time.Second)
	if d.Verdict != queueconsume.Deliver {
		t.Fatalf("the honest quorum must deliver, got %v (%s)", d.Verdict, d.Detail)
	}
	if !bytes.Equal(resps[d.Chosen].Ciphertext, []byte("the real message")) {
		t.Fatal("the liar's entry must not be the one delivered")
	}
	if len(d.Disagree) != 1 || d.Disagree[0] != w.replicas[2].providerHex {
		t.Fatalf("the liar must be named, got %v", d.Disagree)
	}
}

// A slow replica is no answer after the timeout; the quorum delivers without it.
func TestSlowReplicaDoesNotBlockTheQuorum(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("fast enough"))
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{x}, []storedEntry{x})
	slow := w.replicas[2].providerHex
	call := func(r replicaRef) (*queuev1.ReceiveResponse, error) {
		if r.providerHex == slow {
			time.Sleep(2 * time.Second)
		}
		return receiveFrom(w.flags, w.req)(r)
	}
	d, _ := quorumReceive(w.replicas, 1, 2, []byte("orders"), p.ShortID(), 500*time.Millisecond, call)
	if d.Verdict != queueconsume.Deliver {
		t.Fatalf("the two fast replicas must deliver, got %v (%s)", d.Verdict, d.Detail)
	}
	if len(d.Missing) != 1 || d.Missing[0] != slow {
		t.Fatalf("the slow replica must be no answer, got %v", d.Missing)
	}
}

// A quorum on a sequence other than the expected one is a replay or a skip: refused.
func TestQuorumReadRefusesAReplayOrSkip(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("already acknowledged"))
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{x}, nil)
	d, _ := w.read(2, 2, 10*time.Second)
	if d.Verdict != queueconsume.Refuse {
		t.Fatalf("want refuse for a replay, got %v (%s)", d.Verdict, d.Detail)
	}
}

// Two entries each at a quorum at the expected sequence is a fork: refused.
func TestQuorumReadRefusesAFork(t *testing.T) {
	p := quorumProducer(t)
	a := signedEntry(t, p, 1, 5, []byte("side A"))
	b := signedEntry(t, p, 1, 6, []byte("side B"))
	w := newQuorumWorld(t, p, []storedEntry{a}, []storedEntry{a}, []storedEntry{b}, []storedEntry{b})
	d, _ := w.read(1, 2, 10*time.Second)
	if d.Verdict != queueconsume.Fork {
		t.Fatalf("want fork, got %v (%s)", d.Verdict, d.Detail)
	}
}

// The quorum read needs the keys to open what it delivers, and the policy
// confirmed on chain. Each refusal comes before any replica is asked.
func TestQuorumReceiveRefusesBeforeAskingAnyone(t *testing.T) {
	var out bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing.json")
	args := []string{"--wallet", "unused", "--agent", "127.0.0.1:1", "--genesis-hex", strings.Repeat("00", 32),
		"--provider-hex", strings.Repeat("11", 32), "--lease-id", "7", "--queue-id", "orders",
		"--producer-hex", strings.Repeat("22", 32), "--bundle", missing, "--chain-rpc", "http://127.0.0.1:1"}
	if err := runQueueReceive(args, &out); err == nil || !strings.Contains(err.Error(), "opens the entry") {
		t.Fatalf("without keys the quorum read must refuse, got %v", err)
	}
	// The key files are read before the bundle, so a bad key refuses first.
	// Either way the read refuses before any replica is asked.
	args = append(args, "--consumer-private-file", missing, "--producer-pub-file", missing)
	if err := runQueueReceive(args, &out); err == nil {
		t.Fatal("a quorum read without usable keys and a confirmed bundle must refuse")
	}
	if out.Len() != 0 {
		t.Fatalf("a refused read must print nothing, got %q", out.String())
	}
}

func quorumProducer(t *testing.T) *compositesig.PrivateKey {
	t.Helper()
	p, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// producerShortID is the producer's account as a byte slice (the request field).
func producerShortID(p *compositesig.PrivateKey) []byte {
	id := p.ShortID()
	return id[:]
}
