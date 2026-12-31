package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queuequorum"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// fakeRegistry is the chain as the nodes read it: one queue registered with a fixed
// commitment, at a fixed finalized height.
type fakeRegistry struct {
	rec    queueregistry.Record
	height uint64
}

func (r fakeRegistry) Queue(_, _ [32]byte) (queueregistry.Record, error) { return r.rec, nil }
func (r fakeRegistry) FinalizedHeight() (uint64, error)                  { return r.height, nil }

// fakeLeases is one node's view of the chain's leases: it accepts only the lease of its own
// provider, as the real chainLeases does (QG64).
type fakeLeases struct {
	consumer [32]byte
	provider [32]byte            // this node's provider
	holders  map[uint64][32]byte // lease -> provider the chain holds it for
}

func (f fakeLeases) Consumer(id uint64) ([32]byte, bool) {
	p, ok := f.holders[id]
	if !ok || p != f.provider {
		return [32]byte{}, false
	}
	return f.consumer, true
}

// fakeKeysReader reports each provider's present key as its account (no rotation here)
// at one finalized head.
type fakeKeysReader struct {
	rec    queueregistry.Record
	keys   map[[32]byte][32]byte
	height uint64
}

func (r fakeKeysReader) Read(_ context.Context, _ [][32]byte, _, _ [32]byte) (queuequorum.Snapshot, error) {
	return queuequorum.Snapshot{Height: r.height, BlockTime: time.Now(), Keys: r.keys, Record: r.rec}, nil
}

// replicaNode is one real queue node: its provider, its key files and its running server.
type replicaNode struct {
	lease    uint64
	provider [32]byte
	nodeKey  [32]byte
	cert     queuereplica.Certificate
	node     *queuenode.Node
	store    *queuestore.Store
	addr     string
}

// startFiveNodes writes each replica's key and certificate to disk and starts it through
// openNode, the same start-up the queuenode program uses.
func startFiveNodes(t *testing.T, genesis [32]byte, reg fakeRegistry, owner [32]byte,
	bundle *queueregistry.Bundle, providers []ed25519.PrivateKey) []*replicaNode {
	t.Helper()
	now := time.Now()
	var out []*replicaNode
	holders := map[uint64][32]byte{}
	for i := 0; i < queuequorum.SignedReplicas; i++ {
		dir := t.TempDir()
		stateDir := filepath.Join(dir, "state")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// The same two steps as the program: init-replica (key and caught-up mark), then start.
		if err := initReplica([]string{"--store-dir", filepath.Join(dir, "store"), "--state-dir", stateDir}, io.Discard); err != nil {
			t.Fatal(err)
		}
		signer, err := queuereplica.LoadNodeKey(queuereplica.NodeKeyPath(stateDir))
		if err != nil {
			t.Fatal(err)
		}
		provPriv := providers[i]
		provPub := provPriv.Public().(ed25519.PublicKey)
		var provider [32]byte
		copy(provider[:], provPub)
		c := queuereplica.Certificate{Genesis: genesis, Provider: provider, NodeKey: signer.PublicKey(),
			Purpose: queuereplica.Purpose, IssuedAt: uint64(now.Add(-time.Minute).Unix()), NotAfter: uint64(now.Add(time.Hour).Unix())}
		copy(c.Signature[:], ed25519.Sign(provPriv, queuereplica.Message(c)))
		certPath := filepath.Join(dir, "replica.cert.json")
		writeCertFile(t, certPath, c)

		admissions := queueregistry.NewStore()
		if _, err := admissions.Install(reg, bundle); err != nil {
			t.Fatal(err)
		}
		// Each node gets its own lease of the queue's owner, for its own provider.
		leases := fakeLeases{consumer: owner, provider: provider, holders: holders}
		node, store, err := openNode(nodeSetup{MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30,
			PresentKey: func(_ context.Context, account [32]byte) ([32]byte, error) { return account, nil },
			ListenAddr: "127.0.0.1:0", StoreDir: filepath.Join(dir, "store"), StateDir: stateDir,
			ReplayDir: filepath.Join(dir, "replay"), Genesis: genesis, Provider: provider,
			NodeKeyFile: queuereplica.NodeKeyPath(stateDir), CertFile: certPath,
			Registry: reg, Leases: leases, Admissions: admissions,
		})
		if err != nil {
			t.Fatalf("replica %d: %v", i, err)
		}
		if err := node.Start(); err != nil {
			t.Fatalf("replica %d start: %v", i, err)
		}
		holders[uint64(i+1)] = provider
		out = append(out, &replicaNode{lease: uint64(i + 1), provider: provider, nodeKey: signer.PublicKey(), cert: c, node: node, store: store, addr: node.Addr()})
	}
	t.Cleanup(func() {
		for _, r := range out {
			_ = r.node.Close()
			r.store.Close()
		}
	})
	return out
}

// writeCertFile writes a certificate in the agent-cli file format (hex fields).
func writeCertFile(t *testing.T, path string, c queuereplica.Certificate) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"genesis": hex.EncodeToString(c.Genesis[:]), "provider": hex.EncodeToString(c.Provider[:]),
		"node_key": hex.EncodeToString(c.NodeKey[:]), "purpose": c.Purpose,
		"issued_at": c.IssuedAt, "not_after": c.NotAfter, "signature": hex.EncodeToString(c.Signature[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// dialOpts changes one replica's calls for a test: a delay before each call, and a count of
// the calls that completed.
type dialOpts struct {
	delay time.Duration
	done  *atomic.Int32
}

// signedDial dials one replica; each call carries the tenant's signed headers for that replica.
func signedDial(t *testing.T, addr string, key ed25519.PrivateKey, genesis, provider [32]byte, lease uint64, opts dialOpts) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn,
			invoker grpc.UnaryInvoker, opts2 ...grpc.CallOption) error {
			if opts.delay > 0 {
				time.Sleep(opts.delay)
			}
			msg := req.(proto.Message)
			body, err := proto.Marshal(msg)
			if err != nil {
				return err
			}
			headers, err := callerauth.SignedHeaders(key, genesis, provider, method, lease, time.Minute, time.Now(), callerauth.GRPCFrame(body))
			if err != nil {
				return err
			}
			pairs := make([]string, 0, 2*len(headers))
			for k, v := range headers {
				pairs = append(pairs, k, v)
			}
			err = invoker(metadata.AppendToOutgoingContext(ctx, pairs...), method, req, reply, cc, opts2...)
			if err == nil && opts.done != nil {
				opts.done.Add(1)
			}
			return err
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// fiveEnv is a running five-node queue with a producer on it, as tenantctl queue send builds one.
type fiveEnv struct {
	nodes      []*replicaNode
	sp         *queuequorum.SignedProducer
	producer   *compositesig.PrivateKey
	queueID    [32]byte
	genesis    [32]byte
	owner      [32]byte
	commitment [32]byte
	rec        queueregistry.Record
	reader     fakeKeysReader
	tenant     ed25519.PrivateKey
	done       []*atomic.Int32
	prev       [32]byte
	provKeys   []ed25519.PrivateKey
	accounts   [][32]byte
	callerKey  ed25519.PrivateKey
}

// newFive starts five real replicas and a producer for them. producerVersion is the version the
// producer holds; the chain's record is version 1. far, when >= 0, delays that replica's calls.
func newFive(t *testing.T, producerVersion uint32, far int) *fiveEnv {
	t.Helper()
	genesis := [32]byte{7}
	ownerKey, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	ownerPub := ownerKey.PublicKey()
	var owner [32]byte
	copy(owner[:], ownerPub[:32])
	producerKey, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	consumer := [32]byte{0xc0}
	nonce := [32]byte{0x01}
	queueID := tenantclient.QueueIDFromNonce(owner, nonce)
	_, tenantPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	provKeys := make([]ed25519.PrivateKey, queuequorum.SignedReplicas)
	accounts := make([][32]byte, queuequorum.SignedReplicas)
	for i := range provKeys {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		provKeys[i] = priv
		copy(accounts[i][:], pub)
	}
	replicaSet, err := tenantclient.ReplicaSetCommitment(accounts)
	if err != nil {
		t.Fatal(err)
	}
	policy := tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3, MaxBytes: 2 << 20,
		Owner: owner, Producers: [][]byte{producerKey.PublicKey()}, Consumers: [][32]byte{consumer}}
	policyHash, err := tenantclient.PolicyHash(policy)
	if err != nil {
		t.Fatal(err)
	}
	var qid32 [32]byte
	copy(qid32[:], queueID[:])
	commitment := tenantclient.QueueCommitment(queueID[:], owner, replicaSet, policyHash)
	bundle, err := queueregistry.NewBundle(ownerKey, [32]byte(ownerKey.PublicKey()[:32]), nonce, 1, policy, replicaSet)
	if err != nil {
		t.Fatal(err)
	}
	rec := queueregistry.Record{Found: true, Commitment: commitment, Version: 1}
	reg := fakeRegistry{rec: rec, height: 100}
	nodes := startFiveNodes(t, genesis, reg, owner, bundle, provKeys)

	keys := map[[32]byte][32]byte{}
	entries := make([]queuequorum.ReplicaEntry, 0, len(nodes))
	byProvider := map[[32]byte]*replicaNode{}
	for _, n := range nodes {
		keys[n.provider] = n.provider
		entries = append(entries, queuequorum.ReplicaEntry{Provider: n.provider, Key: n.nodeKey, Cert: n.cert, URL: n.addr})
		byProvider[n.provider] = n
	}
	reader := fakeKeysReader{rec: rec, keys: keys, height: 100}
	resolved, err := queuequorum.ResolveReplicas(context.Background(), genesis, queueID[:], policy, entries, reader, time.Now(), queuequorum.SignedW)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	env := &fiveEnv{nodes: nodes, producer: producerKey, queueID: qid32, genesis: genesis, owner: owner,
		commitment: commitment, rec: rec, reader: reader, tenant: tenantPriv, provKeys: provKeys, accounts: accounts}
	for i := range resolved.Replicas {
		r := &resolved.Replicas[i]
		n := byProvider[r.Provider]
		idx := -1
		for j, m := range nodes {
			if m == n {
				idx = j
			}
		}
		done := &atomic.Int32{}
		env.done = append(env.done, done)
		opts := dialOpts{done: done}
		if idx == far {
			opts.delay = 300 * time.Millisecond
		}
		r.Client = queuev1.NewQueueServiceClient(signedDial(t, n.addr, tenantPriv, genesis, n.provider, n.lease, opts))
	}
	pins, err := queuequorum.OpenPins(t.TempDir(), genesis, queueID[:], producerVersion, false)
	if err != nil {
		t.Fatal(err)
	}
	pins.AllowNewVersion()
	sp, err := queuequorum.NewSignedProducer(true, genesis, queueID[:], owner, commitment, producerVersion, resolved.Replicas, queuequorum.SignedW, pins, reader)
	if err != nil {
		t.Fatal(err)
	}
	env.sp = sp
	return env
}

// send appends one entry through the producer, as the quorum transport does.
func (env *fiveEnv) send(t *testing.T, seq uint64, payload string) (queuequorum.SignedResult, error) {
	t.Helper()
	ct := []byte("ciphertext-" + payload)
	producerPub := env.producer.PublicKey()
	e := queueentry.Entry{QueueID: env.queueID[:], ProducerKey: compositesig.ShortID(producerPub), Sequence: seq,
		PrevEntryHash: env.prev, PayloadHash: sha256.Sum256([]byte(payload)), CiphertextHash: sha256.Sum256(ct), Deadline: 1000}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := env.producer.Sign("openinfra-queue-entry-v1", core)
	if err != nil {
		t.Fatal(err)
	}
	res, err := env.sp.Append(context.Background(), e, producerPub, sig, ct)
	if err == nil {
		h, err := queueentry.EntryHash(e)
		if err != nil {
			t.Fatal(err)
		}
		env.prev = h
	}
	return res, err
}

func TestFiveRealNodesConfirmAndToleranceIsTwo(t *testing.T) {
	env := newFive(t, 1, -1)
	// All five up: confirmed (the producer returns at W, QG52).
	res, err := env.send(t, 1, "one")
	if err != nil {
		t.Fatalf("five up: %v", err)
	}
	if len(res.Acked) < queuequorum.SignedW {
		t.Fatalf("five up: acked %d, want at least %d; failed %v", len(res.Acked), queuequorum.SignedW, res.Failed)
	}
	// Two down: still confirmed by three, which is W.
	env.nodes[0].node.Close()
	env.nodes[1].node.Close()
	res, err = env.send(t, 2, "two")
	if err != nil {
		t.Fatalf("two down must still confirm: %v", err)
	}
	if len(res.Acked) < queuequorum.SignedW {
		t.Fatalf("two down: acked %d, want at least %d; failed %v", len(res.Acked), queuequorum.SignedW, res.Failed)
	}
	// Three down: refused, not confirmed.
	env.nodes[2].node.Close()
	if _, err := env.send(t, 3, "three"); err == nil {
		t.Fatal("three down must refuse the send")
	}
}

// QG65: one replica that answers a different entry at a sequence is a fork; the quorum still
// stores the entry, and the fork is reported by name rather than failing the send.
func TestOneForkDoesNotStopTheQueue(t *testing.T) {
	env := newFive(t, 1, -1)
	if _, err := env.send(t, 1, "one"); err != nil {
		t.Fatal(err)
	}
	// The send returns at W, while the other replicas may still be storing sequence 1. Wait for them
	// before writing sequence 2 straight to replica 0: a replica that lacks sequence 1 refuses a gap.
	if !env.sp.Drain(5 * time.Second) {
		t.Fatal("the calls for sequence 1 did not finish in time")
	}
	// Give replica 0 a different entry at sequence 2, signed by the same producer.
	var liarPrev [32]byte
	liarEntry := queueentry.Entry{QueueID: env.queueID[:], ProducerKey: compositesig.ShortID(env.producer.PublicKey()), Sequence: 2,
		PrevEntryHash: env.prev, PayloadHash: sha256.Sum256([]byte("liar")), CiphertextHash: sha256.Sum256([]byte("liar-ct")), Deadline: 1000}
	_ = liarPrev
	core, err := queueentry.CoreBytes(liarEntry)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := env.producer.Sign("openinfra-queue-entry-v1", core)
	if err != nil {
		t.Fatal(err)
	}
	liar := queuev1.NewQueueServiceClient(signedDial(t, env.nodes[0].addr, env.tenant, env.genesis, env.nodes[0].provider, env.nodes[0].lease, dialOpts{}))
	if _, err := liar.Append(context.Background(), &queuev1.AppendRequest{QueueId: env.queueID[:],
		ProducerKey: liarEntry.ProducerKey[:], Sequence: 2, PrevEntryHash: env.prev[:], PayloadHash: liarEntry.PayloadHash[:],
		CiphertextHash: liarEntry.CiphertextHash[:], Deadline: 1000, CompositePublicKey: env.producer.PublicKey(),
		ProducerSignature: sig, Ciphertext: []byte("liar-ct")}); err != nil {
		t.Fatalf("the liar's own entry must store: %v", err)
	}
	res, err := env.send(t, 2, "two")
	if err != nil {
		t.Fatalf("a quorum with one fork must succeed: %v", err)
	}
	if len(res.Acked) < queuequorum.SignedW {
		t.Fatalf("the quorum must still confirm, acked %d", len(res.Acked))
	}
	// The producer returns at W, so a fork that answers after the return is not in res.Forked;
	// the producer logs it by name (QG57). A fork that arrives first is in res.Forked, and the
	// transport names it in the warning. Either way the send succeeds.
	if len(res.Forked) > 0 && res.Forked[0] != hex.EncodeToString(env.nodes[0].provider[:]) {
		t.Fatalf("a fork must name replica 0, got %v", res.Forked)
	}
	env.sp.Drain(5 * time.Second)
}

// QG66: the producer returns at W, but a slow replica's call must finish before the caller exits.
func TestFarReplicaFinishesBeforeTheCallerExits(t *testing.T) {
	env := newFive(t, 1, 4)
	res, err := env.send(t, 1, "one")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Acked) < queuequorum.SignedW {
		t.Fatalf("acked %d", len(res.Acked))
	}
	if !env.sp.Drain(5 * time.Second) {
		t.Fatal("the in-flight calls did not finish in time")
	}
	if env.done[4].Load() != 1 {
		t.Fatalf("the far replica finished %d calls after drain, want 1", env.done[4].Load())
	}
}

// QG67: a producer that holds another version than the chain's record refuses to send.
func TestStaleVersionRefusesTheSend(t *testing.T) {
	env := newFive(t, 2, -1)
	if _, err := env.send(t, 1, "one"); err == nil {
		t.Fatal("a version the chain does not hold must refuse the send")
	}
}
