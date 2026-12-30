package queuenode

import (
	"context"
	"errors"

	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

type fakeLeases map[uint64][32]byte

func (f fakeLeases) Consumer(id uint64) ([32]byte, bool) {
	c, ok := f[id]
	return c, ok
}

// fakeRegistry is a finalized head at a fixed height; Queue is not used here.
type fakeRegistry struct{ height uint64 }

func (r fakeRegistry) Queue(_, _ [32]byte) (queueregistry.Record, error) {
	return queueregistry.Record{}, errors.New("not used by the node tests")
}

func (r fakeRegistry) FinalizedHeight() (uint64, error) { return r.height, nil }

// fakeAdmissions admits the queues it is given.
type fakeAdmissions map[string]*queueregistry.Admitted

func (f fakeAdmissions) Admitted(id []byte) (*queueregistry.Admitted, bool) {
	a, ok := f[string(id)]
	return a, ok
}

// admitFor returns an admission for queueID listing the given producer and consumer. The consumer is the owner
// too: the owner's lease is the one a read names (the lease must belong to the queue's owner).
func admitFor(queueID []byte, producer []byte, consumer [32]byte) fakeAdmissions {
	return fakeAdmissions{string(queueID): &queueregistry.Admitted{
		QueueID: queueID, AdmittedAt: 1000,
		Policy: tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3, MaxBytes: 16 << 20,
			Owner: consumer, Producers: [][]byte{producer}, Consumers: [][32]byte{consumer}},
	}}
}

type fixture struct {
	signer       *queuereplica.NodeSigner
	cert         *queuereplica.Certificate
	node         *Node
	presentReads int               // chain reads of a member's present key (the repair cache test counts them)
	retired      map[[32]byte]bool // producer classic keys the chain says are no longer in force (QG234)
	keyErr       error             // a failing read of those keys
	keyReads     int               // reads of the producer keys (QG234)
	conn         *grpc.ClientConn
	genesis      [32]byte
	provider     [32]byte
	caller       ed25519.PrivateKey
	account      [32]byte
	producer     *compositesig.PrivateKey
	queueID      []byte
	now          time.Time
	store        *queuestore.Store
	replay       string
	leases       fakeLeases
	admissions   fakeAdmissions
	registry     queueregistry.Chain
	// repairKey signs repair requests; repairCert is its provider-signed replica certificate.
	repairKey  ed25519.PrivateKey
	repairCert []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: time.Unix(1_800_000_000, 0)}
	f.genesis = [32]byte{1, 2, 3}
	f.provider = [32]byte{9, 9}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.caller = priv
	copy(f.account[:], priv.Public().(ed25519.PublicKey))
	f.producer, err = compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	f.queueID = []byte("orders")
	st, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: t.TempDir(),
		Now:         func() time.Time { return f.now },
		BlockHeight: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	f.store = st
	f.leases = fakeLeases{7: f.account}
	f.admissions = admitFor(f.queueID, f.producer.PublicKey(), f.account)
	f.registry = fakeRegistry{height: 500}
	f.replay = t.TempDir()
	f.start(t)
	return f
}

// start (re)creates the node over the same store and replay directory, as a
// restart would, and dials it over loopback.
func (f *fixture) start(t *testing.T) {
	t.Helper()
	n, err := New(Config{
		MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30,
		Enabled: true, ListenAddr: "127.0.0.1:0", Store: f.store, Leases: f.leases,
		Genesis: f.genesis, Provider: f.provider, Now: func() time.Time { return f.now },
		ReplayDir: f.replay, Admissions: f.admissions, Registry: f.registry,
		Signer: f.signer, Certificate: f.cert,
		PresentKey: func(_ context.Context, a [32]byte) ([32]byte, error) { f.presentReads++; return a, nil },
		ProducerKeyRetired: func(_ context.Context, k [32]byte) (bool, error) {
			f.keyReads++
			if f.keyErr != nil {
				return false, f.keyErr
			}
			return f.retired[k], nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	f.node = n
	conn, err := grpc.NewClient(n.Addr(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(RawCodec())))
	if err != nil {
		t.Fatal(err)
	}
	f.conn = conn
	t.Cleanup(func() { _ = conn.Close(); _ = n.Close() })
}

// signed builds the metadata and invokes one method with a request signed by
// signer over the exact frame. It returns the response or the gRPC error.
func (f *fixture) signed(t *testing.T, path string, msg proto.Message, resp proto.Message, signer ed25519.PrivateKey, lease uint64) error {
	t.Helper()
	body, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	nonce := [callerauth.NonceLen]byte{byte(lease), 1}
	req, err := callerauth.Sign(signer, f.genesis, f.provider, path, lease, nonce, uint64(f.now.Add(time.Minute).Unix()), frameOf(body))
	if err != nil {
		t.Fatal(err)
	}
	return f.send(t, path, req, body, resp)
}

func (f *fixture) send(t *testing.T, path string, req callerauth.Request, body []byte, resp proto.Message) error {
	t.Helper()
	md := metadata.Pairs(
		hdrAccount, hex.EncodeToString(req.Account[:]),
		hdrProvider, hex.EncodeToString(req.Provider[:]),
		hdrNonce, hex.EncodeToString(req.Nonce[:]),
		hdrLeaseID, fmt.Sprint(req.LeaseID),
		hdrExpiresAt, fmt.Sprint(req.ExpiresAt),
		hdrSignature, hex.EncodeToString(req.Signature),
	)
	ctx := metadata.NewOutgoingContext(t.Context(), md)
	return f.conn.Invoke(ctx, path, body, resp)
}

func (f *fixture) appendReq(t *testing.T, seq uint64, prev [32]byte, ct []byte) (*queuev1.AppendRequest, queueentry.Entry) {
	t.Helper()
	ctHash := sha256.Sum256(ct)
	e := queueentry.Entry{
		QueueID: f.queueID, ProducerKey: f.producer.ShortID(), Sequence: seq,
		PrevEntryHash: prev, Group: []byte("g"), PayloadHash: [32]byte{5},
		CiphertextHash: ctHash, Deadline: 1000,
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := f.producer.Sign(appendContext, core)
	if err != nil {
		t.Fatal(err)
	}
	return &queuev1.AppendRequest{
		QueueId: e.QueueID, ProducerKey: e.ProducerKey[:], Sequence: seq,
		PrevEntryHash: prev[:], Group: e.Group, PayloadHash: e.PayloadHash[:],
		CiphertextHash: ctHash[:], Deadline: e.Deadline,
		CompositePublicKey: f.producer.PublicKey(), ProducerSignature: sig, Ciphertext: ct,
	}, e
}

func (f *fixture) appendOK(t *testing.T, seq uint64, prev [32]byte, ct []byte) queueentry.Entry {
	t.Helper()
	req, e := f.appendReq(t, seq, prev, ct)
	if err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7); err != nil {
		t.Fatalf("append: %v", err)
	}
	return e
}

func wantCode(t *testing.T, err error, want codes.Code, what string) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("%s: want %v, got %v (%v)", what, want, status.Code(err), err)
	}
}

func TestDisabledNodeNeverBinds(t *testing.T) { // E6
	if _, err := New(Config{Enabled: false, MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30, ListenAddr: "127.0.0.1:0"}); err != ErrDisabled {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
}

func TestNonLoopbackAddressRefused(t *testing.T) {
	f := newFixture(t)
	_, err := New(Config{Enabled: true, MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30, ListenAddr: "0.0.0.0:0", Store: f.store, Leases: fakeLeases{}, ReplayDir: t.TempDir()})
	if err != ErrNotLoopback {
		t.Fatalf("want ErrNotLoopback, got %v", err)
	}
}

func TestHappyPathAppendReceiveAck(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ciphertext-1"))
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 10, MaxReceives: 3}
	var rresp queuev1.ReceiveResponse
	if err := f.signed(t, PathReceive, rr, &rresp, f.caller, 7); err != nil {
		t.Fatalf("receive: %v", err)
	}
	if string(rresp.Ciphertext) != "ciphertext-1" || rresp.Sequence != 1 {
		t.Fatalf("receive returned %+v", &rresp)
	}
	ar := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, EntryHash: entryHashOf(t, e)}
	if err := f.signed(t, PathAck, ar, &queuev1.AckResponse{}, f.caller, 7); err != nil {
		t.Fatalf("ack: %v", err)
	}
}

func TestE1ForgedEd25519SignatureRefused(t *testing.T) {
	f := newFixture(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	body, _ := proto.Marshal(req)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	// Signed by another key, but presented under the lease consumer's account.
	sreq, _ := callerauth.Sign(other, f.genesis, f.provider, PathAppend, 7, [16]byte{1}, uint64(f.now.Add(time.Minute).Unix()), frameOf(body))
	sreq.Account = f.account
	err := f.send(t, PathAppend, sreq, body, &queuev1.AppendResponse{})
	wantCode(t, err, codes.PermissionDenied, "forged signature")
}

func TestE2MissingCompositeComponentRefused(t *testing.T) {
	f := newFixture(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	// Keep only the Ed25519 half: the ML-DSA component is missing.
	req.ProducerSignature = req.ProducerSignature[:64]
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "missing composite component")
}

func TestE3PublicKeyNotMatchingProducerRefused(t *testing.T) {
	f := newFixture(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	other, _ := compositesig.GenerateKey(compositesig.Composite65)
	req.CompositePublicKey = other.PublicKey()
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.PermissionDenied, "wrong public key")
}

func TestE4NonConsumerReceiveRefused(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	// Lease 7 belongs to f.account; a different, validly signed caller is refused.
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 10, MaxReceives: 3}
	err := f.signed(t, PathReceive, rr, &queuev1.ReceiveResponse{}, stranger, 7)
	wantCode(t, err, codes.PermissionDenied, "non-consumer receive")
}

func TestE5RequestSignedForAnotherMethodRefused(t *testing.T) {
	f := newFixture(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	body, _ := proto.Marshal(req)
	// Signed for Ack, presented to the Append path.
	sreq, _ := callerauth.Sign(f.caller, f.genesis, f.provider, PathAck, 0, [16]byte{2}, uint64(f.now.Add(time.Minute).Unix()), frameOf(body))
	err := f.send(t, PathAppend, sreq, body, &queuev1.AppendResponse{})
	wantCode(t, err, codes.PermissionDenied, "replay across methods")
}

func TestExpiredRequestRefused(t *testing.T) {
	f := newFixture(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	body, _ := proto.Marshal(req)
	sreq, _ := callerauth.Sign(f.caller, f.genesis, f.provider, PathAppend, 7, [16]byte{4}, uint64(f.now.Unix()), frameOf(body))
	err := f.send(t, PathAppend, sreq, body, &queuev1.AppendResponse{})
	wantCode(t, err, codes.PermissionDenied, "expired request")
}

func TestReplayedReceiveRefused(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 10, MaxReceives: 3}
	body, _ := proto.Marshal(rr)
	sreq, _ := callerauth.Sign(f.caller, f.genesis, f.provider, PathReceive, 7, [16]byte{9}, uint64(f.now.Add(time.Minute).Unix()), frameOf(body))
	if err := f.send(t, PathReceive, sreq, body, &queuev1.ReceiveResponse{}); err != nil {
		t.Fatalf("first receive: %v", err)
	}
	err := f.send(t, PathReceive, sreq, body, &queuev1.ReceiveResponse{})
	wantCode(t, err, codes.PermissionDenied, "replayed receive")
}

func TestReplayRefusedAfterRestart(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 10, MaxReceives: 3}
	if err := f.signed(t, PathReceive, rr, &queuev1.ReceiveResponse{}, f.caller, 7); err != nil {
		t.Fatalf("receive before ack: %v", err)
	}
	ar := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, EntryHash: entryHashOf(t, e)}
	body, _ := proto.Marshal(ar)
	sreq, _ := callerauth.Sign(f.caller, f.genesis, f.provider, PathAck, 7, [16]byte{8}, uint64(f.now.Add(time.Minute).Unix()), frameOf(body))
	if err := f.send(t, PathAck, sreq, body, &queuev1.AckResponse{}); err != nil {
		t.Fatalf("first ack: %v", err)
	}
	// Restart: stop the node, start a new one over the same replay directory.
	if err := f.node.Close(); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	err := f.send(t, PathAck, sreq, body, &queuev1.AckResponse{})
	wantCode(t, err, codes.PermissionDenied, "replayed ack after restart")
}

func TestReplayCacheDropsExpiredEntries(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ct"))
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 10, MaxReceives: 3}
	if err := f.signed(t, PathReceive, rr, &queuev1.ReceiveResponse{}, f.caller, 7); err != nil {
		t.Fatalf("receive: %v", err)
	}
	if err := f.node.Close(); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(2 * time.Minute)
	f.start(t)
	if n := len(f.node.replay.seen); n != 0 {
		t.Fatalf("expired replay entries kept after restart: %d", n)
	}
}

func TestTornTailToleratedOnStart(t *testing.T) {
	dir := t.TempDir()
	// One complete record, then a partial line with no newline (crash mid-write).
	log := "aa 2000\nbb 20"
	if err := os.WriteFile(filepath.Join(dir, "replay.log"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := openReplayCache(dir, 1000)
	if err != nil {
		t.Fatalf("start with torn tail: %v", err)
	}
	defer c.close()
	if len(c.seen) != 1 || c.seen["aa"] != 2000 {
		t.Fatalf("want only the complete record, got %v", c.seen)
	}
	// The partial line is gone from disk, so the next append starts a fresh line.
	data, _ := os.ReadFile(filepath.Join(dir, "replay.log"))
	if string(data) != "aa 2000\n" {
		t.Fatalf("log not truncated to the last newline: %q", data)
	}
	if err := c.take("cc", 3000, 1000); err != nil {
		t.Fatal(err)
	}
	c.close()
	c2, err := openReplayCache(dir, 1000)
	if err != nil {
		t.Fatalf("restart after append: %v", err)
	}
	defer c2.close()
	if len(c2.seen) != 2 {
		t.Fatalf("append after torn tail glued onto the partial line: %v", c2.seen)
	}
}

func TestExpiredKeysPrunedWhileRunning(t *testing.T) {
	c, err := openReplayCache(t.TempDir(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.take("short", 1100, 1000); err != nil {
		t.Fatal(err)
	}
	if err := c.take("long", 5000, 1000); err != nil {
		t.Fatal(err)
	}
	// No restart: a later request sweeps the expired key from memory.
	if err := c.take("third", 6000, 1200); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.seen["short"]; ok {
		t.Fatal("expired key still held in memory while running")
	}
	if len(c.seen) != 2 {
		t.Fatalf("want 2 live keys, got %d", len(c.seen))
	}
}

// entryHashOf is the entry hash the node stores for e, as a consumer sends it in an ack.
func entryHashOf(t *testing.T, e queueentry.Entry) []byte {
	t.Helper()
	h, err := queueentry.EntryHash(e)
	if err != nil {
		t.Fatal(err)
	}
	return h[:]
}
